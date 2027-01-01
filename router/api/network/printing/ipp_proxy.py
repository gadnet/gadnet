from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import ssl
import struct
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from functools import wraps
from pathlib import Path
from typing import NamedTuple, ParamSpec, TypeVar

from api.project_paths import PROJECT_ROOT

from ...certificates.ssl_manager import apply_strict_tls_options
from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.crypto_utils import CryptoUtils
from .job_status import PRINT_JOBS_KEY, print_job_key
from .models import PrintJob
from .quota import release_quota, reserve_quota

_logger = get_module_logger(__name__)

_PRINTER_CA_PATH = "/etc/gadnet/printing/printer-ca.pem"
_IPP_MEDIA_TYPE = "application/ipp"
_MAX_IPP_RESPONSE = 65536


class _ForwardResult(NamedTuple):
    accepted: bool
    http_status: int | None
    latency_ms: int | None
    ipp_status: int | None = None


_in_flight: int = 0
_in_flight_lock = asyncio.Lock()


def _job_body_dir() -> Path:
    if IS_WINDOWS or IS_DEVELOPMENT:
        repo_root = PROJECT_ROOT
        return Path(repo_root) / "config" / "encrypted" / "print-jobs"
    return Path("/data/encrypted/print-jobs")


def _hash_doc_name(name: str | None) -> str:
    src = (name or "").encode("utf-8")
    return hashlib.sha256(src).hexdigest()


def _ipp_job_impressions(raw: bytes) -> int | None:
    marker = b"job-impressions"
    idx = raw.find(marker)
    if idx < 0:
        return None
    vstart = idx + len(marker)
    if vstart + 6 > len(raw):
        return None
    vlen = int.from_bytes(raw[vstart : vstart + 2], "big")
    if vlen != 4:
        return None
    return int.from_bytes(raw[vstart + 2 : vstart + 6], "big", signed=True)


def _extract_page_count(raw: bytes, mime: str) -> int | None:
    try:
        ipp_pages = _ipp_job_impressions(raw)
        if ipp_pages and ipp_pages > 0:
            return ipp_pages
    except Exception:  # noqa: BLE001
        pass
    try:
        head = raw[:1024]
        if b"%PDF" in head or "pdf" in (mime or "").lower():
            count = len(re.findall(rb"/Type\s*/Page(?![s])", raw))
            if count > 0:
                return count
    except Exception:  # noqa: BLE001
        pass
    return None


async def _track_enter() -> None:
    global _in_flight
    async with _in_flight_lock:
        _in_flight += 1


async def _track_exit() -> None:
    global _in_flight
    async with _in_flight_lock:
        _in_flight = max(0, _in_flight - 1)


_P = ParamSpec("_P")
_R = TypeVar("_R")


def _counted_in_flight(
    fn: Callable[_P, Awaitable[_R]],
) -> Callable[_P, Awaitable[_R]]:

    @wraps(fn)
    async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        await _track_enter()
        try:
            return await fn(*args, **kwargs)
        finally:
            await _track_exit()

    return wrapper


async def in_flight_count() -> int:
    async with _in_flight_lock:
        return _in_flight


async def drain_in_flight_jobs(*, timeout: float, reason: str) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if await in_flight_count() == 0:
            return True
        await asyncio.sleep(0.5)

    remaining = await in_flight_count()
    if remaining > 0:
        await audit_logger.log_event(
            "printing:job_cancelled",
            details={
                "cancelled_by": "system_on_mode_transition",
                "reason": reason,
                "remaining_count": remaining,
            },
            severity="WARNING",
        )
    return False


@_counted_in_flight
async def handle_incoming_job(
    *,
    job_id: str,
    owner_mac: str,
    owner_user_label: str | None,
    printer_mac: str,
    printer_ip: str,
    body_path: str,
    mime: str,
    original_filename: str | None,
    page_count: int | None,
    redis_client,
    accepting_jobs: bool,
) -> PrintJob:
    raw, page_count = await asyncio.to_thread(
        _load_print_body, body_path, mime, page_count
    )
    body_bytes = len(raw)

    doc_name_hash = _hash_doc_name(original_filename)
    config = get_config()
    retention_hours = config.network.PRINTER_JOB_RETENTION_HOURS
    ttl_at = datetime.now(UTC) + timedelta(hours=retention_hours)

    job = PrintJob(
        job_id=job_id,
        owner_mac=owner_mac,
        owner_user_label=owner_user_label,
        printer_mac=printer_mac,
        mime=mime,
        bytes=body_bytes,
        doc_name_hash=doc_name_hash,
        page_count=page_count,
        ttl_expires_at=ttl_at,
    )

    await audit_logger.log_event(
        "printing:job_received",
        details={
            "job_id": job.job_id,
            "owner_mac": job.owner_mac,
            "owner_user_label": job.owner_user_label,
            "printer_mac": job.printer_mac,
            "mime": job.mime,
            "bytes": job.bytes,
            "doc_name_hash": job.doc_name_hash,
            "page_count": job.page_count,
        },
        severity="INFO",
    )

    if not accepting_jobs:
        job.state = "cancelled"
        job.failure_reason = "draining"
        await audit_logger.log_event(
            "printing:job_cancelled",
            details={
                "job_id": job.job_id,
                "cancelled_by": "system_on_mode_transition",
                "reason": "draining",
            },
            severity="WARNING",
        )
        return job

    if not await _reserve_print_job_quota(job, redis_client):
        return job
    if not await _persist_print_job_body(job, raw, redis_client):
        return job

    try:
        os.unlink(body_path)
    except OSError as exc:
        _logger.info(f"original body unlink failed for {job_id}: {exc!r}")

    await _forward_print_job(job, printer_ip, raw, redis_client)
    return job


def _load_print_body(
    body_path: str, mime: str, page_count: int | None
) -> tuple[bytes, int | None]:
    raw = b""
    try:
        with open(body_path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        _logger.warning(f"cannot read job body {body_path}: {exc!r}")
    if page_count is None:
        page_count = _extract_page_count(raw, mime)
    return raw, page_count


async def _reserve_print_job_quota(job: PrintJob, redis_client) -> bool:
    pages_for_quota = job.page_count or 1
    ok, kind = await reserve_quota(
        redis_client=redis_client,
        mac=job.owner_mac,
        pages_requested=pages_for_quota,
        bytes_requested=job.bytes,
    )
    if not ok:
        job.state = "failed"
        if kind == "redis_unreachable":
            job.failure_reason = "quota_check_failed"
            await audit_logger.log_event(
                "printing:job_failed",
                details={
                    "job_id": job.job_id,
                    "owner_mac": job.owner_mac,
                    "failure_reason": "quota_check_failed",
                    "stage": "quota",
                },
                severity="ERROR",
            )
        else:
            job.failure_reason = f"quota_exceeded:{kind}"
        await _persist_job_metadata(job=job, redis_client=redis_client)
        return False
    return True


async def _persist_print_job_body(job: PrintJob, raw: bytes, redis_client) -> bool:
    try:
        ciphertext = CryptoUtils.encrypt_data(raw)
        body_dir = _job_body_dir()
        body_dir.mkdir(parents=True, exist_ok=True)
        encrypted_path = body_dir / f"{job.job_id}.bin"
        encrypted_path.write_text(ciphertext, encoding="utf-8")
        job.encrypted_path = str(encrypted_path)
        job.state = "persisted"
        await audit_logger.log_event(
            "printing:job_persisted",
            details={
                "job_id": job.job_id,
                "encrypted_path": job.encrypted_path,
                "bytes": job.bytes,
            },
            severity="INFO",
        )
    except Exception as exc:  # noqa: BLE001
        job.state = "failed"
        job.failure_reason = f"persist:{exc!r}"
        await release_quota(
            redis_client=redis_client,
            mac=job.owner_mac,
            pages_to_release=job.page_count or 1,
            bytes_to_release=job.bytes,
        )
        await audit_logger.log_event(
            "printing:job_failed",
            details={
                "job_id": job.job_id,
                "failure_reason": job.failure_reason,
                "stage": "persist",
            },
            severity="ERROR",
        )
        await _persist_job_metadata(job=job, redis_client=redis_client)
        return False
    return True


async def _forward_print_job(
    job: PrintJob, printer_ip: str, raw: bytes, redis_client
) -> None:
    job.state = "forwarding"
    await _persist_job_metadata(job=job, redis_client=redis_client)
    forward_ok, status, latency_ms, ipp_status = await _forward(
        printer_ip=printer_ip, raw=raw, mime=job.mime
    )
    job.upstream_status = status
    job.upstream_ipp_status = ipp_status
    job.latency_ms = latency_ms
    if forward_ok:
        job.state = "completed"
        await audit_logger.log_event(
            "printing:job_forwarded",
            details={
                "job_id": job.job_id,
                "upstream_status": status,
                "upstream_ipp_status": ipp_status,
                "latency_ms": latency_ms,
                "bytes": job.bytes,
            },
            severity="INFO",
        )
    else:
        job.state = "failed"
        job.failure_reason = (
            f"forward_ipp_status:0x{ipp_status:04x}"
            if ipp_status is not None
            else (
                "forward_invalid_ipp_response"
                if status == 200
                else f"forward_upstream_status:{status}"
            )
        )
        await audit_logger.log_event(
            "printing:job_failed",
            details={
                "job_id": job.job_id,
                "failure_reason": job.failure_reason,
                "upstream_status": status,
                "upstream_ipp_status": ipp_status,
                "stage": "forward",
            },
            severity="ERROR",
        )

    await _persist_job_metadata(job=job, redis_client=redis_client)


def _forward_target(
    *, printer_ip: str, protocol: str, port: int = 631, path: str = "/ipp/print"
) -> tuple[str, ssl.SSLContext | None]:
    address = ipaddress.ip_address(printer_ip)
    host = f"[{address}]" if address.version == 6 else str(address)

    if protocol == "ipp_unsafe":
        return (f"http://{host}:{port}{path}", None)

    url = f"https://{host}:{port}{path}"
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    apply_strict_tls_options(ssl_ctx)
    if protocol == "ipps_verify":
        ssl_ctx.load_verify_locations(_PRINTER_CA_PATH)
        ssl_ctx.hostname_checks_common_name = False
    else:
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
    return (url, ssl_ctx)


def _print_job_prefix(uri: str, mime: str) -> bytes:
    if not re.fullmatch(r"[a-z0-9!#$&^_.+-]{1,127}/[a-z0-9!#$&^_.+-]{1,127}", mime):
        mime = "application/octet-stream"
    attributes = (
        (0x47, b"attributes-charset", b"utf-8"),
        (0x48, b"attributes-natural-language", b"en"),
        (0x45, b"printer-uri", uri.encode("ascii")),
        (0x49, b"document-format", mime.encode("ascii")),
    )
    prefix = bytearray(b"\x01\x01\x00\x02\x00\x00\x00\x01\x01")
    for tag, name, value in attributes:
        prefix.extend(struct.pack("!BH", tag, len(name)))
        prefix.extend(name)
        prefix.extend(struct.pack("!H", len(value)))
        prefix.extend(value)
    prefix.append(0x03)
    return bytes(prefix)


def _ipp_response_status(response: bytes, request_id: bytes) -> int | None:
    if len(response) < 10 or response[4:8] != request_id or response[8] != 0x01:
        return None
    offset = 9
    while offset < len(response):
        tag = response[offset]
        offset += 1
        if tag == 0x03:
            return (
                int.from_bytes(response[2:4], "big")
                if offset == len(response)
                else None
            )
        if tag < 0x10:
            continue
        if tag == 0x7F:
            offset += 4
        for _ in range(2):
            if offset + 2 > len(response):
                return None
            offset += 2 + int.from_bytes(response[offset : offset + 2], "big")
    return None


async def _forward(*, printer_ip: str, raw: bytes, mime: str) -> _ForwardResult:
    try:
        import aiohttp
    except ImportError:
        _logger.error("aiohttp not installed — cannot forward IPP")
        return _ForwardResult(False, None, None)

    config = get_config()
    protocol = config.network.PRINTER_UPSTREAM_PROTOCOL
    timeout_sec = config.network.PRINTER_FORWARD_TIMEOUT_SEC

    try:
        url, ssl_ctx = _forward_target(
            printer_ip=printer_ip,
            protocol=protocol,
            port=config.network.PRINTER_UPSTREAM_PORT,
            path=config.network.PRINTER_UPSTREAM_PATH,
        )
    except (OSError, ValueError) as exc:
        _logger.error(f"{protocol}: cannot configure the printer target: {exc!r}")
        return _ForwardResult(False, None, None)

    media_type = mime.partition(";")[0].strip().lower()
    if media_type != _IPP_MEDIA_TYPE:
        scheme = "ipps" if ssl_ctx is not None else "ipp"
        printer_uri = f"{scheme}:{url.split(':', 1)[1]}"
        raw = _print_job_prefix(printer_uri, media_type) + raw
    if len(raw) < 9:
        return _ForwardResult(False, None, None)
    connector = aiohttp.TCPConnector(ssl=ssl_ctx) if ssl_ctx is not None else None

    start = time.monotonic()
    try:
        timeout = aiohttp.ClientTimeout(total=float(timeout_sec))
        async with aiohttp.ClientSession(
            timeout=timeout, connector=connector
        ) as session:
            async with session.post(
                url,
                data=raw,
                headers={"Content-Type": _IPP_MEDIA_TYPE},
                allow_redirects=False,
            ) as resp:
                ipp_status = None
                if resp.status == 200 and resp.content_type == _IPP_MEDIA_TYPE:
                    response = bytearray()
                    async for chunk in resp.content.iter_chunked(4096):
                        if len(response) + len(chunk) > _MAX_IPP_RESPONSE:
                            break
                        response.extend(chunk)
                    else:
                        ipp_status = _ipp_response_status(bytes(response), raw[4:8])
                latency_ms = int((time.monotonic() - start) * 1000)
                accepted = ipp_status is not None and ipp_status <= 0x00FF
                return _ForwardResult(accepted, resp.status, latency_ms, ipp_status)
    except Exception as exc:  # noqa: BLE001
        latency_ms = int((time.monotonic() - start) * 1000)
        _logger.warning(f"IPP forward failed: {exc!r}")
        return _ForwardResult(False, None, latency_ms)


async def _persist_job_metadata(*, job: PrintJob, redis_client) -> None:
    try:
        pipe = redis_client.pipeline()
        key = print_job_key(job.job_id)
        pipe.hset(key, mapping=job.to_redis_dict())
        pipe.sadd(PRINT_JOBS_KEY, job.job_id)
        if job.ttl_expires_at is not None:
            ttl_seconds = max(
                int((job.ttl_expires_at - datetime.now(UTC)).total_seconds()),
                60,
            )
            pipe.expire(key, ttl_seconds)
        await pipe.execute()
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"job metadata persist failed for {job.job_id}: {exc!r}")


__all__ = [
    "drain_in_flight_jobs",
    "handle_incoming_job",
    "in_flight_count",
]
