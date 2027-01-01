from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from api.core.config import get_config

_lock = asyncio.Lock()
_STATE_FILE = "device-enrollment.json"
_MAX_RESPONSE_BYTES = 16384


def enrollment_url() -> str:
    cfg = get_config().updates
    manifest = urlsplit(cfg.MANIFEST_URL)
    endpoint = urlsplit(
        getattr(cfg, "ENROLLMENT_URL", "")
        or urlunsplit(
            (manifest.scheme, manifest.netloc, "/api/v1/devices/enroll", "", "")
        )
    )
    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.username
        or endpoint.password
        or endpoint.query
        or endpoint.fragment
    ):
        raise ValueError(
            "Enrollment requires an HTTPS endpoint without credentials, query or fragment"
        )
    if (endpoint.hostname, endpoint.port or 443) != (
        manifest.hostname,
        manifest.port or 443,
    ):
        raise ValueError("Enrollment endpoint must use the configured manifest origin")
    if not getattr(cfg, "ALLOW_PRIVATE_MIRROR", False):
        try:
            address = ipaddress.ip_address(endpoint.hostname)
        except ValueError:
            pass
        else:
            if not address.is_global:
                raise ValueError(
                    "Private update servers require UPDATE_ALLOW_PRIVATE_MIRROR"
                )
    return endpoint.geturl()


def _state_path() -> Path:
    return Path(get_config().updates.STAGING_DIR) / _STATE_FILE


def read_status_evidence() -> tuple[dict[str, str], datetime | None]:
    endpoint = enrollment_url()
    disconnected = {"status": "disconnected", "server_url": endpoint}
    try:
        with _state_path().open("rb") as stream:
            raw = stream.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise ValueError("Oversized enrollment state")
            data = json.loads(raw)
            modified = datetime.fromtimestamp(os.fstat(stream.fileno()).st_mtime, UTC)
    except FileNotFoundError:
        return disconnected, None
    except (OSError, ValueError, OverflowError):
        return {"status": "unavailable", "server_url": endpoint}, None
    if not isinstance(data, dict):
        return {"status": "unavailable", "server_url": endpoint}, None
    if data.get("server_url") != endpoint:
        return disconnected, None
    result = {
        name: value
        for name, value in data.items()
        if name in {"status", "server_url", "fingerprint"} and isinstance(value, str)
    }
    return result, modified


def status() -> dict[str, str]:
    result, _modified = read_status_evidence()
    if result.get("status") == "unavailable":
        return {**result, "status": "disconnected"}
    return result


def _save(data: dict[str, str]) -> None:
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".enrollment-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(data, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _request_material() -> tuple[dict[str, str], str]:
    cfg = get_config().updates
    certificate = Path(cfg.DEVICE_CERT_PATH).read_bytes()
    cert = x509.load_pem_x509_certificate(certificate)
    key = serialization.load_pem_private_key(
        Path(cfg.DEVICE_KEY_PATH).read_bytes(), password=None
    )
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise ValueError("Device key must be P-256")
    public = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if public != cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        raise ValueError("Device certificate and key do not match")
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(cert.subject)
        .sign(key, hashes.SHA256())
    )
    return {
        "certificate": certificate.decode("ascii"),
        "csr": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    }, hashlib.sha256(public).hexdigest()


async def connect(code: str | None = None) -> dict[str, str | bool]:
    from api.certificates.device_identity import ensure_device_identity
    from api.certificates.internal_ca import InternalCAManager

    cfg = get_config().updates
    if not getattr(cfg, "ENABLED", True) or not cfg.ENROLLMENT_ENABLED:
        raise ValueError("Update-server registration is disabled")
    async with _lock:
        endpoint = enrollment_url()
        await asyncio.to_thread(_save, {"status": "pending", "server_url": endpoint})
        try:
            result = await ensure_device_identity(
                InternalCAManager(), server_enrollment=True
            )
            if not result["success"]:
                raise ValueError("Device identity could not be created")
            body, expected = await asyncio.to_thread(_request_material)
            if code:
                body = {**body, "code": code}
            timeout = aiohttp.ClientTimeout(total=cfg.ENROLLMENT_TIMEOUT_SECONDS)
            from api.updates.manifest import _make_connector

            async with aiohttp.ClientSession(
                timeout=timeout,
                trust_env=False,
                connector=_make_connector(cfg.ALLOW_PRIVATE_MIRROR),
            ) as session:
                async with session.post(
                    endpoint, json=body, allow_redirects=False
                ) as response:
                    if response.status != 200:
                        raise ValueError("Update server refused registration")
                    raw = bytearray()
                    async for chunk in response.content.iter_chunked(4096):
                        raw.extend(chunk)
                        if len(raw) > _MAX_RESPONSE_BYTES:
                            raise ValueError(
                                "Update server registration response is too large"
                            )
                    document = json.loads(raw)
            if (
                not isinstance(document, dict)
                or document.get("fingerprint") != expected
                or document.get("status") not in {"approved", "pending", "rejected"}
            ):
                raise ValueError("Invalid update-server registration response")
            if endpoint != enrollment_url():
                raise ValueError("Update-server settings changed during registration")
            saved = {
                "server_url": endpoint,
                "status": document["status"],
                "fingerprint": expected,
            }
            await asyncio.to_thread(_save, saved)
            if not code:
                return saved
            return {**saved, "code_accepted": document.get("code_accepted") is True}
        except (OSError, ValueError, aiohttp.ClientError, TimeoutError):
            await asyncio.to_thread(_save, {"status": "error", "server_url": endpoint})
            raise
        finally:
            from api.infrastructure.system.lbu_debounce import (
                schedule_lbu_commit_debounced,
            )

            schedule_lbu_commit_debounced("update server enrollment")


async def retry_if_authorized() -> None:
    cfg = get_config().updates
    if not getattr(cfg, "ENABLED", True) or not getattr(
        cfg, "ENROLLMENT_ENABLED", False
    ):
        return
    current = await asyncio.to_thread(status)
    if current.get("status") in {"pending", "error"}:
        await connect()
    elif current.get("status") == "approved":
        from api.certificates.device_identity import ensure_device_identity
        from api.certificates.internal_ca import InternalCAManager
        from api.infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

        result = await ensure_device_identity(
            InternalCAManager(), server_enrollment=True
        )
        if result.get("action") == "issued":
            schedule_lbu_commit_debounced("update server identity renewed")
