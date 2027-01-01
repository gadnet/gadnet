from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import re
import ssl
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from ..infrastructure.logging.logger_factory import get_module_logger
from . import protocol as P
from . import service as S

if TYPE_CHECKING:
    from fastapi import WebSocket

_logger = get_module_logger(__name__)

MAX_START_LINE = 8192
MAX_HEADER_BYTES = 32768
MAX_HEADERS = 100
_CHUNK = 32768
_RENEW_BEFORE = timedelta(days=7)
_LEAF_VALIDITY_DAYS = 47
_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "upgrade",
    }
)
_STRIP_REQ_HEADERS = frozenset(
    {"x-forwarded-host", "x-forwarded-proto", "proxy-connection"}
)
_UPSTREAM_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)

_test_ssl_context_provider: Callable[[str], ssl.SSLContext | None] | None = None
_cert_locks: dict[str, asyncio.Lock] = {}


def normalise_upstream_host(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("upstream host must be a string")
    text = value.strip().lower().rstrip(".")
    if not text:
        return None
    if len(text) > 253 or not _UPSTREAM_HOST_RE.match(text):
        raise ValueError("upstream host must be a valid DNS hostname")
    return text


def local_tls_eligible(published_name: str | None) -> bool:
    if not published_name:
        return False
    name = published_name.strip().lower().rstrip(".")
    if len(name) > 253 or not P._PUBLIC_NAME.match(name):
        return False
    try:
        from ..network.dns_filter.local_records_models import (
            ALLOWED_LOCAL_TLDS,
            GADNET_NAMESPACE_SUFFIX,
            is_reserved_router_hostname,
        )

        if is_reserved_router_hostname(name):
            return False
        if name.endswith(GADNET_NAMESPACE_SUFFIX):
            return True
        last_label = name.rsplit(".", 1)[-1]
        last_two = ".".join(name.rsplit(".", 2)[-2:])
        return last_label in ALLOWED_LOCAL_TLDS or last_two in ALLOWED_LOCAL_TLDS
    except Exception:  # noqa: BLE001
        return False


def _proxy_cert_paths(published_name: str) -> tuple[Path, Path]:
    digest = hashlib.sha256(published_name.lower().encode("ascii")).hexdigest()[:24]
    cert_dir = S.state_dir() / "proxy-certs"
    return cert_dir / f"{digest}.pem", cert_dir / f"{digest}.key"


def _cert_has_san(leaf: x509.Certificate, hostname: str) -> bool:
    try:
        san = leaf.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound:
        return False
    target = hostname.lower()
    return any(name.lower() == target for name in san.get_values_for_type(x509.DNSName))


def _cached_cert_valid(cert_path: Path, key_path: Path, published_name: str) -> bool:
    if not (cert_path.exists() and key_path.exists()):
        return False
    try:
        from ..certificates.manager import chain_matches_current_ca

        certs = x509.load_pem_x509_certificates(cert_path.read_bytes())
        if not certs:
            return False
        leaf = certs[0]
        if not _cert_has_san(leaf, published_name):
            return False
        chain_ok, _reason = chain_matches_current_ca(str(cert_path))
        if not chain_ok:
            return False
        now = datetime.now(UTC)
        return (
            leaf.not_valid_before_utc <= now
            and leaf.not_valid_after_utc > now + _RENEW_BEFORE
        )
    except Exception:  # noqa: BLE001
        return False


def _internal_ca_available() -> bool:
    try:
        from ..core.config import get_config

        ca_dir = Path(get_config().security.CA_DIR)
        return (ca_dir / "intermediate_ca.crt").exists() and (
            ca_dir / "root_ca.crt"
        ).exists()
    except Exception:  # noqa: BLE001
        return False


def can_proxy_tls(published_name: str | None) -> bool:
    if not published_name or not local_tls_eligible(published_name):
        return False
    if _test_ssl_context_provider is not None:
        return True
    cert_path, key_path = _proxy_cert_paths(published_name)
    if _cached_cert_valid(cert_path, key_path, published_name):
        return True
    return _internal_ca_available()


def _build_server_ssl_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    from ..certificates.ssl_manager import STRICT_CIPHER_SUITES, STRICT_TLS_GROUPS

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_COMPRESSION
    with contextlib.suppress(Exception):
        ctx.set_ciphers(STRICT_CIPHER_SUITES)
    with contextlib.suppress(Exception):
        ctx.set_groups(STRICT_TLS_GROUPS)
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx


async def proxy_ssl_context(published_name: str) -> ssl.SSLContext | None:
    name = published_name.strip().lower().rstrip(".")
    if not local_tls_eligible(name):
        return None
    if _test_ssl_context_provider is not None:
        return _test_ssl_context_provider(name)
    lock = _cert_locks.setdefault(name, asyncio.Lock())
    async with lock:
        cert_path, key_path = _proxy_cert_paths(name)
        if await asyncio.to_thread(_cached_cert_valid, cert_path, key_path, name):
            try:
                return await asyncio.to_thread(
                    _build_server_ssl_context, cert_path, key_path
                )
            except Exception as exc:  # noqa: BLE001
                _logger.warning("federation proxy cert load failed: %s", exc)
                return None
        try:
            from ..certificates.internal_ca import get_internal_ca_manager

            cn = name if len(name) <= 64 else f"{name[:12]}.federation.lan"
            result = await get_internal_ca_manager().generate_server_certificate(
                common_name=cn,
                san_domains=[name],
                validity_days=_LEAF_VALIDITY_DAYS,
                include_default_sans=False,
                certificate_type="federation_proxy",
            )
            if not result.get("success"):
                _logger.warning(
                    "federation proxy cert issuance failed for %s: %s",
                    name,
                    "; ".join(map(str, result.get("errors") or ["?"])),
                )
                return None

            def _write_pair() -> None:
                cert_path.parent.mkdir(parents=True, exist_ok=True)
                key_path.write_text(result["private_key"], encoding="utf-8")
                with contextlib.suppress(OSError):
                    os.chmod(key_path, 0o640)
                cert_path.write_text(result["certificate"], encoding="utf-8")
                with contextlib.suppress(OSError):
                    os.chmod(cert_path, 0o644)

            await asyncio.to_thread(_write_pair)
            return await asyncio.to_thread(
                _build_server_ssl_context, cert_path, key_path
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning("federation proxy cert setup failed: %s", exc)
            return None


async def upgrade_client_tls(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    ssl_ctx: ssl.SSLContext,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    protocol = writer._protocol  # noqa: SLF001
    if getattr(protocol, "_client_connected_cb", None) is not None:
        await writer.start_tls(ssl_ctx)
    else:
        loop = asyncio.get_running_loop()
        await writer.drain()
        new_transport = await loop.start_tls(
            writer.transport, protocol, ssl_ctx, server_side=True
        )
        if new_transport is None:
            raise OSError("TLS upgrade returned no transport")
        writer._transport = new_transport  # noqa: SLF001
        if hasattr(protocol, "_replace_transport"):
            protocol._replace_transport(new_transport)  # noqa: SLF001
        else:
            protocol.connection_made(new_transport)
    reader._transport = writer.transport  # noqa: SLF001
    return reader, writer


def upstream_ssl_context(
    upstream_host: str, cert_sha256: str | None = None
) -> ssl.SSLContext:
    if cert_sha256:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.set_alpn_protocols(["http/1.1"])
    try:
        from ..core.config import get_config

        root_ca = Path(get_config().security.CA_DIR) / "root_ca.crt"
        if root_ca.exists():
            ctx.load_verify_locations(cafile=str(root_ca))
    except Exception:  # noqa: BLE001
        pass
    return ctx


def _authority(host: str, protocol: str, port: int) -> str:
    default = _DEFAULT_PORTS.get(protocol)
    display = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return display if default == port else f"{display}:{port}"


def _host_and_port(value: str, default_port: int) -> tuple[str, int] | None:
    raw = value.strip()
    if not raw or any(ord(c) < 33 or ord(c) > 126 for c in raw):
        return None
    try:
        parts = urlsplit(f"//{raw}")
    except ValueError:
        return None
    if (
        not parts.hostname
        or parts.path
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
    ):
        return None
    try:
        port = parts.port if parts.port is not None else default_port
    except ValueError:
        return None
    return parts.hostname.lower().rstrip("."), port


def _normalise_expected_host(
    expected_external_host: str | None, protocol: str, port: int
) -> str | None:
    if not expected_external_host:
        return None
    return _authority(
        expected_external_host.strip().lower().rstrip("."), protocol, port
    )


def _rewrite_origin_or_referer(
    value: str,
    *,
    external_host: str,
    upstream_scheme: str,
    upstream_authority: str,
    keep_path: bool,
) -> str:
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return value
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return value
    if parts.hostname.lower().rstrip(".") != external_host:
        return value
    if keep_path:
        return urlunsplit(
            (
                upstream_scheme,
                upstream_authority,
                parts.path,
                parts.query,
                parts.fragment,
            )
        )
    return f"{upstream_scheme}://{upstream_authority}"


def _rewrite_location(
    value: str,
    *,
    upstream_host: str,
    upstream_scheme: str,
    external_authority: str,
    upstream_port: int,
) -> str:
    raw = value.strip()
    if raw.startswith("//"):
        try:
            parts = urlsplit(f"{upstream_scheme}:{raw}")
        except ValueError:
            return value
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port or _DEFAULT_PORTS.get(upstream_scheme, 80)
        if host == upstream_host and port == upstream_port:
            return urlunsplit(
                (
                    upstream_scheme,
                    external_authority,
                    parts.path,
                    parts.query,
                    parts.fragment,
                )
            )
        return value
    try:
        parts = urlsplit(raw)
    except ValueError:
        return value
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return value
    host = parts.hostname.lower().rstrip(".")
    port = parts.port or _DEFAULT_PORTS.get(parts.scheme, 80)
    if host == upstream_host and port == upstream_port:
        return urlunsplit(
            (
                upstream_scheme,
                external_authority,
                parts.path,
                parts.query,
                parts.fragment,
            )
        )
    return value


def _rewrite_set_cookie(value: str, upstream_host: str) -> str:
    parts = [segment.strip() for segment in value.split(";")]
    if not parts:
        return value
    out = [parts[0]]
    up = upstream_host.lower().rstrip(".")
    for attr in parts[1:]:
        if not attr:
            continue
        k, sep, v = attr.partition("=")
        if sep and k.strip().lower() == "domain":
            dom = v.strip().lower().lstrip(".").rstrip(".")
            if dom and (up == dom or up.endswith("." + dom)):
                continue
        out.append(attr)
    return "; ".join(out)


def _header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    low = name.lower()
    return [v for k, v in headers if k.lower() == low]


def _parse_framing(headers: list[tuple[str, str]]) -> tuple[str, int | None]:
    cls = _header_values(headers, "content-length")
    tes = _header_values(headers, "transfer-encoding")
    if cls and tes:
        raise ValueError("both content-length and transfer-encoding")
    if tes:
        if len(tes) != 1 or tes[0].strip().lower() != "chunked":
            raise ValueError("unsupported transfer-encoding")
        return "chunked", None
    if cls:
        values = set()
        for item in cls:
            raw = item.strip()
            if not raw.isdigit():
                raise ValueError("invalid content-length")
            values.add(int(raw))
        if len(values) != 1:
            raise ValueError("conflicting content-length")
        return "length", next(iter(values))
    return "none", 0


def _is_upgrade(headers: list[tuple[str, str]]) -> bool:
    conn_tokens = {
        tok.strip().lower()
        for val in _header_values(headers, "connection")
        for tok in val.split(",")
    }
    return "upgrade" in conn_tokens and bool(_header_values(headers, "upgrade"))


def _wants_close(version: str, headers: list[tuple[str, str]]) -> bool:
    conn_tokens = {
        tok.strip().lower()
        for val in _header_values(headers, "connection")
        for tok in val.split(",")
    }
    if "close" in conn_tokens:
        return True
    if version.upper() == "HTTP/1.0" and "keep-alive" not in conn_tokens:
        return True
    return False


def _serialise_head(start_line: str, headers: list[tuple[str, str]]) -> bytes:
    lines = [start_line]
    for k, v in headers:
        if "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            raise ValueError("header injection")
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def _http_error(status: int, reason: str, detail: str = "") -> bytes:
    body = (detail or reason).encode("utf-8") + b"\n"
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"Cache-Control: no-store\r\n\r\n"
    ).encode("latin-1")
    return head + body


class _WsByteReader:

    def __init__(self, ws: WebSocket, touch: Callable[[], None]) -> None:
        self._ws = ws
        self._touch = touch
        self._buf = bytearray()
        self._eof = False

    async def _fill(self) -> bool:
        if self._eof:
            return False
        try:
            data = await self._ws.receive_bytes()
        except Exception:
            self._eof = True
            return False
        if not data:
            self._eof = True
            return False
        self._touch()
        self._buf.extend(data)
        return True

    async def read_head(self) -> bytes | None:
        while True:
            idx = self._buf.find(b"\r\n\r\n")
            if idx != -1:
                end = idx + 4
                if end > MAX_HEADER_BYTES + MAX_START_LINE:
                    raise ValueError("headers too large")
                raw = bytes(self._buf[:end])
                del self._buf[:end]
                return raw
            if len(self._buf) > MAX_HEADER_BYTES + MAX_START_LINE:
                raise ValueError("headers too large")
            if not await self._fill():
                if not self._buf:
                    return None
                raise ValueError("incomplete headers")

    async def read_exactly(self, n: int) -> bytes:
        while len(self._buf) < n:
            if not await self._fill():
                raise EOFError("unexpected eof")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def read_until_crlf(self, limit: int = MAX_START_LINE) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                end = idx + 2
                if end > limit:
                    raise ValueError("line too large")
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if len(self._buf) > limit:
                raise ValueError("line too large")
            if not await self._fill():
                raise EOFError("unexpected eof")

    async def read_available(self, size: int = _CHUNK) -> bytes:
        if self._buf:
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        if not await self._fill():
            return b""
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out


class _StreamByteReader:

    def __init__(self, reader: asyncio.StreamReader, touch: Callable[[], None]) -> None:
        self._reader = reader
        self._touch = touch
        self._buf = bytearray()
        self._eof = False

    async def _fill(self) -> bool:
        if self._eof:
            return False
        data = await self._reader.read(_CHUNK)
        if not data:
            self._eof = True
            return False
        self._touch()
        self._buf.extend(data)
        return True

    async def read_head(self) -> bytes | None:
        while True:
            idx = self._buf.find(b"\r\n\r\n")
            if idx != -1:
                end = idx + 4
                if end > MAX_HEADER_BYTES + MAX_START_LINE:
                    raise ValueError("headers too large")
                raw = bytes(self._buf[:end])
                del self._buf[:end]
                return raw
            if len(self._buf) > MAX_HEADER_BYTES + MAX_START_LINE:
                raise ValueError("headers too large")
            if not await self._fill():
                if not self._buf:
                    return None
                raise ValueError("incomplete headers")

    async def read_exactly(self, n: int) -> bytes:
        while len(self._buf) < n:
            if not await self._fill():
                raise EOFError("unexpected eof")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def read_until_crlf(self, limit: int = MAX_START_LINE) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                end = idx + 2
                if end > limit:
                    raise ValueError("line too large")
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if len(self._buf) > limit:
                raise ValueError("line too large")
            if not await self._fill():
                raise EOFError("unexpected eof")

    async def read_available(self, size: int = _CHUNK) -> bytes:
        if self._buf:
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        if not await self._fill():
            return b""
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out


def _parse_head(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    text = raw[:-4].decode("latin-1")
    lines = text.split("\r\n")
    if not lines or len(lines[0]) > MAX_START_LINE:
        raise ValueError("invalid start line")
    start_line = lines[0]
    header_lines = lines[1:]
    if len(header_lines) > MAX_HEADERS:
        raise ValueError("too many headers")
    headers: list[tuple[str, str]] = []
    for line in header_lines:
        if ":" not in line or line[0] in (" ", "\t"):
            raise ValueError("invalid header line")
        name, value = line.split(":", 1)
        name = name.strip()
        if not name or any(ord(c) <= 32 or ord(c) >= 127 for c in name):
            raise ValueError("invalid header name")
        headers.append((name, value.strip()))
    return start_line, headers


async def _forward_body(
    reader: _WsByteReader | _StreamByteReader,
    send: Callable[[bytes], Awaitable[None]],
    mode: str,
    length: int | None,
) -> None:
    if mode == "none":
        return
    if mode == "length":
        remaining = length or 0
        while remaining > 0:
            chunk = await reader.read_available(min(_CHUNK, remaining))
            if not chunk:
                raise EOFError("truncated body")
            await send(chunk)
            remaining -= len(chunk)
        return
    if mode == "chunked":
        while True:
            size_line = await reader.read_until_crlf()
            await send(size_line)
            size_token = size_line[:-2].split(b";", 1)[0].strip()
            try:
                size = int(size_token, 16)
            except ValueError as exc:
                raise ValueError("invalid chunk size") from exc
            if size < 0:
                raise ValueError("negative chunk size")
            if size == 0:
                while True:
                    trailer = await reader.read_until_crlf()
                    await send(trailer)
                    if trailer == b"\r\n":
                        return
            data = await reader.read_exactly(size + 2)
            if not data.endswith(b"\r\n"):
                raise ValueError("invalid chunk terminator")
            await send(data)
        return
    while chunk := await reader.read_available(_CHUNK):
        await send(chunk)


async def _open_upstream(
    service: Any,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if service.protocol == "https":
        pin = getattr(service, "upstream_cert_sha256", None)
        ctx = upstream_ssl_context(service.upstream_host, pin)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                service.target_host,
                service.port,
                ssl=ctx,
                server_hostname=service.upstream_host,
            ),
            10,
        )
        if pin:
            from ..browser.remote_transport import peer_matches_pin

            ssl_obj = writer.get_extra_info("ssl_object")
            if not peer_matches_pin(ssl_obj, pin):
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
                raise ssl.SSLError("Upstream certificate pin mismatch")
        return reader, writer
    return await asyncio.wait_for(
        asyncio.open_connection(service.target_host, service.port), 10
    )


async def _raw_pipe(
    ws_reader: _WsByteReader,
    ws: WebSocket,
    up_reader: _StreamByteReader,
    up_writer: asyncio.StreamWriter,
    touch: Callable[[], None],
) -> str:
    async def upload() -> None:
        while data := await ws_reader.read_available(_CHUNK):
            touch()
            up_writer.write(data)
            await asyncio.wait_for(up_writer.drain(), 30)

    async def download() -> None:
        while data := await up_reader.read_available(_CHUNK):
            touch()
            await asyncio.wait_for(ws.send_bytes(data), 30)

    tasks = {
        asyncio.create_task(upload()): "client_closed",
        asyncio.create_task(download()): "target_closed",
    }
    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    return next((tasks[t] for t in done if t in tasks), "closed")


async def proxy_http_stream(
    ws: WebSocket,
    service: Any,
    expected_external_host: str | None,
    judge_coro: Awaitable[str],
    touch: Callable[[], None],
) -> str:
    upstream_host = str(service.upstream_host).lower().rstrip(".")
    upstream_scheme = str(service.protocol)
    upstream_port = int(service.port)
    upstream_auth = _authority(upstream_host, upstream_scheme, upstream_port)
    ext_host = (
        expected_external_host.lower().rstrip(".")
        if expected_external_host
        else upstream_host
    )
    ext_auth = _authority(ext_host, upstream_scheme, upstream_port)
    default_port = _DEFAULT_PORTS.get(upstream_scheme, 80)

    async def send_ws(data: bytes) -> None:
        touch()
        await asyncio.wait_for(ws.send_bytes(data), 30)

    async def run_proxy() -> str:
        ws_reader = _WsByteReader(ws, touch)
        up_reader_raw: asyncio.StreamReader | None = None
        up_writer: asyncio.StreamWriter | None = None
        up_reader: _StreamByteReader | None = None
        try:
            while True:
                try:
                    raw_head = await ws_reader.read_head()
                except ValueError:
                    await send_ws(
                        _http_error(400, "Bad Request", "Malformed HTTP request")
                    )
                    return "protocol"
                if raw_head is None:
                    return "client_closed"
                try:
                    start_line, req_headers = _parse_head(raw_head)
                    parts = start_line.split(" ", 2)
                    if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                        raise ValueError("invalid request line")
                    method, _target, version = parts
                    req_mode, req_length = _parse_framing(req_headers)
                except ValueError:
                    await send_ws(
                        _http_error(400, "Bad Request", "Malformed HTTP request")
                    )
                    return "protocol"

                host_vals = _header_values(req_headers, "host")
                if len(host_vals) != 1:
                    await send_ws(
                        _http_error(400, "Bad Request", "Invalid Host header")
                    )
                    return "protocol"
                parsed_host = _host_and_port(host_vals[0], default_port)
                if parsed_host is None:
                    await send_ws(
                        _http_error(400, "Bad Request", "Invalid Host header")
                    )
                    return "protocol"
                if expected_external_host and parsed_host[0] != ext_host:
                    await send_ws(
                        _http_error(
                            421, "Misdirected Request", "Unexpected Host header"
                        )
                    )
                    return "misdirected"

                upgrade = _is_upgrade(req_headers)
                rewritten_req: list[tuple[str, str]] = [("Host", upstream_auth)]
                for k, v in req_headers:
                    low = k.lower()
                    if low == "host" or low in _STRIP_REQ_HEADERS:
                        continue
                    if low == "origin":
                        v = _rewrite_origin_or_referer(
                            v,
                            external_host=ext_host,
                            upstream_scheme=upstream_scheme,
                            upstream_authority=upstream_auth,
                            keep_path=False,
                        )
                    elif low == "referer":
                        v = _rewrite_origin_or_referer(
                            v,
                            external_host=ext_host,
                            upstream_scheme=upstream_scheme,
                            upstream_authority=upstream_auth,
                            keep_path=True,
                        )
                    rewritten_req.append((k, v))
                rewritten_req.append(("X-Forwarded-Proto", upstream_scheme))

                if up_writer is None or up_writer.is_closing():
                    try:
                        up_reader_raw, up_writer = await _open_upstream(service)
                        up_reader = _StreamByteReader(up_reader_raw, touch)
                    except (OSError, TimeoutError, ssl.SSLError):
                        await send_ws(
                            _http_error(
                                502, "Bad Gateway", "Upstream connection failed"
                            )
                        )
                        return "target_unavailable"

                assert up_writer is not None and up_reader is not None

                async def send_up(
                    data: bytes, _w: asyncio.StreamWriter = up_writer
                ) -> None:
                    touch()
                    _w.write(data)
                    await asyncio.wait_for(_w.drain(), 30)

                try:
                    await send_up(_serialise_head(start_line, rewritten_req))
                    await _forward_body(ws_reader, send_up, req_mode, req_length)
                except (OSError, TimeoutError, EOFError, ValueError):
                    await send_ws(
                        _http_error(502, "Bad Gateway", "Upstream write failed")
                    )
                    return "target_closed"

                while True:
                    try:
                        resp_raw = await up_reader.read_head()
                    except (OSError, TimeoutError, ValueError):
                        await send_ws(
                            _http_error(502, "Bad Gateway", "Upstream response invalid")
                        )
                        return "target_closed"
                    if resp_raw is None:
                        return "target_closed"
                    try:
                        resp_line, resp_headers = _parse_head(resp_raw)
                        rparts = resp_line.split(" ", 2)
                        if len(rparts) < 2 or not rparts[0].startswith("HTTP/1."):
                            raise ValueError("invalid status line")
                        status_code = int(rparts[1])
                    except ValueError:
                        await send_ws(
                            _http_error(502, "Bad Gateway", "Upstream response invalid")
                        )
                        return "target_closed"

                    rewritten_resp: list[tuple[str, str]] = []
                    for k, v in resp_headers:
                        low = k.lower()
                        if low == "location":
                            v = _rewrite_location(
                                v,
                                upstream_host=upstream_host,
                                upstream_scheme=upstream_scheme,
                                external_authority=ext_auth,
                                upstream_port=upstream_port,
                            )
                        elif low == "set-cookie":
                            v = _rewrite_set_cookie(v, upstream_host)
                        rewritten_resp.append((k, v))

                    await send_ws(_serialise_head(resp_line, rewritten_resp))

                    if status_code == 101 and upgrade:
                        return await _raw_pipe(
                            ws_reader, ws, up_reader, up_writer, touch
                        )
                    if 100 <= status_code < 200:
                        continue
                    break

                no_body = method.upper() == "HEAD" or status_code in (204, 304)
                if not no_body:
                    try:
                        resp_mode, resp_length = _parse_framing(resp_headers)
                    except ValueError:
                        return "target_closed"
                    if resp_mode == "none" and not _header_values(
                        resp_headers, "content-length"
                    ):
                        resp_mode = "eof"
                    try:
                        await _forward_body(up_reader, send_ws, resp_mode, resp_length)
                    except (OSError, TimeoutError, EOFError, ValueError):
                        return "target_closed"
                    if resp_mode == "eof":
                        return "target_closed"

                if _wants_close(version, req_headers) or _wants_close(
                    rparts[0], resp_headers
                ):
                    return "closed"
        finally:
            if up_writer is not None:
                up_writer.close()
                with contextlib.suppress(Exception):
                    await up_writer.wait_closed()

    proxy_task = asyncio.create_task(run_proxy())
    referee = asyncio.create_task(judge_coro)
    done, _ = await asyncio.wait(
        [proxy_task, referee], return_when=asyncio.FIRST_COMPLETED
    )
    for task in (proxy_task, referee):
        task.cancel()
    await asyncio.gather(proxy_task, referee, return_exceptions=True)
    if referee in done and not referee.cancelled() and referee.exception() is None:
        return str(referee.result())
    if (
        proxy_task in done
        and not proxy_task.cancelled()
        and proxy_task.exception() is None
    ):
        return str(proxy_task.result())
    return "closed"
