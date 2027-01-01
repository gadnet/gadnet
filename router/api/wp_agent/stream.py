from __future__ import annotations

import asyncio
import base64
import collections
import contextlib
import dataclasses
import functools
import json
import secrets
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from fastapi import APIRouter, Request, Response, WebSocket, WebSocketDisconnect, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from ..certificates.tls_peer import get_tls_peer_cert_pem
from ..core.config import WPAgentConfig
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.rate_limiting import (
    RateLimitStatus,
    redis_rate_limiter,
)
from ..network.utilities import get_client_ip
from . import store
from .errors import (
    WPAgentAuthError,
    WPAgentError,
    WPAgentForbiddenError,
    WPAgentNotFoundError,
    WPAgentStorageError,
    WPAgentValidationError,
)
from .host_settings import require_allowed_zone
from .ingest import ingest_heartbeat, ingest_telemetry_batch, parse_telemetry
from .models import (
    EnrollRequest,
    EnrollResponse,
    HeartbeatFrame,
    ReenrollRequest,
)
from .service import (
    enroll_agent_csr,
    promote_agent_cert,
    reenroll_agent_csr,
    verify_agent_cert,
    verify_pop_signature,
)

if TYPE_CHECKING:
    from starlette.requests import HTTPConnection

_logger = get_module_logger(__name__)
wp_agent_stream_router = APIRouter(prefix="/agent/v1", tags=["WP Agent"])


@dataclasses.dataclass
class TunnelHTTPResponse:

    status: int
    headers: dict[str, list[str]]
    body: bytes


@dataclasses.dataclass
class _PendingTunnel:
    future: asyncio.Future[TunnelHTTPResponse]
    max_response_bytes: int
    status: int = 0
    headers: dict[str, list[str]] = dataclasses.field(default_factory=dict)
    chunks: bytearray = dataclasses.field(default_factory=bytearray)
    started: bool = False


class _FrameWindow:

    def __init__(self) -> None:
        self._times: collections.deque[float] = collections.deque()

    def allow(self, now: float, limit: int) -> bool:
        while self._times and now - self._times[0] >= 60.0:
            self._times.popleft()
        if len(self._times) >= limit:
            return False
        self._times.append(now)
        return True


@dataclasses.dataclass
class AgentStreamHandle:

    ws: WebSocket
    write_lock: asyncio.Lock = dataclasses.field(default_factory=asyncio.Lock)
    pending_tunnels: dict[str, _PendingTunnel] = dataclasses.field(default_factory=dict)
    tunnel_slots: asyncio.Semaphore = dataclasses.field(
        default_factory=lambda: asyncio.Semaphore(16)
    )


class _StreamClosed(Exception):

    def __init__(self, code: int, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


class WPAgentTunnelError(WPAgentError):
    pass


_ACTIVE_STREAMS: dict[str, AgentStreamHandle] = {}
_HANDSHAKING = 0
_FEATURES = (
    "alert_details_v1",
    "inventory_v1",
    "posture_v1",
    "weblog_v1",
    "php_source_v1",
)
_TUNNEL_FRAMES = ("tunnel_resp", "tunnel_resp_chunk")
_stream_lock = asyncio.Lock()


def is_agent_connected(agent_id: str) -> bool:
    return agent_id in _ACTIVE_STREAMS


def _fail_pending_tunnels(handle: AgentStreamHandle, reason: str) -> None:
    for req_id, pending in list(handle.pending_tunnels.items()):
        handle.pending_tunnels.pop(req_id, None)
        if not pending.future.done():
            pending.future.set_exception(WPAgentTunnelError(reason))


async def close_agent_stream(agent_id: str, reason: str = "revoked") -> None:
    async with _stream_lock:
        handle = _ACTIVE_STREAMS.pop(agent_id, None)
    if handle is not None:
        _fail_pending_tunnels(handle, reason)
        with contextlib.suppress(Exception):
            await handle.ws.close(code=1008, reason=reason)


async def close_all_agent_streams(reason: str) -> None:
    for agent_id in list(_ACTIVE_STREAMS):
        await close_agent_stream(agent_id, reason)


async def send_tunnel_request(
    agent_id: str,
    *,
    method: str,
    path: str,
    query: str,
    headers: dict[str, str],
    body: bytes,
    timeout_s: int,
    max_frame_bytes: int,
    max_response_bytes: int,
) -> TunnelHTTPResponse:
    async with _stream_lock:
        handle = _ACTIVE_STREAMS.get(agent_id)
    if handle is None:
        raise WPAgentTunnelError("agent_offline")

    req_id = uuid4().hex
    fut: asyncio.Future[TunnelHTTPResponse] = asyncio.get_running_loop().create_future()
    pending = _PendingTunnel(future=fut, max_response_bytes=max_response_bytes)
    request = {
        "type": "tunnel_req",
        "req_id": req_id,
        "method": method,
        "path": path,
        "query": query,
        "headers": headers,
    }
    chunk_size = min(16384, max(2048, (max_frame_bytes - 2048) * 3 // 4))
    try:
        async with asyncio.timeout(timeout_s):
            await handle.tunnel_slots.acquire()
        try:
            handle.pending_tunnels[req_id] = pending
            async with asyncio.timeout(timeout_s):
                await _send_tunnel_frames(handle, request, body, chunk_size)
            return await asyncio.wait_for(fut, timeout=timeout_s)
        finally:
            handle.pending_tunnels.pop(req_id, None)
            handle.tunnel_slots.release()
    except TimeoutError as exc:
        raise WPAgentTunnelError("tunnel_timeout") from exc
    except WPAgentTunnelError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise WPAgentTunnelError("agent_disconnected") from exc


async def _send_tunnel_frames(
    handle: AgentStreamHandle, request: dict[str, Any], body: bytes, chunk_size: int
) -> None:
    chunks = [body[i : i + chunk_size] for i in range(0, len(body), chunk_size)] or [
        b""
    ]
    async with handle.write_lock:
        for seq, chunk in enumerate(chunks):
            head = (
                request
                if seq == 0
                else {
                    "type": "tunnel_req_chunk",
                    "req_id": request["req_id"],
                    "seq": seq,
                }
            )
            await handle.ws.send_json(
                {
                    **head,
                    "body_b64": base64.b64encode(chunk).decode("ascii"),
                    "more": seq < len(chunks) - 1,
                }
            )


def _handle_tunnel_response_frame(
    handle: AgentStreamHandle, payload: dict[str, Any]
) -> None:
    req_id = str(payload.get("req_id") or "")
    pending = handle.pending_tunnels.get(req_id)
    if pending is None or pending.future.done():
        return

    msg_type = payload.get("type")
    if msg_type == "tunnel_resp":
        err = payload.get("error")
        if err:
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_exception(WPAgentTunnelError(str(err)))
            return
        try:
            raw = base64.b64decode(str(payload.get("body_b64") or ""), validate=True)
        except ValueError:
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_exception(WPAgentTunnelError("bad_response_base64"))
            return
        if len(raw) > pending.max_response_bytes:
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_exception(WPAgentTunnelError("response_too_large"))
            return
        raw_headers = payload.get("headers") or {}
        norm_headers: dict[str, list[str]] = {}
        if isinstance(raw_headers, dict):
            for k, v in raw_headers.items():
                if isinstance(v, list):
                    norm_headers[str(k)] = [str(item) for item in v]
                elif isinstance(v, str):
                    norm_headers[str(k)] = [v]
        status_code = payload.get("status")
        pending.status = status_code if isinstance(status_code, int) else 502
        pending.headers = norm_headers
        pending.chunks.extend(raw)
        pending.started = True
        if not payload.get("more"):
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_result(
                TunnelHTTPResponse(
                    status=pending.status,
                    headers=pending.headers,
                    body=bytes(pending.chunks),
                )
            )
    elif msg_type == "tunnel_resp_chunk":
        if not pending.started:
            return
        try:
            raw = base64.b64decode(str(payload.get("body_b64") or ""), validate=True)
        except ValueError:
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_exception(WPAgentTunnelError("bad_response_base64"))
            return
        if len(pending.chunks) + len(raw) > pending.max_response_bytes:
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_exception(WPAgentTunnelError("response_too_large"))
            return
        pending.chunks.extend(raw)
        if not payload.get("more"):
            handle.pending_tunnels.pop(req_id, None)
            pending.future.set_result(
                TunnelHTTPResponse(
                    status=pending.status,
                    headers=pending.headers,
                    body=bytes(pending.chunks),
                )
            )


@functools.lru_cache(maxsize=4)
def _cert_sha256_cached(path: str, mtime_ns: int) -> str:
    from ..federation.handshake import pem_certificate_sha256

    return pem_certificate_sha256(Path(path).read_bytes())


def _own_server_cert_sha256(use_direct_cert: bool) -> str:
    if use_direct_cert:
        from ..core.config import IS_DEVELOPMENT, IS_WINDOWS, get_config

        if IS_WINDOWS or IS_DEVELOPMENT:
            cert_path = Path("./config/certs/server.pem")
        else:
            cert_path = Path(str(get_config().security.SERVER_CERT_PATH))
    else:
        from ..certificates.household_cert import household_tls_files

        cert_file, _ = household_tls_files()
        cert_path = Path(cert_file)
    st = cert_path.stat()
    return _cert_sha256_cached(str(cert_path), st.st_mtime_ns)


def _error_response(exc: WPAgentError) -> JSONResponse:
    if isinstance(exc, WPAgentAuthError):
        return JSONResponse(
            {"error": str(exc)}, status_code=status.HTTP_401_UNAUTHORIZED
        )
    if isinstance(exc, WPAgentForbiddenError):
        return JSONResponse({"error": str(exc)}, status_code=status.HTTP_403_FORBIDDEN)
    if isinstance(exc, WPAgentNotFoundError):
        return JSONResponse({"error": str(exc)}, status_code=status.HTTP_404_NOT_FOUND)
    if isinstance(exc, WPAgentValidationError):
        return JSONResponse(
            {"error": str(exc)}, status_code=status.HTTP_400_BAD_REQUEST
        )
    return JSONResponse(
        {"error": "wp_agent_error"}, status_code=status.HTTP_500_INTERNAL_SERVER_ERROR
    )


async def _read_bounded_json(request: Request, limit: int) -> dict[str, Any]:
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise WPAgentValidationError("payload_too_large")
    try:
        parsed = json.loads(buf.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise WPAgentValidationError("invalid_json") from exc
    if not isinstance(parsed, dict):
        raise WPAgentValidationError("invalid_json_object")
    return parsed


async def _check_rate_limit(
    request: Request,
    op: str,
    max_per_min: int,
    *,
    identifier_suffix: str | None = None,
    window_seconds: int = 60,
) -> Response | None:
    ip = get_client_ip(request) or "unknown"
    ident = (
        f"wp_agent:{op}:{identifier_suffix}"
        if identifier_suffix
        else f"wp_agent:{op}:{ip}"
    )
    try:
        res, _ = await redis_rate_limiter.check_rate_limit(
            identifier=ident,
            max_requests=max_per_min,
            window_seconds=window_seconds,
        )
        if res != RateLimitStatus.ALLOWED:
            return JSONResponse(
                {"error": "rate_limit_exceeded"},
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={
                    "Retry-After": str(window_seconds),
                    "Cache-Control": "no-store",
                },
            )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("wp-agent rate limiter unavailable: %s", exc)
    return None


async def _limit_by_ip(
    request: Request, op: str, cfg: WPAgentConfig
) -> Response | None:
    limit = cfg.WP_AGENT_ENROLL_RATE_LIMIT_PER_MIN
    if get_client_ip(request) in ("127.0.0.1", "::1"):
        limit *= 4
    return await _check_rate_limit(request, op, limit)


def _direct_source(connection: HTTPConnection) -> str | None:
    if not getattr(connection.app.state, "wp_agent_direct", False):
        return None
    return connection.client.host if connection.client else ""


def _extract_bearer_token(request: Request) -> str | None:
    auth = (request.headers.get("authorization") or "").strip()
    if not auth.lower().startswith("bearer "):
        return None
    token = auth[7:].strip()
    return token or None


@wp_agent_stream_router.post(
    "/enroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_201_CREATED,
)
async def enroll_endpoint(request: Request) -> Response:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        return JSONResponse(
            {"error": "wp_agent_disabled"},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    limited = await _limit_by_ip(request, "enroll", cfg)
    if limited is not None:
        return limited
    token = _extract_bearer_token(request)
    if not token:
        return JSONResponse(
            {"error": "missing_enrollment_token"},
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"Cache-Control": "no-store"},
        )
    token_id = token.split(".", 1)[0][:32]
    tok_limited = await _check_rate_limit(
        request,
        "enroll_tok",
        cfg.WP_AGENT_ENROLL_RATE_LIMIT_PER_MIN,
        identifier_suffix=token_id,
    )
    if tok_limited is not None:
        return tok_limited
    try:
        raw = await _read_bounded_json(
            request, min(16384, cfg.WP_AGENT_MAX_FRAME_BYTES)
        )
        body = EnrollRequest.model_validate(raw)
        result = await enroll_agent_csr(token, body.csr_pem, _direct_source(request))
    except ValidationError:
        return JSONResponse(
            {"error": "invalid_enroll_payload"},
            status_code=status.HTTP_400_BAD_REQUEST,
            headers={"Cache-Control": "no-store"},
        )
    except WPAgentError as exc:
        return _error_response(exc)
    return JSONResponse(
        result.model_dump(),
        status_code=status.HTTP_201_CREATED,
        headers={"Cache-Control": "no-store"},
    )


@wp_agent_stream_router.post(
    "/reenroll",
    response_model=EnrollResponse,
    status_code=status.HTTP_200_OK,
)
async def reenroll_endpoint(request: Request) -> Response:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        return JSONResponse(
            {"error": "wp_agent_disabled"},
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    limited = await _limit_by_ip(request, "reenroll", cfg)
    if limited is not None:
        return limited
    try:
        raw = await _read_bounded_json(
            request, min(16384, cfg.WP_AGENT_MAX_FRAME_BYTES)
        )
        body = ReenrollRequest.model_validate(raw)
        peer_pem = get_tls_peer_cert_pem(request)
        if peer_pem:
            agent_id, cert_obj = await verify_agent_cert(peer_pem)
        else:
            if not (body.cert_pem and body.nonce and body.timestamp and body.signature):
                raise WPAgentAuthError("missing_client_proof")
            agent_id, cert_obj = await verify_agent_cert(body.cert_pem)
            use_direct = bool(getattr(request.app.state, "wp_agent_direct", False))
            server_sha = _own_server_cert_sha256(use_direct_cert=use_direct)
            verify_pop_signature(
                cert_obj,
                agent_id=agent_id,
                nonce_b64=body.nonce,
                server_cert_sha256=server_sha,
                ts_iso=body.timestamp,
                sig_b64=body.signature,
            )
            if not await store.consume_reenroll_nonce(agent_id, body.nonce):
                raise WPAgentAuthError("reenroll_nonce_replayed")
        agent_limited = await _check_rate_limit(
            request,
            "reenroll_agent",
            cfg.WP_AGENT_REENROLL_RATE_LIMIT_PER_HOUR,
            identifier_suffix=agent_id,
            window_seconds=3600,
        )
        if agent_limited is not None:
            return agent_limited
        result = await reenroll_agent_csr(
            agent_id,
            str(cert_obj.serial_number),
            body.csr_pem,
            _direct_source(request),
        )
    except ValidationError:
        return JSONResponse(
            {"error": "invalid_reenroll_payload"},
            status_code=status.HTTP_400_BAD_REQUEST,
            headers={"Cache-Control": "no-store"},
        )
    except WPAgentError as exc:
        return _error_response(exc)
    return JSONResponse(
        result.model_dump(),
        status_code=status.HTTP_200_OK,
        headers={"Cache-Control": "no-store"},
    )


async def _report_refused_frame(
    agent_id: str, frame_type: str, exc: ValidationError
) -> None:
    rules = sorted(
        {
            f"{'.'.join(str(p) for p in e['loc'])}: {e['type']}"
            for e in exc.errors(
                include_input=False, include_url=False, include_context=False
            )
        }
    )[:8]
    _logger.warning("wp-agent %s: %s frame refused: %s", agent_id, frame_type, rules)
    if await store.acquire_event_cooldown(agent_id, "frame_refused"):
        await audit_logger.log_security_event(
            event_type="wp_agent_frame_refused",
            severity="medium",
            details={"agent_id": agent_id, "frame_type": frame_type, "rules": rules},
        )


def _parse_frame(raw_text: str, max_bytes: int) -> dict[str, Any] | str:
    if len(raw_text.encode("utf-8", "surrogatepass")) > max_bytes:
        return "frame_too_large"
    try:
        payload = json.loads(raw_text)
    except (ValueError, RecursionError):
        return "invalid_json"
    return payload if isinstance(payload, dict) else "invalid_json_object"


async def _handle_stream_message(
    handle: AgentStreamHandle, agent_id: str, raw_text: str, max_bytes: int
) -> None:
    await _dispatch_frame(handle, agent_id, _parse_frame(raw_text, max_bytes))


async def _dispatch_frame(
    handle: AgentStreamHandle, agent_id: str, payload: dict[str, Any] | str
) -> None:
    ws = handle.ws
    if isinstance(payload, str):
        async with handle.write_lock:
            await ws.send_json({"type": "error", "error": payload})
        return
    msg_type = payload.get("type")
    if msg_type in _TUNNEL_FRAMES:
        _handle_tunnel_response_frame(handle, payload)
        return
    try:
        if msg_type == "heartbeat":
            frame = HeartbeatFrame.model_validate(payload)
            await ingest_heartbeat(agent_id, frame)
            async with handle.write_lock:
                await ws.send_json({"type": "ack", "seq": frame.seq})
        elif msg_type == "telemetry_batch":
            batch, rejected = parse_telemetry(payload)
            if rejected:
                _logger.warning(
                    "wp-agent %s: %d items left out: %s",
                    agent_id,
                    len(rejected),
                    ", ".join(sorted(set(rejected))[:8]),
                )
            accepted = await ingest_telemetry_batch(agent_id, batch, rejected)
            async with handle.write_lock:
                await ws.send_json(
                    {"type": "ack", "seq": batch.seq, "accepted_alerts": accepted}
                )
        else:
            async with handle.write_lock:
                await ws.send_json(
                    {"type": "error", "error": "unsupported_message_type"}
                )
    except ValidationError as exc:
        await _report_refused_frame(agent_id, str(msg_type), exc)
        async with handle.write_lock:
            await ws.send_json({"type": "error", "error": "schema_validation_failed"})
    except (WPAgentForbiddenError, WPAgentNotFoundError):
        raise
    except WPAgentError as exc:
        async with handle.write_lock:
            await ws.send_json({"type": "error", "error": str(exc)})


@contextlib.contextmanager
def _handshake_slot(limit: int) -> Iterator[None]:
    global _HANDSHAKING
    if limit <= _HANDSHAKING:
        raise _StreamClosed(1013, "too_many_handshakes")
    _HANDSHAKING += 1
    try:
        yield
    finally:
        _HANDSHAKING -= 1


async def _receive_text(ws: WebSocket, timeout_s: float) -> str:
    try:
        text = await asyncio.wait_for(ws.receive_text(), timeout=timeout_s)
    except KeyError:
        text = None
    if not isinstance(text, str):
        raise _StreamClosed(1003, "text_frames_only")
    return text


async def _authenticate_stream(ws: WebSocket, cfg: WPAgentConfig) -> tuple[str, str]:
    use_direct = bool(getattr(ws.app.state, "wp_agent_direct", False))
    server_cert_sha = _own_server_cert_sha256(use_direct_cert=use_direct)
    nonce_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    await ws.send_json(
        {"type": "challenge", "nonce": nonce_b64, "ts": datetime.now(UTC).isoformat()}
    )

    auth_msg = _parse_frame(
        await _receive_text(ws, cfg.WP_AGENT_HANDSHAKE_TIMEOUT_SECONDS), 16384
    )
    if auth_msg == "frame_too_large":
        raise _StreamClosed(1009, "auth_frame_too_large")
    if isinstance(auth_msg, str) or auth_msg.get("type") != "auth":
        raise _StreamClosed(1008, "auth_required")
    cert_pem = str(auth_msg.get("cert_pem") or "")
    sig_b64 = str(auth_msg.get("signature") or "")
    ts_iso = str(auth_msg.get("ts") or "")
    if not cert_pem or not sig_b64 or not ts_iso:
        raise _StreamClosed(1008, "incomplete_auth")

    agent_id, cert_obj = await verify_agent_cert(cert_pem)
    verify_pop_signature(
        cert_obj,
        agent_id=agent_id,
        nonce_b64=nonce_b64,
        server_cert_sha256=server_cert_sha,
        ts_iso=ts_iso,
        sig_b64=sig_b64,
    )
    source_ip = _direct_source(ws)
    if source_ip is not None:
        record = await store.get_agent(agent_id)
        if record is None:
            raise _StreamClosed(1008, "agent_not_active")
        await require_allowed_zone(record, source_ip)
    await promote_agent_cert(agent_id, str(cert_obj.serial_number))
    return agent_id, cert_pem


async def _register_stream(
    agent_id: str, handle: AgentStreamHandle, max_streams: int
) -> None:
    async with _stream_lock:
        if not WPAgentConfig().WP_AGENT_ENABLED:
            raise _StreamClosed(1008, "disabled")
        if len(_ACTIVE_STREAMS) >= max_streams and agent_id not in _ACTIVE_STREAMS:
            raise _StreamClosed(1013, "too_many_streams")
        old_handle = _ACTIVE_STREAMS.get(agent_id)
        _ACTIVE_STREAMS[agent_id] = handle
    if old_handle is not None:
        _fail_pending_tunnels(old_handle, "replaced")
        with contextlib.suppress(Exception):
            await old_handle.ws.close(code=1000, reason="replaced")


async def _unregister_stream(agent_id: str, handle: AgentStreamHandle) -> None:
    _fail_pending_tunnels(handle, "agent_disconnected")
    async with _stream_lock:
        if _ACTIVE_STREAMS.get(agent_id) is handle:
            _ACTIVE_STREAMS.pop(agent_id, None)


async def _serve_stream(
    handle: AgentStreamHandle, agent_id: str, cert_pem: str, cfg: WPAgentConfig
) -> None:
    async with handle.write_lock:
        await handle.ws.send_json(
            {"type": "ready", "agent_id": agent_id, "features": list(_FEATURES)}
        )
    clock = asyncio.get_running_loop().time
    started_at = last_recheck = clock()
    reports, tunnel = _FrameWindow(), _FrameWindow()

    while True:
        now = clock()
        if now - started_at > cfg.WP_AGENT_STREAM_MAX_SECONDS:
            raise _StreamClosed(1000, "max_lifetime")
        if now - last_recheck >= cfg.WP_AGENT_STREAM_RECHECK_SECONDS:
            await verify_agent_cert(cert_pem)
            last_recheck = now
        try:
            raw_text = await _receive_text(handle.ws, cfg.WP_AGENT_STREAM_IDLE_SECONDS)
        except TimeoutError as exc:
            raise _StreamClosed(1000, "idle_timeout") from exc

        payload = _parse_frame(raw_text, cfg.WP_AGENT_MAX_FRAME_BYTES)
        if isinstance(payload, dict) and payload.get("type") in _TUNNEL_FRAMES:
            if not tunnel.allow(clock(), cfg.WP_AGENT_TUNNEL_MAX_FRAMES_PER_MIN):
                _logger.warning("wp-agent %s hit the tunnel frame limit", agent_id)
                _fail_pending_tunnels(handle, "tunnel_rate_limited")
                raise _StreamClosed(1008, "tunnel_rate_limited")
        elif not reports.allow(clock(), cfg.WP_AGENT_MAX_FRAMES_PER_MIN):
            await audit_logger.log_security_event(
                event_type="wp_agent_rate_limited",
                severity="high",
                details={
                    "agent_id": agent_id,
                    "max_frames_per_min": cfg.WP_AGENT_MAX_FRAMES_PER_MIN,
                },
            )
            raise _StreamClosed(1008, "rate_limited")
        await _dispatch_frame(handle, agent_id, payload)


@wp_agent_stream_router.websocket("/stream")
async def agent_stream_ws(ws: WebSocket) -> None:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        await ws.close(code=1008, reason="disabled")
        return

    agent_id = ""
    handle = AgentStreamHandle(
        ws=ws, tunnel_slots=asyncio.Semaphore(cfg.WP_AGENT_TUNNEL_MAX_CONCURRENT)
    )
    try:
        with _handshake_slot(cfg.WP_AGENT_MAX_HANDSHAKES):
            await ws.accept()
            agent_id, cert_pem = await _authenticate_stream(ws, cfg)
            await _register_stream(agent_id, handle, cfg.WP_AGENT_MAX_STREAMS)
        await _serve_stream(handle, agent_id, cert_pem, cfg)
    except WebSocketDisconnect:
        return
    except _StreamClosed as exc:
        with contextlib.suppress(Exception):
            await ws.close(code=exc.code, reason=exc.reason)
    except WPAgentStorageError as exc:
        _logger.error("wp-agent stream closed, report not stored: %s", exc)
        with contextlib.suppress(Exception):
            await ws.close(code=1011, reason="storage_unavailable")
    except (WPAgentError, ValueError, TimeoutError) as exc:
        _logger.warning("wp-agent stream closed: %s", exc)
        with contextlib.suppress(Exception):
            await ws.close(code=1008, reason="unauthorized")
    finally:
        if agent_id:
            await _unregister_stream(agent_id, handle)


__all__ = [
    "AgentStreamHandle",
    "TunnelHTTPResponse",
    "WPAgentTunnelError",
    "close_agent_stream",
    "close_all_agent_streams",
    "is_agent_connected",
    "send_tunnel_request",
    "wp_agent_stream_router",
]
