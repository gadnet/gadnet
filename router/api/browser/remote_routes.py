from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import secrets
import time
from collections.abc import Callable, Coroutine
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request, WebSocket
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.websockets import WebSocketDisconnect

from api.browser.schemas import (
    BrowserCallStateResponse,
    PostureReportResponse,
    PostureSettingsResponse,
    RemoteBootstrapResponse,
    RemoteCallHitResponse,
    RemoteCallStatus,
    RemoteResourcesResponse,
    RemoteSuccessResponse,
    RemoteTokenResponse,
    RemoteUnlockGranted,
    RemoteUnlockPending,
    RemoteUnlockRequestResponse,
    RemoteUnlockRequestsResponse,
    RemoteUnlockTicket,
)
from api.infrastructure.errors.responses import media_response

from ..auth.security_lock import security_lock
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.body_size import decode_request_json
from .remote_admission import snapshot
from .remote_config import (
    TRANSPORT_KEY,
    device_grant_max_hours,
    get_settings,
    idle_seconds,
    list_resources,
    max_streams,
    recheck_failure_ticks,
    resource_key,
    sensitive_session_seconds,
    snapshot_ttl_seconds,
    stream_max_seconds,
    streams_per_app,
)
from .remote_mux import MuxError
from .remote_policy import RemoteRefused, admit

__all__ = ["TRANSPORT_KEY", "remote_router", "remote_token_router"]

_logger = get_module_logger(__name__)
remote_router = APIRouter(prefix="/browser/remote", tags=["Browser Remote Access"])
remote_token_router = APIRouter(tags=["Browser Remote Access"])


@remote_router.get(
    "/posture",
    responses={200: {"model": PostureSettingsResponse}},
)
async def remote_posture_settings(request: Request):
    from .routes import browser_posture_settings

    return await browser_posture_settings(request)


@remote_router.post(
    "/posture",
    responses={200: {"model": PostureReportResponse}},
)
async def remote_posture_report(request: Request, payload: dict):
    from .routes import browser_posture

    return await browser_posture(request, payload)


TOKEN_PREFIX = "browser:remote:token:"
GRANT_PREFIX = "browser:remote:grant:"
PENDING_PREFIX = "browser:remote:pending:"
TICKET_PREFIX = "browser:remote:ticket:"
TICKET_USED_PREFIX = "browser:remote:ticket-used:"
RESULT_PREFIX = "browser:remote:result:"
SESSION_TOKENS_PREFIX = "browser:remote:session_tokens:"
SESSION_GRANTS_PREFIX = "browser:remote:session_grants:"
_ADD_REMOTE_INDEX = """-- Browser remote access index
redis.call('SADD', KEYS[1], ARGV[1])
local remaining = redis.call('PTTL', KEYS[1])
local lifetime = tonumber(ARGV[2]) * 1000
if remaining < lifetime then
    redis.call('PEXPIRE', KEYS[1], lifetime)
end
return 1
"""
TOKEN_TTL = 300
TICKET_TTL = 120
GRANT_MODES = ("app", "device")
_streams: dict[str, int] = {}
_mux_connections = 0
_open: dict[int, _OpenStream] = {}
_recheck_task: asyncio.Task | None = None
_POLICY_CLOSE_REASONS = (
    "revoked",
    "resource_changed",
    "resource_unavailable",
    "lease_unavailable",
    "lease_state_unavailable",
    "recheck_failed",
    "idle",
    "session_limit",
    "lifetime",
)
_CODE_RE = re.compile(r"[a-z0-9_]{1,120}")


class _OpenStream:

    __slots__ = (
        "admitted",
        "cancel",
        "failures",
        "key_thumbprint",
        "last",
        "reason",
        "resource_id",
        "session_id",
    )

    def __init__(
        self, session_id: str, resource_id: str, admitted: dict, *, key_thumbprint: str
    ) -> None:
        self.session_id = session_id
        self.key_thumbprint = key_thumbprint
        self.resource_id = resource_id
        self.admitted = admitted
        self.cancel = asyncio.Event()
        self.reason = ""
        self.last = time.monotonic()
        self.failures = 0

    def close(self, reason: str) -> None:
        self.reason = reason
        self.cancel.set()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


async def _audit(
    action: str, username: str | None, details: dict[str, Any] | None = None
) -> None:
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_event(
            "browser_remote:" + action,
            username=username,
            details=details or {},
            severity="INFO",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("remote audit %s not written: %s", action, type(exc).__name__)


def _reason(exc: BaseException) -> str:
    if isinstance(exc, HTTPException):
        return str(exc.detail or exc.status_code)
    if isinstance(exc, (RemoteRefused, MuxError)):
        return str(exc.args[0]) if exc.args else "refused"
    if isinstance(
        exc, WebSocketDisconnect | ConnectionError | asyncio.IncompleteReadError
    ):
        return "closed"
    if isinstance(exc, TimeoutError):
        return "send_timeout"
    return type(exc).__name__


def _code(value: str, fallback: str) -> str:
    return value if _CODE_RE.fullmatch(value) else fallback


def _router_load() -> int:
    return sum(_streams.values()) + _mux_connections


async def _refuse_before_accept(ws: WebSocket, exc: BaseException) -> str:
    headers: dict[str, str] = {}
    if isinstance(exc, HTTPException):
        status = exc.status_code
        code = _code(str(exc.detail or ""), "refused")
        headers.update(exc.headers or {})
    elif isinstance(exc, OSError):
        status, code = 502, "device_unreachable"
    else:
        status, code = 500, "internal_error"
    headers["Cache-Control"] = "no-store"
    try:
        await ws.send_denial_response(
            JSONResponse({"error": code}, status_code=status, headers=headers)
        )
    except RuntimeError:
        try:
            await ws.close(code=1008)
        except Exception:  # noqa: BLE001
            pass
    except Exception:  # noqa: BLE001
        pass
    return code


async def _close_accepted(ws: WebSocket, reason: str) -> None:
    if reason == "closed":
        code, text = 1000, "closed"
    else:
        code, text = 4000, _code(reason, "internal_error")
    try:
        await ws.close(code=code, reason=text)
    except Exception:  # noqa: BLE001
        pass


async def identity(request):
    from ..core.database import db
    from . import store

    auth = request.headers.get("Authorization", "")
    if len(auth) > 512:
        raise HTTPException(401, "unknown_key")
    scheme, _, token = auth.partition(" ")
    scheme = scheme.lower()
    if scheme != "dpop" or not token:
        raise HTTPException(
            401, "paired_browser_required", headers={"WWW-Authenticate": "DPoP"}
        )
    if getattr(request.app.state, "remote_browser", False):
        resolved = await db.get(TOKEN_PREFIX + digest(token))
    else:
        try:
            resolved = await store.verify_tunnel_token(token, request.client.host)
        except store.TokenAddressMismatch as exc:
            raise HTTPException(401, "token_ip_mismatch") from exc
    if not isinstance(resolved, dict):
        raise HTTPException(401, "unknown_key")
    session = await key_identity(request, access_token=token, require_ath=True)
    if session["session_id"] != resolved.get("session_id") or not _matches_session_key(
        resolved, session
    ):
        raise HTTPException(401, "wrong_app_key")
    return session


async def key_identity(
    request,
    access_token: str | None = None,
    require_ath: bool = False,
    expected_body_hash: str | None = None,
):
    from ..core.database import db
    from . import store
    from .dpop import DPoPError, dpop_header, verify_proof

    canonical = (
        str(request.url).replace("wss://", "https://").replace("ws://", "http://")
    )
    try:
        proof = verify_proof(
            dpop_header(request),
            method=getattr(request, "method", "GET"),
            url=canonical,
            skew_seconds=store.dpop_skew_seconds(),
            access_token=access_token,
            require_ath=require_ath,
        )
    except DPoPError as exc:
        raise HTTPException(
            401,
            "invalid_dpop_proof",
            headers={"WWW-Authenticate": 'DPoP error="invalid_dpop_proof"'},
        ) from exc
    if expected_body_hash is not None:
        import hmac

        presented_hash = proof["claims"].get("body_sha256")
        if not isinstance(presented_hash, str) or not hmac.compare_digest(
            presented_hash, expected_body_hash
        ):
            raise HTTPException(401, "report_body_mismatch")
    session = await store.session_by_thumbprint(proof["thumbprint"])
    if not session or session.get("revoked"):
        raise HTTPException(401, "wrong_app_key")
    sid = session["session_id"]
    if not await store.nonce_matches(sid, proof["claims"].get("nonce")):
        raise HTTPException(
            401,
            "use_dpop_nonce",
            headers={
                "DPoP-Nonce": await store.new_nonce(sid),
                "WWW-Authenticate": 'DPoP error="use_dpop_nonce"',
            },
        )
    if not await store.consume_jti(
        proof["claims"]["jti"], ttl=2 * store.dpop_skew_seconds() + 60
    ):
        raise HTTPException(401, "proof_replayed")
    user = await db.get_user_by_username(session["username"])
    if (
        not user
        or not user.get("is_active", True)
        or str(user.get("uuid")) != session.get("user_uuid")
    ):
        raise HTTPException(403, "identity_unavailable")
    return session


async def _persist_indexed_remote_record(
    key: str, index: str, entry_digest: str, record: dict, ttl: int, error: str
) -> None:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS
    from ..core.database import db

    await db.sadd(index, entry_digest)
    if not await db.sismember(index, entry_digest):
        raise HTTPException(503, error)
    if await db.set(key, record, expire=ttl) is not True:
        raise HTTPException(503, error)
    if not (IS_DEVELOPMENT or IS_WINDOWS):
        updated = await db.execute_lua(
            _ADD_REMOTE_INDEX, [index], [entry_digest, str(ttl)]
        )
        if updated != 1:
            raise HTTPException(503, error)


async def _rollback_indexed_remote_record(
    key: str, index: str, entry_digest: str
) -> None:
    from ..core.database import db

    if await db.delete_confirmed(key, file_first=True) is True:
        await db.srem(index, entry_digest)


async def _withdraw_pending_unlock(database, session_id: str, *, strict: bool) -> None:
    key = PENDING_PREFIX + session_id
    if not strict:
        await database.delete(key)
        return
    (ticket_digest,) = await database.mget_confirmed_records([key])
    if ticket_digest is not None:
        if not isinstance(ticket_digest, str) or not re.fullmatch(
            r"[0-9a-f]{64}", ticket_digest
        ):
            raise RuntimeError("Browser pending unlock pointer is invalid")
        for prefix in (TICKET_PREFIX, RESULT_PREFIX):
            if (
                await database.delete_confirmed(prefix + ticket_digest, file_first=True)
                is not True
            ):
                raise RuntimeError("Browser unlock record withdrawal incomplete")
    if await database.delete_confirmed(key, file_first=True) is not True:
        raise RuntimeError("Browser pending unlock withdrawal incomplete")


async def revoke_remote_for_session(session_id: str, *, strict: bool = False) -> None:
    close_remote_streams(session_id)

    async with security_lock(f"browser-remote-access:{session_id}"):
        await _withdraw_remote_records(session_id, strict=strict)


def close_remote_streams(session_id: str, *, key_thumbprint: str | None = None) -> None:
    for open_stream in list(_open.values()):
        if open_stream.session_id == session_id and (
            key_thumbprint is None or open_stream.key_thumbprint == key_thumbprint
        ):
            open_stream.close("revoked")


async def _withdraw_remote_records(session_id: str, *, strict: bool) -> None:
    from ..core.database import db
    from .store import _withdraw_indexed_access

    error = None
    for prefix, index in (
        (TOKEN_PREFIX, SESSION_TOKENS_PREFIX),
        (GRANT_PREFIX, SESSION_GRANTS_PREFIX),
    ):
        try:
            await _withdraw_indexed_access(
                db, index + session_id, (prefix,), strict=strict
            )
        except Exception as exc:
            if not strict:
                raise
            error = error or exc
    try:
        await _withdraw_pending_unlock(db, session_id, strict=strict)
    except Exception as exc:
        if not strict:
            raise
        error = error or exc
    if error is not None:
        raise RuntimeError("Remote browser access withdrawal incomplete") from error


@remote_token_router.post(
    "/browser/token",
    responses={200: {"model": RemoteTokenResponse}},
)
async def remote_token(request: Request):
    try:
        session = await key_identity(request)
        token, nonce = await _publish_remote_token(session)
    except HTTPException as exc:
        return JSONResponse(
            {"error": exc.detail}, status_code=exc.status_code, headers=exc.headers
        )
    except OSError:
        return JSONResponse({"error": "token_unavailable"}, status_code=503)
    return JSONResponse(
        {"token": token, "expires_in": TOKEN_TTL},
        headers={"DPoP-Nonce": nonce},
    )


async def _publish_remote_token(session: dict) -> tuple[str, str]:
    from . import store

    session_id = session["session_id"]
    token = secrets.token_urlsafe(32)
    token_digest = digest(token)
    key = TOKEN_PREFIX + token_digest
    index = SESSION_TOKENS_PREFIX + session_id
    async with security_lock(f"browser-remote-access:{session_id}"):
        await _require_current_remote_session(session, "token_unavailable")
        try:
            await _persist_indexed_remote_record(
                key,
                index,
                token_digest,
                {"session_id": session_id, "key_thumbprint": session["key_thumbprint"]},
                TOKEN_TTL,
                "token_unavailable",
            )
            nonce = await store.new_nonce(session_id)
            await _require_current_remote_session(session, "token_unavailable")
        except (Exception, asyncio.CancelledError):
            await _rollback_indexed_remote_record(key, index, token_digest)
            raise
    return token, nonce


async def target(resource_id, session, *, audit_refusal: bool = False):
    from ..core.database import db
    from .posture import allows

    if not await allows(session["session_id"]):
        raise HTTPException(403, "device_posture_required")

    try:
        key = resource_key(resource_id)
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(422, "invalid_resource") from exc
    record = await db.get(key)
    if not isinstance(record, dict):
        raise HTTPException(404, "resource_unavailable")
    try:
        try:
            inputs = await snapshot()
        except LookupError as exc:
            raise HTTPException(503, "lease_state_unavailable") from exc
        mac = record["device_mac"]
        device = next((d for d in inputs.candidates if d["device_mac"] == mac), None)
        lease = inputs.leases.get(mac)
        if not device or not lease or lease != device.get("current_ip"):
            raise HTTPException(403, "lease_unavailable")
        user = await db.get_user_by_username(session["username"])
        try:
            resolved = admit(
                record,
                await get_settings(),
                session,
                user,
                device,
                inputs.router_addresses,
            )
        except (RemoteRefused, ValueError, TypeError) as exc:
            raise HTTPException(403, "resource_unavailable") from exc
    except HTTPException as exc:
        cause = exc.__cause__
        reason = _reason(cause) if cause is not None else _reason(exc)
        if audit_refusal:
            _logger.info(
                "remote admission refused for %s (resource %s): %s",
                session.get("username"),
                resource_id,
                reason,
            )
            await _audit(
                "admission_refused",
                session.get("username"),
                {"resource_id": resource_id, "reason": reason},
            )
        raise
    return record, resolved


@remote_router.get(
    "/bootstrap",
    responses={200: {"model": RemoteBootstrapResponse}},
)
async def bootstrap(request: Request):
    from ..core.database import db

    await identity(request)
    config = await db.get(TRANSPORT_KEY)
    if not config:
        raise HTTPException(503, "transport_not_configured")
    return {
        "relay_url": (await get_settings()).relay_url,
        "channel": config["channel"],
        "client_secret": config["client_secret"],
    }


@remote_router.get(
    "/resources",
    responses={200: {"model": RemoteResourcesResponse}},
)
async def resources(request: Request):
    session = await identity(request)
    from .posture import allows

    if not await allows(session["session_id"]):
        raise HTTPException(403, "device_posture_required")
    from ..devices.presence import presence_by_mac

    presence = await presence_by_mac()
    result = []
    for record in await list_resources():
        try:
            _, address = await target(record["id"], session)
        except HTTPException:
            continue
        result.append(
            {k: record[k] for k in ("id", "label", "service", "port", "sensitive")}
            | {
                "address": address["address"],
                "available": True,
                "is_online": presence.get(record["device_mac"]),
                "identity": record.get("identity"),
            }
            | (
                {
                    "native": {
                        "ports": address["ports"],
                        "allowed_packages": record.get("allowed_packages") or [],
                        "grant_hours": _device_grant_hours(record),
                    }
                }
                if record.get("native_access")
                else {}
            )
        )
    return {"resources": result}


def _device_grant_hours(record: dict) -> int:
    hours = int(record.get("device_grant_hours") or 8)
    return max(1, min(hours, device_grant_max_hours()))


def _grant_seconds(record: dict, mode: str, settings) -> int:
    if mode == "device":
        return 3600 * _device_grant_hours(record)
    return 60 * (
        settings.sensitive_unlock_minutes
        if record.get("sensitive", True)
        else settings.unlock_minutes
    )


@remote_router.post(
    "/unlock/{resource_id}",
    responses={200: {"model": RemoteUnlockTicket}},
)
async def start_unlock(resource_id: str, request: Request, mode: str = "app"):
    if mode not in GRANT_MODES:
        raise HTTPException(422, "invalid_mode")
    session = await identity(request)
    record, _ = await target(resource_id, session, audit_refusal=True)
    if mode == "device" and (
        not record.get("native_access") or record.get("sensitive", True)
    ):
        raise HTTPException(403, "native_access_disabled")
    try:
        ticket = await _publish_unlock_ticket(session, resource_id, mode)
    except OSError as exc:
        raise HTTPException(503, "unlock_unavailable") from exc
    return {"ticket": ticket, "expires_in": TICKET_TTL}


async def _publish_unlock_ticket(session: dict, resource_id: str, mode: str) -> str:
    from ..core.database import db

    session_id = session["session_id"]
    ticket = secrets.token_urlsafe(32)
    ticket_digest = digest(ticket)
    key = TICKET_PREFIX + ticket_digest
    pending = PENDING_PREFIX + session_id
    async with security_lock(f"browser-remote-access:{session_id}"):
        await _require_current_remote_session(session, "unlock_unavailable")
        try:
            if (
                await db.set(
                    key,
                    {
                        "session_id": session_id,
                        "resource_id": resource_id,
                        "mode": mode,
                        "key_thumbprint": session["key_thumbprint"],
                    },
                    expire=TICKET_TTL,
                )
                is not True
            ):
                raise HTTPException(503, "unlock_unavailable")
            if await db.set(pending, ticket_digest, expire=TICKET_TTL) is not True:
                raise HTTPException(503, "unlock_unavailable")
            await _require_current_remote_session(session, "unlock_unavailable")
        except (Exception, asyncio.CancelledError):
            deleted = await db.delete_confirmed(key, file_first=True)
            if deleted is True and await db.get(pending) == ticket_digest:
                await db.delete_confirmed(pending, file_first=True)
            raise
    return ticket


async def ticket_record(ticket):
    from ..core.database import db
    from . import store

    if len(ticket) > 64:
        raise HTTPException(404)
    record = await db.get(TICKET_PREFIX + digest(ticket))
    if not isinstance(record, dict) or await db.get(
        PENDING_PREFIX + record["session_id"]
    ) != digest(ticket):
        raise HTTPException(404, "unlock_expired")
    session = await store.get_session(record["session_id"])
    if not session or session.get("revoked"):
        raise HTTPException(401)
    if not _matches_session_key(record, session):
        raise HTTPException(404, "unlock_expired")
    await target(record["resource_id"], session, audit_refusal=True)
    return record, session


def _matches_session_key(record: dict, session: dict) -> bool:
    return record.get("key_thumbprint", session.get("key_thumbprint")) == session.get(
        "key_thumbprint"
    )


async def _profile_code_row(username: str) -> dict | None:
    from ..core.database import db
    from .profile_code import key as profile_code_key

    row = await db.get(profile_code_key(username))
    return row if isinstance(row, dict) and row.get("hash") else None


async def _check_profile_code(username: str, code: str) -> None:
    from ..core.database import db
    from .profile_code import verify_code

    row = await _profile_code_row(username)
    if row is None:
        return
    if row.get("must_change", True):
        raise ValueError("profile_code_change_required")
    await verify_code(db, username, code)


def _unlock_page(label: str, person: str, code_required: bool = False) -> str:
    import html

    from ..i18n import gettext as _

    template = (
        Path(__file__).with_name("remote_unlock.html").read_text(encoding="utf-8")
    )
    values = {
        "lang": "en",
        "title": _("GADNET - remote access"),
        "heading": _("Connect to {label}").format(label=html.escape(label)),
        "account": _("Account: {person}.").format(person=html.escape(person)),
        "explain": _(
            "Confirm access with your passkey. Access is temporary and applies "
            "only to this device and service."
        ),
        "button": _("Confirm with passkey"),
        "verified": _("Verified. You can close this window."),
        "failed": _("Verification failed or expired. Start again from GADNET Browser."),
        "code_label": _("Your private GADNET code"),
        "code_failed": _(
            "The private GADNET code was not accepted. Confirm with your passkey again."
        ),
        "code_required": "1" if code_required else "0",
    }
    try:
        from ..i18n import get_current_language

        values["lang"] = get_current_language() or "en"
    except Exception:  # noqa: BLE001
        pass
    for key, value in values.items():
        escaped = value if key in ("heading", "account") else html.escape(value)
        template = template.replace("{{" + key + "}}", escaped)
    return template


@remote_router.get("/page/{ticket}", response_class=HTMLResponse)
async def page(ticket: str):
    record, session = await ticket_record(ticket)
    resource, _ = await target(record["resource_id"], session)
    code_required = session.get("profile_code_required") is not False and (
        await _profile_code_row(session["username"]) is not None
    )
    return HTMLResponse(
        _unlock_page(resource["label"], session["username"], code_required),
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": (
                "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                "form-action 'none'"
            ),
        },
    )


@remote_router.get(
    "/unlock.js",
    response_class=Response,
    responses={
        200: media_response(
            "JavaScript for the browser unlock page.", text=("text/javascript",)
        )
    },
)
async def unlock_script():
    return Response(
        Path(__file__).with_name("remote_unlock.js").read_text(encoding="utf-8"),
        media_type="text/javascript",
        headers={"Cache-Control": "no-store"},
    )


def page_origin(request):
    from ..core.config import get_config

    expected = f"{request.url.scheme}://{request.url.netloc}"
    if (
        request.headers.get("Origin") != expected
        or expected not in get_config().security.WEBAUTHN_ALLOWED_ORIGINS
    ):
        _logger.info("remote passkey page refused: wrong_origin")
        raise HTTPException(403, "wrong_origin")


@remote_router.post(
    "/page/{ticket}/challenge",
    responses={
        200: {
            "model": dict[str, Any],
            "description": "WebAuthn authentication options.",
        }
    },
)
async def challenge(ticket: str, request: Request):
    from .routes import _webauthn_manager

    page_origin(request)
    _, session = await ticket_record(ticket)
    return await _webauthn_manager().generate_authentication_options(
        username=session["username"], ceremony_binding=ticket
    )


@remote_router.post(
    "/page/{ticket}/complete",
    responses={200: {"model": RemoteSuccessResponse}},
)
async def complete(ticket: str, request: Request):
    page_origin(request)
    record, session = await ticket_record(ticket)
    await _verify_unlock_proof(ticket, request, record, session)
    resource, resolved = await target(
        record["resource_id"], session, audit_refusal=True
    )
    mode = record.get("mode", "app")
    if mode == "device" and (
        not resource.get("native_access") or resource.get("sensitive", True)
    ):
        raise HTTPException(403, "native_access_disabled")
    seconds = _grant_seconds(resource, mode, await get_settings())
    try:
        await _publish_remote_grant(ticket, record | resolved, session, seconds)
    except (OSError, TimeoutError) as exc:
        raise HTTPException(503, "grant_unavailable") from exc
    _logger.info(
        "remote grant issued to %s for resource %s (%ss)",
        session["username"],
        record["resource_id"],
        seconds,
    )
    await _audit(
        "grant_issued",
        session["username"],
        {
            "resource_id": record["resource_id"],
            "label": resource.get("label"),
            "port": resolved["port"],
            "mode": mode,
            "ttl_seconds": seconds,
        },
    )
    return {"success": True}


async def _verify_unlock_proof(
    ticket: str, request: Request, record: dict, session: dict
) -> None:
    from ..auth.schemas import WebAuthnAuthenticationResponse
    from .routes import _webauthn_manager

    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > 16384:
            raise HTTPException(413)
        raw.extend(chunk)
    import json

    try:
        body = json.loads(raw)
        code = ""
        if isinstance(body, dict) and isinstance(body.get("assertion"), dict):
            code = str(body.get("profile_code") or "")[:32]
            body = body["assertion"]
        assertion = WebAuthnAuthenticationResponse(**body)
        ok, user = await _webauthn_manager().verify_authentication(
            assertion, username=session["username"], ceremony_binding=ticket
        )
    except Exception as exc:
        _logger.info(
            "remote passkey refused for %s: %s", session["username"], _reason(exc)
        )
        await _audit(
            "admission_refused",
            session["username"],
            {"resource_id": record["resource_id"], "reason": "passkey_failed"},
        )
        raise HTTPException(401, "passkey_failed") from exc
    if not ok or not user or str(user.uuid) != session.get("user_uuid"):
        await _audit(
            "admission_refused",
            session["username"],
            {"resource_id": record["resource_id"], "reason": "passkey_failed"},
        )
        raise HTTPException(401, "passkey_failed")
    if not _user_verified(assertion):
        _logger.info("remote passkey refused for %s: no UV", session["username"])
        await _audit(
            "admission_refused",
            session["username"],
            {
                "resource_id": record["resource_id"],
                "reason": "user_verification_required",
            },
        )
        raise HTTPException(401, "user_verification_required")
    try:
        if session.get("profile_code_required") is not False:
            await _check_profile_code(session["username"], code)
    except ValueError as exc:
        await _audit(
            "admission_refused",
            session["username"],
            {"resource_id": record["resource_id"], "reason": str(exc)},
        )
        raise HTTPException(403, str(exc)) from exc


async def _require_current_remote_session(session: dict, unavailable: str) -> None:
    from . import store

    try:
        await store._require_token_session(
            session["session_id"], session["key_thumbprint"]
        )
    except store.PairingRefused as exc:
        if str(exc) == "session_revoked":
            raise HTTPException(401, "wrong_app_key") from exc
        raise HTTPException(503, unavailable) from exc


async def _publish_remote_grant(
    ticket: str, record: dict, session: dict, seconds: int
) -> None:
    from ..core.database import db

    session_id = session["session_id"]
    ticket_digest = digest(ticket)
    async with security_lock(f"browser-remote-access:{session_id}"):
        await _require_current_remote_session(session, "grant_unavailable")
        if await db.get(PENDING_PREFIX + session_id) != ticket_digest:
            raise HTTPException(404, "unlock_expired")
        if not await db.set_nx(
            TICKET_USED_PREFIX + ticket_digest, True, expire=TICKET_TTL
        ):
            raise HTTPException(409, "already_used")
        grant = secrets.token_urlsafe(32)
        grant_digest = digest(grant)
        key = GRANT_PREFIX + grant_digest
        result_key = RESULT_PREFIX + ticket_digest
        index = SESSION_GRANTS_PREFIX + session_id
        try:
            await _persist_indexed_remote_record(
                key,
                index,
                grant_digest,
                record | {"key_thumbprint": session["key_thumbprint"]},
                seconds,
                "grant_unavailable",
            )
            await _require_current_remote_session(session, "grant_unavailable")
            if await db.get(PENDING_PREFIX + session_id) != ticket_digest:
                raise HTTPException(404, "unlock_expired")
            if (
                await db.set(
                    result_key,
                    {"grant": grant, "expires_in": seconds},
                    expire=TICKET_TTL,
                )
                is not True
            ):
                raise HTTPException(503, "grant_unavailable")
        except (Exception, asyncio.CancelledError):
            await db.delete_confirmed(result_key, file_first=True)
            await _rollback_indexed_remote_record(key, index, grant_digest)
            raise


def _user_verified(assertion: Any) -> bool:
    response = getattr(assertion, "response", None)
    raw = response.get("authenticatorData") if isinstance(response, dict) else None
    if not isinstance(raw, str):
        return False
    try:
        data = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except ValueError:
        return False
    return len(data) >= 37 and bool(data[32] & 0x04)


@remote_router.get(
    "/result/{ticket}",
    responses={200: {"model": RemoteUnlockPending | RemoteUnlockGranted}},
)
async def result(ticket: str, request: Request):
    from ..core.database import db

    session = await identity(request)
    record, _ = await ticket_record(ticket)
    if session["session_id"] != record["session_id"]:
        raise HTTPException(403)
    return await db.get(RESULT_PREFIX + digest(ticket)) or {"pending": True}


async def still_admitted(resource_id: str, admitted: dict, session) -> dict:
    _, resolved = await target(resource_id, session, audit_refusal=True)
    if not _same_admission(admitted, resolved):
        raise HTTPException(403, "resource_changed")
    return resolved


def _same_admission(admitted: dict, resolved: dict) -> bool:
    return all(admitted[k] == resolved[k] for k in ("address", "port", "revision"))


async def grant_target(grant, session, mode: str = "app"):
    from ..core.database import db

    if not grant or len(grant) > 64:
        raise HTTPException(403, "grant_expired")
    record = await db.get(GRANT_PREFIX + digest(grant))
    if (
        not isinstance(record, dict)
        or record.get("session_id") != session["session_id"]
        or not _matches_session_key(record, session)
    ):
        raise HTTPException(403, "grant_expired")
    if record.get("mode", "app") != mode:
        raise HTTPException(403, "wrong_grant_mode")
    return record["resource_id"], await still_admitted(
        record["resource_id"], record, session
    )


async def _recheck_open_streams() -> None:
    failed_ticks = 0
    while _open:
        await asyncio.sleep(snapshot_ttl_seconds())
        try:
            await snapshot(fresh=True)
        except Exception as exc:  # noqa: BLE001
            failed_ticks += 1
            _logger.warning(
                "remote stream re-check could not read admission state (%d): %s",
                failed_ticks,
                type(exc).__name__,
            )
            if failed_ticks >= recheck_failure_ticks():
                reason = (
                    "lease_state_unavailable"
                    if isinstance(exc, LookupError)
                    else "recheck_failed"
                )
                for open_stream in list(_open.values()):
                    open_stream.close(reason)
                failed_ticks = 0
            continue
        failed_ticks = 0
        try:
            await _recheck_tick()
        except Exception as exc:  # noqa: BLE001
            _logger.warning("remote stream re-check broke: %s", type(exc).__name__)
            for open_stream in list(_open.values()):
                open_stream.close("recheck_failed")


async def _recheck_tick() -> None:
    from . import store

    sessions: dict[str, dict | None] = {}
    verdicts: dict[tuple[str, str], dict | HTTPException] = {}
    for open_stream in list(_open.values()):
        if open_stream.cancel.is_set():
            continue
        sid = open_stream.session_id
        try:
            if sid not in sessions:
                sessions[sid] = await store.get_session(sid, with_seen=False)
            live = sessions[sid]
            if (
                not live
                or live.get("revoked")
                or live.get("key_thumbprint") != open_stream.key_thumbprint
            ):
                open_stream.close("revoked")
                continue
            if time.monotonic() - open_stream.last > idle_seconds():
                open_stream.close("idle")
                continue
            key = (sid, open_stream.resource_id)
            if key not in verdicts:
                try:
                    _, verdicts[key] = await target(
                        open_stream.resource_id, live, audit_refusal=True
                    )
                except HTTPException as exc:
                    verdicts[key] = exc
            verdict = verdicts[key]
            if isinstance(verdict, HTTPException):
                if verdict.status_code >= 500:
                    raise verdict
                open_stream.close(_reason(verdict))
                continue
            if not _same_admission(open_stream.admitted, verdict):
                open_stream.close("resource_changed")
                continue
            open_stream.failures = 0
        except Exception as exc:  # noqa: BLE001
            open_stream.failures += 1
            _logger.warning(
                "remote stream re-check failed (%d): %s",
                open_stream.failures,
                _reason(exc),
            )
            if open_stream.failures >= recheck_failure_ticks():
                open_stream.close(
                    _reason(exc) if isinstance(exc, HTTPException) else "recheck_failed"
                )


def _reserve_stream(sid: str) -> str:
    count = _streams.get(sid, 0)
    if _router_load() >= max_streams() or count >= streams_per_app():
        raise HTTPException(429, "too_many_streams")
    _streams[sid] = count + 1
    return sid


def _release_stream(sid: str) -> None:
    _streams[sid] -= 1
    if not _streams[sid]:
        _streams.pop(sid)


def _forget_stream(watched: _OpenStream | None, reserved_sid: str | None) -> None:
    if watched is not None:
        _open.pop(id(watched), None)
    if reserved_sid is not None:
        _release_stream(reserved_sid)


async def _watch_current_stream(open_stream: _OpenStream, session: dict) -> None:
    global _recheck_task
    _open[id(open_stream)] = open_stream
    if _recheck_task is None or _recheck_task.done():
        _recheck_task = asyncio.create_task(_recheck_open_streams())
    await _require_current_remote_session(session, "session_unavailable")
    if open_stream.cancel.is_set():
        raise HTTPException(401, "wrong_app_key")


async def _run_stream_tasks(
    watched: _OpenStream,
    limit: float,
    timeout_reason: str,
    *forwarders: Callable[[], Coroutine[Any, Any, None]],
) -> str:
    if watched.cancel.is_set():
        return watched.reason or "policy_changed"
    tasks = [asyncio.create_task(forward()) for forward in forwarders]
    signal = asyncio.create_task(watched.cancel.wait())
    try:
        done, _ = await asyncio.wait(
            [*tasks, signal], timeout=limit, return_when=asyncio.FIRST_COMPLETED
        )
        if watched.cancel.is_set():
            return watched.reason or "policy_changed"
        if not done:
            return timeout_reason
        for task in tasks:
            if task in done and not task.cancelled() and (error := task.exception()):
                return _reason(error)
        return "closed"
    finally:
        for task in (*tasks, signal):
            task.cancel()
        await asyncio.gather(*tasks, signal, return_exceptions=True)


async def _audit_stream_close(
    username: str | None, reason: str, started: float, *, device: bool = False
) -> None:
    if reason in _POLICY_CLOSE_REASONS:
        details = {"reason": reason, "seconds": int(time.monotonic() - started)}
        if device:
            details["mode"] = "device"
        await _audit("stream_closed", username, details)
    else:
        _logger.debug("remote stream of %s ended: %s", username, reason)


async def _end(
    ws: WebSocket, accepted: bool, refusal: BaseException | None, reason: str
) -> None:
    if accepted:
        await _close_accepted(ws, reason)
    elif refusal is not None:
        await _refuse_before_accept(ws, refusal)
    else:
        try:
            await ws.close(code=1008)
        except Exception:  # noqa: BLE001
            pass


@remote_router.websocket("/stream")
async def stream(ws: WebSocket):
    writer = None
    sid = None
    username = None
    reserved_sid = None
    accepted = False
    refusal: BaseException | None = None
    watched: _OpenStream | None = None
    reason = "closed"
    started = time.monotonic()
    try:
        session = await identity(ws)
        sid = session["session_id"]
        username = session.get("username")
        grant = ws.headers.get("X-GADNET-Grant", "")
        resource_id, resolved = await grant_target(grant, session)
        resource, _ = await target(resource_id, session)
        limit = stream_max_seconds()
        if resource.get("sensitive", True):
            limit = min(limit, sensitive_session_seconds())
        reserved_sid = _reserve_stream(sid)
        watched = _OpenStream(
            sid, resource_id, resolved, key_thumbprint=session["key_thumbprint"]
        )
        await _watch_current_stream(watched, session)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(resolved["address"], resolved["port"]), 5
        )
        if watched.cancel.is_set():
            raise HTTPException(401, "wrong_app_key")
        await ws.accept()
        accepted = True

        async def upload():
            while True:
                data = await ws.receive_bytes()
                if watched.cancel.is_set():
                    return
                if not data or len(data) > 65536:
                    raise RemoteRefused("frame_size")
                watched.last = time.monotonic()
                writer.write(data)
                await asyncio.wait_for(writer.drain(), 10)

        async def download():
            while data := await reader.read(32768):
                if watched.cancel.is_set():
                    return
                watched.last = time.monotonic()
                await asyncio.wait_for(ws.send_bytes(data), 10)

        timeout_reason = "session_limit" if limit < stream_max_seconds() else "lifetime"
        reason = await _run_stream_tasks(
            watched, limit, timeout_reason, upload, download
        )
    except Exception as exc:  # noqa: BLE001
        reason = _reason(exc)
        if not accepted:
            refusal = exc
        _logger.info("remote stream refused for %s: %s", username, reason)
    finally:
        _forget_stream(watched, reserved_sid)
        if writer:
            writer.close()
        if accepted:
            await _audit_stream_close(username, reason, started)
        await _end(ws, accepted, refusal, reason)


@remote_router.websocket("/mux")
async def mux(ws: WebSocket):
    from .remote_config import mux_streams, mux_window_bytes
    from .remote_mux import MuxSession

    sid = None
    username = None
    reserved_sid = None
    accepted = False
    refusal: BaseException | None = None
    watched: _OpenStream | None = None
    session_mux: MuxSession | None = None
    reason = "closed"
    started = time.monotonic()

    def reserve() -> bool:
        global _mux_connections
        if (
            watched is None
            or watched.cancel.is_set()
            or _router_load() >= max_streams()
        ):
            return False
        _mux_connections += 1
        return True

    def release() -> None:
        global _mux_connections
        _mux_connections = max(0, _mux_connections - 1)

    try:
        session = await identity(ws)
        sid = session["session_id"]
        username = session.get("username")
        grant = ws.headers.get("X-GADNET-Grant", "")
        resource_id, resolved = await grant_target(grant, session, mode="device")
        resource, _ = await target(resource_id, session)
        if not resource.get("native_access") or resource.get("sensitive", True):
            raise HTTPException(403, "native_access_disabled")
        reserved_sid = _reserve_stream(sid)
        watched = _OpenStream(
            sid, resource_id, resolved, key_thumbprint=session["key_thumbprint"]
        )
        await _watch_current_stream(watched, session)
        await ws.accept()
        accepted = True

        def touch() -> None:
            watched.last = time.monotonic()

        session_mux = MuxSession(
            ws.send_bytes,
            resolved["address"],
            resolved["ports"],
            limit=mux_streams(),
            window=mux_window_bytes(),
            reserve=reserve,
            release=release,
            on_activity=touch,
        )

        async def frames():
            while True:
                data = await ws.receive_bytes()
                if watched.cancel.is_set():
                    return
                await session_mux.handle(data)

        reason = await _run_stream_tasks(
            watched, stream_max_seconds(), "lifetime", frames
        )
    except Exception as exc:  # noqa: BLE001
        reason = _reason(exc)
        if not accepted:
            refusal = exc
        _logger.info("remote mux refused for %s: %s", username, reason)
    finally:
        _forget_stream(watched, reserved_sid)
        if session_mux is not None:
            await session_mux.close()
        if accepted:
            await _audit_stream_close(username, reason, started, device=True)
        await _end(ws, accepted, refusal, reason)


_CALL_STATE_LIMIT = (40, 300)
_CALL_STATUS_LIMIT = (30, 300)
_CALL_HIT_LIMIT = (10, 300)


async def _session_limited(
    session_id: str, bucket: str, limit: tuple[int, int]
) -> bool:
    from ..infrastructure.middleware.rate_limiting.redis_limiter import (
        redis_rate_limiter,
    )
    from ..infrastructure.middleware.rate_limiting.types import RateLimitStatus

    try:
        rate_status, _info = await redis_rate_limiter.check_rate_limit(
            identifier=f"browser:remote:{bucket}:{session_id}",
            max_requests=limit[0],
            window_seconds=limit[1],
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("remote rate limiter unavailable: %s", exc)
        return True
    return rate_status != RateLimitStatus.ALLOWED


@remote_router.get("/unlock-requests", response_model=RemoteUnlockRequestsResponse)
async def remote_unlock_requests(request: Request) -> Response:
    from ..auth import guardian

    session = await identity(request)
    if await _session_limited(session["session_id"], "guardian_read", (60, 300)):
        raise HTTPException(429, "rate_limited")
    username = session["username"]
    requests = []
    async for row in guardian.iter_recent_requests(username):
        requests.append(row)
        if len(requests) == 128:
            break
    grants = await guardian.grants_for(username, primary_only=True)
    now = datetime.now(UTC)
    live = []
    approved_ids = set()
    for grant in grants:
        try:
            expires = datetime.fromisoformat(grant["until"])
            seconds = min(45, int((expires - now).total_seconds()))
        except (ValueError, TypeError):
            continue
        if seconds <= 0:
            continue
        details = dict(grant)
        approved_ids.add(details.pop("request_id"))
        live.append({**details, "valid_for_seconds": seconds})
    prefix = b'{"requests":['
    suffix = b'],"grants":' + JSONResponse(live).body + b"}"
    remaining = 16_384 - len(prefix) - len(suffix)
    if remaining < 0:
        raise HTTPException(503, "guardian_grants_unavailable")
    views: list[bytes] = []
    for row in requests:
        view = guardian.member_request_view(row)
        if row.status == "approved" and row.request_id not in approved_ids:
            view["status"] = "expired"
        encoded = JSONResponse(view).body
        remaining -= len(encoded) + bool(views)
        if remaining < 0:
            break
        views.append(encoded)
    return Response(prefix + b",".join(views) + suffix, media_type="application/json")


@remote_router.post(
    "/unlock-requests", status_code=201, response_model=RemoteUnlockRequestResponse
)
async def remote_request_unlock(request: Request, payload: dict) -> Response:
    from .routes import submit_browser_unlock

    session = await identity(request)
    if await _session_limited(session["session_id"], "guardian_write", (30, 300)):
        raise HTTPException(429, "rate_limited")
    return await submit_browser_unlock(
        session["username"], session["session_id"], payload, remote=True
    )


def _call_protection_or_404() -> None:
    from . import call_state

    if not call_state.enabled():
        raise HTTPException(404, "call_protection_disabled")


@remote_router.post(
    "/call-state",
    responses={200: {"model": BrowserCallStateResponse}},
)
async def remote_call_state(request: Request):
    from . import call_state

    session = await identity(request)
    _call_protection_or_404()
    if await _session_limited(session["session_id"], "call_state", _CALL_STATE_LIMIT):
        raise HTTPException(429, "rate_limited")
    try:
        payload = decode_request_json(await request.body())
    except (ValueError, RecursionError) as exc:
        raise HTTPException(422, "invalid_report") from exc
    report = call_state.parse_report(payload)
    if report is None:
        raise HTTPException(422, "invalid_report")
    await call_state.ingest(session["username"], session["session_id"], report)
    return call_state.answer()


@remote_router.get(
    "/call-status",
    responses={200: {"model": RemoteCallStatus}},
)
async def remote_call_status(request: Request):
    from .policy import fraud_protection_block

    session = await identity(request)
    _call_protection_or_404()
    if await _session_limited(session["session_id"], "call_status", _CALL_STATUS_LIMIT):
        raise HTTPException(429, "rate_limited")
    return await fraud_protection_block(session["username"])


@remote_router.post(
    "/call-hit",
    responses={200: {"model": RemoteCallHitResponse}},
)
async def remote_call_hit(request: Request):
    from ..detection.fraud_analyzer import fraud_analyzer

    session = await identity(request)
    _call_protection_or_404()
    if await _session_limited(session["session_id"], "call_hit", _CALL_HIT_LIMIT):
        raise HTTPException(429, "rate_limited")
    try:
        payload = decode_request_json(await request.body())
    except (ValueError, RecursionError) as exc:
        raise HTTPException(422, "invalid_report") from exc
    domain = payload.get("domain") if isinstance(payload, dict) else None
    if not isinstance(domain, str) or not 0 < len(domain) <= 253:
        raise HTTPException(422, "invalid_report")
    alerted = await fraud_analyzer.report_remote_hit(session["username"], domain)
    await _audit(
        "call_hit",
        session["username"],
        {"session_id": session["session_id"], "alerted": alerted},
    )
    return {"success": True, "alerted": alerted}
