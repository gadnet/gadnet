#!/usr/bin/env python3

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Body, Request, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from api.auth.schemas import EnrolPasskeyCompleteResponse, EnrolPasskeyOptionsResponse

from ...core.admin_state import is_admin_configured
from ...core.config import get_config
from ...i18n import register_asset_version, register_jinja_globals
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.utilities import get_client_ip
from ..models import User
from ..security_lock import account_lock
from ..services import member_enrolment

if TYPE_CHECKING:
    from ..models import WebAuthnCredential

_logger = get_module_logger(__name__)

enrol_router = APIRouter(prefix="/auth/enrol", tags=["Member enrolment"])

_templates = Jinja2Templates(
    directory=str(Path(__file__).parent.parent.parent / "templates")
)
register_jinja_globals(_templates)
register_asset_version(_templates)

_PAGE_LIMIT = (30, 300)
_CEREMONY_LIMIT = (10, 300)


def _json_error(code: int, error: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=code, content={"success": False, "error": error, "message": message}
    )


async def _limited(request: Request, bucket: str, limit: tuple[int, int]) -> bool:
    ip = get_client_ip(request)
    try:
        rate_status, _info = await redis_rate_limiter.check_rate_limit(
            identifier=f"member_enrol:{bucket}:{ip}",
            max_requests=limit[0],
            window_seconds=limit[1],
        )
    except Exception as exc:
        _logger.warning("member enrolment rate limiter unavailable: %s", exc)
        return True
    return rate_status != RateLimitStatus.ALLOWED


def _user_of(resolved: dict[str, Any]) -> User:
    row = dict(resolved["user"])
    row.setdefault("full_name", row.get("username"))
    row.setdefault("email", f"{row.get('username')}@gadnet.local")
    row.setdefault("hashed_password", "")
    return User(**row)


async def _device_refusal(request: Request, resolved: dict[str, Any]) -> str | None:
    ip = get_client_ip(request)
    reason = await member_enrolment.check_device_binding(resolved, ip)
    if reason:
        await audit_logger.log_security_event(
            event_type=(
                "member_enrolment_failed"
                if member_enrolment.is_child_pairing_link(resolved)
                else "admin_device_enrol_refused"
            ),
            username=str(resolved.get("username") or "unknown"),
            details={"ip": ip, "reason": reason},
            severity="medium",
        )
    return reason


_WRONG_DEVICE_MESSAGE = (
    "This code is for another device. Scan it on the device it was made for."
)


def _profile_code_db():
    from ...browser import store as browser_store

    return browser_store.db


async def _profile_code_needs_setup(username: str) -> bool:
    from ...browser.profile_code import needs_setup

    if not username:
        return False
    try:
        return await needs_setup(_profile_code_db(), username)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("profile code state unreadable for %s: %s", username, exc)
        return False


@enrol_router.get(
    "/{token}",
    response_class=HTMLResponse,
    summary="Household-member passkey enrolment page",
    responses={
        200: {"description": "Enrolment page."},
        404: {"description": "No admin configured yet (Stage 1)."},
        410: {"description": "Link unknown, expired or already used."},
        429: {"description": "Too many requests from this address."},
    },
)
async def enrol_page(request: Request, token: str) -> HTMLResponse:
    if not await is_admin_configured():
        return HTMLResponse(status_code=404, content="Not found")
    if await _limited(request, "page", _PAGE_LIMIT):
        return HTMLResponse(status_code=429, content="Too many requests")

    resolved = await member_enrolment.resolve(token)
    child_pairing = member_enrolment.is_child_pairing_link(resolved)
    wrong_device = bool(resolved) and bool(await _device_refusal(request, resolved))
    if wrong_device:
        resolved = None
    admin_link = member_enrolment.is_admin_device_link(resolved)
    code_setup = (
        bool(resolved)
        and not admin_link
        and await _profile_code_needs_setup(str(resolved.get("username") or ""))
    )
    context = {
        "request": request,
        "csp_nonce": getattr(request.state, "csp_nonce", None),
        "config": {"domain": "GADNET"},
        "version": get_config().pwa.APP_VERSION,
        "valid": resolved is not None,
        "wrong_device": wrong_device,
        "admin_link": admin_link,
        "child_pairing": child_pairing,
        "admin_login_url": _admin_login_url() if admin_link else None,
        "display_name": (resolved or {}).get("user", {}).get("full_name")
        or (resolved or {}).get("username"),
        "username": (resolved or {}).get("username"),
        "expires_at": (resolved or {}).get("expires_at"),
        "profile_code_setup": code_setup,
    }
    return _templates.TemplateResponse(
        request=request,
        name="member_enrol.html",
        context=context,
        status_code=(
            status.HTTP_200_OK
            if resolved
            else status.HTTP_403_FORBIDDEN if wrong_device else status.HTTP_410_GONE
        ),
    )


def _admin_login_url() -> str:
    from ...core.config import _get_system_value, router_hostname

    port = _get_system_value("GADNET_PORT", 8443, value_type=int)
    return f"https://admin.{router_hostname()}:{port}/auth/login"


@enrol_router.post(
    "/{token}/options",
    summary="WebAuthn registration options for a household member",
    responses={
        410: {"description": "Link unknown, expired or already used."},
        429: {"description": "Too many requests from this address."},
        200: {"description": "PublicKeyCredentialCreationOptions."}
        | {"model": EnrolPasskeyOptionsResponse},
    },
)
async def enrol_options(request: Request, token: str) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _CEREMONY_LIMIT):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )

    resolved = await member_enrolment.resolve(token)
    if resolved is None:
        return _json_error(410, "link_invalid", "This link is no longer valid.")
    if await _device_refusal(request, resolved):
        return _json_error(403, "wrong_device", _WRONG_DEVICE_MESSAGE)
    try:
        options = await webauthn_manager().generate_registration_options(
            _user_of(resolved),
            allow_platform=(
                member_enrolment.is_admin_device_link(resolved)
                or member_enrolment.is_child_pairing_link(resolved)
            ),
            require_discoverable=True,
        )
    except Exception as exc:
        _logger.warning(
            "member enrolment options failed for %s: %s", resolved.get("username"), exc
        )
        return _json_error(
            503, "options_failed", "Could not start passkey setup. Try again."
        )
    return JSONResponse(content={"success": True, "options": options})


@enrol_router.post(
    "/{token}/complete",
    summary="Verify and store a household member's first passkey",
    responses={
        400: {"description": "The authenticator response did not verify."},
        409: {"description": "Another completion for this link is in progress."},
        410: {"description": "Link unknown, expired or already used."},
        429: {"description": "Too many requests from this address."},
        200: {"description": "Passkey stored; the link is used up."}
        | {"model": EnrolPasskeyCompleteResponse},
    },
)
async def enrol_complete(
    request: Request, token: str, registration: dict = Body(...)
) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _CEREMONY_LIMIT):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )

    first = await member_enrolment.resolve(token)
    if first is None:
        return _json_error(410, "link_invalid", "This link is no longer valid.")
    if await _device_refusal(request, first):
        return _json_error(403, "wrong_device", _WRONG_DEVICE_MESSAGE)
    admin_link = member_enrolment.is_admin_device_link(first)
    new_code = registration.pop("new_profile_code", None)
    repeat_code = registration.pop("repeat_profile_code", None)
    code_setup = not admin_link and await _profile_code_needs_setup(
        str(first.get("username") or "")
    )
    if code_setup:
        from ...browser.profile_code import check_new_code

        try:
            check_new_code(new_code, repeat_code)
        except ValueError as exc:
            return _json_error(
                400, str(exc), "Choose a private code of 8 to 12 digits."
            )
    resolved = await member_enrolment.claim(token)
    if resolved is None:
        return _json_error(409, "in_progress", "This link is being used right now.")

    username = resolved.get("username")
    async with account_lock(str(username)):
        if await member_enrolment.resolve(token) is None:
            return _json_error(410, "link_invalid", "This link is no longer valid.")
        child_pairing = member_enrolment.is_child_pairing_link(resolved)
        if child_pairing and await member_enrolment.has_active_passkey(str(username)):
            await member_enrolment.finish(token, resolved)
            return _json_error(410, "link_invalid", "This link is no longer valid.")
        started = time.monotonic()
        stored = await _persist_claimed_enrolment(
            request, token, resolved, registration, admin_link, child_pairing
        )
        if isinstance(stored, JSONResponse):
            return stored
        user, credential = stored
        return await _publish_completed_enrolment(
            request,
            token,
            resolved,
            user,
            credential,
            admin_link,
            code_setup,
            new_code,
            started,
        )


async def _persist_claimed_enrolment(
    request: Request,
    token: str,
    resolved: dict[str, Any],
    registration: dict[str, Any],
    admin_link: bool,
    child_pairing: bool,
) -> tuple[User, WebAuthnCredential] | JSONResponse:
    username = resolved.get("username")
    try:
        from ..schemas import WebAuthnRegistrationResponse

        response = WebAuthnRegistrationResponse(**registration)
        user = _user_of(resolved)
        name = str(registration.get("credential_name") or "Passkey")[:64]
        credential = await webauthn_manager().verify_registration_no_persist(
            user,
            response,
            name,
            device_name=str(registration.get("device_name") or name)[:64],
            device_type=str(registration.get("device_type") or "platform")[:32],
        )
        live = await member_enrolment.resolve(token)
        if live is None or await member_enrolment.account_state(resolved) != "ok":
            await member_enrolment.finish(token, resolved)
            return _json_error(410, "link_invalid", "This link is no longer valid.")
        if await _device_refusal(request, live):
            await member_enrolment.release(token)
            return _json_error(403, "wrong_device", _WRONG_DEVICE_MESSAGE)
        if admin_link or child_pairing:
            credential.device_mac = live.get("bound_mac") or None
        if admin_link and live.get("device_name"):
            credential.device_name = str(live["device_name"])
        await webauthn_manager().persist_credential(_user_of(live), credential)
    except Exception as exc:
        await member_enrolment.release(token)
        _logger.info("member enrolment ceremony failed for %s: %s", username, exc)
        await audit_logger.log_security_event(
            event_type="member_enrolment_failed",
            username=username or "unknown",
            details={"ip": get_client_ip(request), "reason": type(exc).__name__},
            severity="medium",
        )
        return _json_error(
            400,
            "verification_failed",
            "The passkey could not be verified. Try again.",
        )
    return user, credential


async def _publish_completed_enrolment(
    request: Request,
    token: str,
    resolved: dict[str, Any],
    user: User,
    credential: WebAuthnCredential,
    admin_link: bool,
    code_setup: bool,
    new_code: Any,
    started: float,
) -> JSONResponse:
    username = resolved.get("username")
    await member_enrolment.finish(token, resolved)
    from ..credentials import credential_manager

    state = await member_enrolment.account_state(resolved)
    if state != "ok":
        if not await webauthn_manager().revoke_credential(
            user, credential.credential_id
        ):
            _logger.critical("Concurrent enrolment rollback failed for %s", username)
        return _json_error(410, "link_invalid", "This link is no longer valid.")
    try:
        await credential_manager.sync_registered_credential(
            username=username, credential=credential
        )
    except Exception as exc:
        _logger.warning(
            "credential sync after enrolment failed for %s: %s", username, exc
        )

    code_set = False
    if code_setup and await _profile_code_needs_setup(str(username)):
        from ...browser.profile_code import set_code

        try:
            await set_code(_profile_code_db(), str(username), str(new_code))
            code_set = True
        except Exception as exc:  # noqa: BLE001
            _logger.warning(
                "profile code not stored at enrolment for %s: %s", username, exc
            )

    await audit_logger.log_security_event(
        event_type=(
            "admin_passkey_added_on_device" if admin_link else "member_passkey_enrolled"
        ),
        username=username or "unknown",
        details={
            "credential_id": credential.credential_id,
            "credential_name": credential.name,
            "issued_by": resolved.get("issued_by"),
            "ip": get_client_ip(request),
            "device_mac": credential.device_mac,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "profile_code_set": code_set,
        },
        severity="high",
    )
    from ...infrastructure.notifications.dispatch import notify_admin_alert

    if admin_link:
        await notify_admin_alert(
            "admin_passkey_added",
            event_key=f"{username}:{credential.credential_id[:16]}",
            title="Administrator passkey added on a device",
            body=(
                f"A passkey for administrator {username} was created on "
                f"{credential.device_name} from a device setup code."
            ),
            severity="high",
            cooldown_seconds=60,
            url="/admin/credentials",
        )
    else:
        await notify_admin_alert(
            "member_enrolled",
            event_key=str(username),
            title="Household member added a passkey",
            body=(
                f"{username} used their enrolment link and can now sign in "
                "with a passkey."
            ),
            severity="low",
            cooldown_seconds=60,
            url="/admin/users",
        )
    return JSONResponse(
        content={
            "success": True,
            "username": username,
            "profile_code_set": code_set,
            "admin_login_url": _admin_login_url() if admin_link else None,
        }
    )


def webauthn_manager():
    from ..webauthn import webauthn_manager as manager

    return manager
