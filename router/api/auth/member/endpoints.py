#!/usr/bin/env python3

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, Request, status
from fastapi import Path as PathParam
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

from ...core.config import get_config
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import HTTPNotFoundError
from ...i18n import _, register_asset_version, register_jinja_globals
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from ..dependencies import (
    get_current_user_from_request,
    verify_csrf_token_state_changing,
)
from ..models import User
from . import overview

_logger = get_module_logger(__name__)

member_router = APIRouter(prefix="/member", tags=["Member"])

_templates = Jinja2Templates(
    directory=str(Path(__file__).parent.parent.parent / "templates")
)
register_jinja_globals(_templates)
register_asset_version(_templates)

_MAC_PATTERN = r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"


async def _own_sessions(username: str) -> list[dict[str, Any]]:
    from ..user_context.auth import user_context_authenticator

    sessions = []
    for record in await user_context_authenticator.get_active_session_records():
        if not isinstance(record, dict) or record.get("username") != username:
            continue
        if not record.get("is_active", True):
            continue
        sessions.append(
            {
                "device_mac": record.get("device_mac"),
                "ip_address": record.get("ip_address"),
                "zone": record.get("zone"),
                "login_time": record.get("login_time"),
                "expires_at": record.get("expires_at"),
            }
        )
    return sessions


async def _own_roles(user: User) -> list[dict[str, str]]:
    from ..roles import role_store

    out = []
    for slug in user.policy_roles:
        role = await role_store.get_role(slug)
        out.append({"slug": slug, "name": role.name if role else slug})
    return out


async def _own_devices(username: str) -> list[str]:
    from ...devices.ownership import device_ownership_manager

    try:
        return list(await device_ownership_manager.get_user_devices(username))
    except Exception as exc:
        _logger.debug("member %s: device list unavailable: %s", username, exc)
        return []


async def _passkey_count(user: User) -> int:
    creds = await db.get(f"user_webauthn_creds:{user.uuid}")
    if not isinstance(creds, list):
        creds = await db.get(f"user_webauthn_creds:{user.username}")
    return len(creds) if isinstance(creds, list) else 0


@member_router.get(
    "/",
    response_class=HTMLResponse,
    summary="Household member home (own roles, devices, sign-ins)",
    status_code=status.HTTP_200_OK,
)
async def member_home(
    request: Request, current_user: User = Depends(get_current_user_from_request)
) -> HTMLResponse:
    on_listener = bool(getattr(request.state, "household_listener", False))
    return _templates.TemplateResponse(
        request=request,
        name="member_home.html",
        context={
            "request": request,
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "config": {"domain": "GADNET"},
            "version": get_config().pwa.APP_VERSION,
            "display_name": current_user.full_name or current_user.username,
            "is_admin": current_user.is_admin(),
            "on_listener": on_listener,
            "sign_in_url": "/auth/member-login" if on_listener else "/auth/login",
        },
    )


@member_router.get(
    "/api/me",
    summary="The caller's own roles, devices, network sign-ins and passkeys",
    status_code=status.HTTP_200_OK,
)
async def member_me(
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    current_ip = get_client_ip(request)
    account, devices, grants = await overview.me_overview(current_user, current_ip)
    return {
        "success": True,
        "username": current_user.username,
        "current_ip": current_ip,
        "display_name": current_user.full_name or current_user.username,
        "is_admin": current_user.is_admin(),
        "roles": await _own_roles(current_user),
        "devices": await _own_devices(current_user.username),
        "sessions": await _own_sessions(current_user.username),
        "passkey_count": await _passkey_count(current_user),
        "account": account,
        "devices_detail": devices.get("devices", []),
        "this_device": devices.get("this_device"),
        "sessions_elsewhere": devices.get("sessions_elsewhere", []),
        "devices_available": devices.get("available", False),
        "grants": grants,
    }


@member_router.get(
    "/api/browser",
    summary="The caller's GADNET Browsers, what they enforce, LAN services, installers",
    status_code=status.HTTP_200_OK,
)
async def member_browser(
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    data = await overview.browser_overview(
        current_user, get_client_ip(request), request.headers.get("user-agent")
    )
    return {"success": True, **data}


@member_router.post(
    "/api/sessions/{device_mac}/end",
    summary="End one of the caller's own network sign-ins",
    status_code=status.HTTP_200_OK,
    responses={404: {"description": "No live sign-in of yours on that device."}},
)
async def member_end_session(
    device_mac: str = PathParam(..., pattern=_MAC_PATTERN),
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> dict[str, Any]:
    from ..models import ActiveUserSession
    from ..user_context.auth import user_context_authenticator

    record = await db.get(DatabaseKeys.active_user_session_key(device_mac))
    if (
        not isinstance(record, dict)
        or record.get("username") != current_user.username
        or not record.get("is_active", True)
    ):
        raise HTTPNotFoundError(detail=_("No active sign-in of yours on that device"))

    ended = await user_context_authenticator.terminate_session(
        ActiveUserSession(**record), "Ended by the member"
    )
    if not ended:
        raise HTTPNotFoundError(detail=_("No active sign-in of yours on that device"))
    await audit_logger.log_security_event(
        event_type="member_session_ended",
        username=current_user.username,
        details={"device_mac": device_mac},
        severity="low",
    )
    return {"success": True}


@member_router.get(
    "/api/unlock-requests",
    summary="The caller's own unlock requests",
    status_code=status.HTTP_200_OK,
)
async def member_unlock_requests(
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    from .. import guardian

    reqs = await guardian.list_requests(username=current_user.username)
    return {
        "success": True,
        "requests": [guardian.member_request_view(r) for r in reqs],
    }


@member_router.post(
    "/api/unlock-requests",
    summary="Ask the guardian to unblock a site",
    status_code=status.HTTP_201_CREATED,
    responses={
        422: {"description": "Not a valid site name (``error``: the reason code)."},
        429: {"description": "Too many requests this hour (``rate_limited``)."},
    },
)
async def member_request_unlock(
    request: Request,
    body: dict = Body(...),
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> Any:
    from .. import guardian

    try:
        req, created = await guardian.create_request(
            current_user.username,
            str(body.get("domain") or ""),
            str(body.get("reason") or ""),
            get_client_ip(request),
            str(body.get("target_type") or "domain"),
            str(body.get("target") or "") or None,
        )
    except guardian.GuardianError as exc:
        return JSONResponse(
            status_code=429 if exc.code == "rate_limited" else 422,
            content={"success": False, "error": exc.code, "message": str(exc)},
        )

    if created:
        await guardian.notify_guardians(req)
        await audit_logger.log_security_event(
            event_type="guardian_unlock_requested",
            username=current_user.username,
            details={
                "request_id": req.request_id,
                "domain": req.domain,
                "target_type": req.target_type,
                "target": req.target,
            },
            severity="low",
        )
    return {
        "success": True,
        "created": created,
        "request": guardian.member_request_view(req),
    }
