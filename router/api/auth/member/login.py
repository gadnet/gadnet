#!/usr/bin/env python3

from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from fastapi import APIRouter, Body, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from api.auth.schemas import MemberLoginCompleteResponse

from ...core.admin_state import is_admin_configured
from ...core.config import _get_system_value, get_config
from ...core.exceptions import AuthenticationError
from ...core.redirects import safe_local_path
from ...i18n import register_asset_version, register_jinja_globals
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.utilities import get_client_ip
from ..constants import HOUSEHOLD_SESSION_SCOPE, SESSION_SCOPE_CLAIM

_logger = get_module_logger(__name__)

member_login_router = APIRouter(prefix="/auth/member-login", tags=["Member"])
household_logout_router = APIRouter(prefix="/auth", tags=["Member"])

_templates = Jinja2Templates(
    directory=str(Path(__file__).parent.parent.parent / "templates")
)
register_jinja_globals(_templates)
register_asset_version(_templates)

MEMBER_HOME = "/member/"


def _rate(name: str, default: tuple[int, int]) -> tuple[int, int]:
    raw = str(_get_system_value(name, f"{default[0]}/{default[1]}"))
    try:
        count, window = (int(p) for p in raw.split("/", 1))
    except (TypeError, ValueError):
        return default
    if count < 1 or window < 1:
        return default
    return count, window


def _json_error(code: int, error: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=code, content={"success": False, "error": error, "message": message}
    )


async def _limited(request: Request, bucket: str, limit: tuple[int, int]) -> bool:
    ip = get_client_ip(request)
    try:
        rate_status, _info = await redis_rate_limiter.check_rate_limit(
            identifier=f"member_login:{bucket}:{ip}",
            max_requests=limit[0],
            window_seconds=limit[1],
        )
    except Exception as exc:
        _logger.warning("member login rate limiter unavailable: %s", exc)
        return True
    return rate_status != RateLimitStatus.ALLOWED


def _webauthn_manager():
    from ..webauthn import webauthn_manager as manager

    return manager


def safe_redirect(target: str | None) -> str:
    if (
        not isinstance(target, str)
        or len(target) > 256
        or safe_local_path(target) is None
        or not (target == "/member" or target.startswith(("/member/", "/member?")))
    ):
        return MEMBER_HOME
    decoded = unquote(target)
    if "//" in decoded:
        return MEMBER_HOME
    path = urlsplit(decoded).path
    if any(segment in (".", "..") for segment in path.split("/")):
        return MEMBER_HOME
    return target


@member_login_router.get(
    "",
    response_class=HTMLResponse,
    summary="Household member sign-in page (discoverable passkey)",
    responses={
        200: {"description": "The sign-in page."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
    },
)
async def member_login_page(
    request: Request, redirect: str | None = None
) -> HTMLResponse:
    if not await is_admin_configured():
        return HTMLResponse(status_code=404, content="Not found")
    if await _limited(request, "page", _rate("BROWSER_RATE_PAGE", (30, 300))):
        return HTMLResponse(status_code=429, content="Too many requests")
    return _templates.TemplateResponse(
        request=request,
        name="member_login.html",
        context={
            "request": request,
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "config": {"domain": "GADNET"},
            "version": get_config().pwa.APP_VERSION,
            "redirect": safe_redirect(redirect),
        },
    )


@member_login_router.post(
    "/challenge",
    summary="WebAuthn authentication options for a household member (discoverable)",
    responses={
        200: {"description": "PublicKeyCredentialRequestOptions."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
    },
)
async def member_login_challenge(request: Request, response: Response) -> Any:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if await _limited(request, "ceremony", _rate("BROWSER_RATE_CEREMONY", (10, 300))):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    from ..webauthn.utils import issue_ceremony_cookie

    try:
        options = await _webauthn_manager().generate_authentication_options(
            username=None, ceremony_binding=issue_ceremony_cookie(response)
        )
    except Exception as exc:
        _logger.warning("member login challenge failed: %s", exc)
        return _json_error(503, "options_failed", "Could not start sign-in. Try again.")
    return options


async def member_login_complete_rate_refusal(request: Request) -> JSONResponse | None:
    if getattr(request.state, "member_login_rate_checked", False):
        return None
    if await _limited(request, "ceremony", _rate("BROWSER_RATE_CEREMONY", (10, 300))):
        return _json_error(
            429, "rate_limited", "Too many attempts. Wait a few minutes."
        )
    request.state.member_login_rate_checked = True
    return None


@member_login_router.post(
    "/complete",
    summary="Verify the passkey and open the member's session",
    responses={
        401: {"description": "The passkey assertion did not verify."},
        404: {"description": "No admin configured yet (Stage 1)."},
        429: {"description": "Too many requests from this address."},
        200: {"description": "Session cookies set; ``redirect`` names the page."}
        | {"model": MemberLoginCompleteResponse},
    },
)
async def member_login_complete(
    request: Request, payload: dict = Body(...)
) -> JSONResponse:
    if not await is_admin_configured():
        return _json_error(404, "not_found", "Not found")
    if refusal := await member_login_complete_rate_refusal(request):
        return refusal

    client_ip = get_client_ip(request)
    started = time.time()
    credential = payload.get("credential") or {}
    try:
        from ..schemas import WebAuthnAuthenticationResponse
        from ..webauthn.utils import read_ceremony_cookie

        assertion = WebAuthnAuthenticationResponse(**credential)
        ok, user = await _webauthn_manager().verify_authentication(
            assertion, username=None, ceremony_binding=read_ceremony_cookie(request)
        )
    except Exception as exc:
        _logger.warning(
            "member login passkey verification failed (%s)", type(exc).__name__
        )
        ok, user = False, None
    if not ok or user is None or not getattr(user, "is_active", True):
        try:
            await audit_logger.log_auth_attempt(
                username=getattr(user, "username", None) or "unknown",
                success=False,
                ip_address=client_ip,
                method="webauthn_member_login",
                failure_reason=(
                    "account_disabled"
                    if user is not None
                    else "passkey_verification_failed"
                ),
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("audit emit failed: %s", exc)
        return _json_error(401, "passkey_failed", "Passkey verification failed.")

    from ..endpoints import _create_webauthn_success_response

    try:
        minted = await _create_webauthn_success_response(
            user,
            request,
            client_ip,
            str(credential.get("id") or "")[:128],
            started,
            extra_claims={SESSION_SCOPE_CLAIM: HOUSEHOLD_SESSION_SCOPE},
        )
    except AuthenticationError:
        return _json_error(401, "passkey_failed", "Passkey verification failed.")
    response = JSONResponse(
        content={
            "success": True,
            "username": user.username,
            "redirect": safe_redirect(payload.get("redirect")),
        }
    )
    for cookie in minted.headers.getlist("set-cookie"):
        response.headers.append("set-cookie", cookie)
    try:
        await audit_logger.log_auth_attempt(
            username=user.username,
            success=True,
            ip_address=client_ip,
            method="webauthn_member_login",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("audit emit failed: %s", exc)
    return response


@household_logout_router.post(
    "/logout",
    summary="Sign out on the household listener (the member page's button)",
    responses={302: {"description": "Cookies cleared; back to the sign-in page."}},
    status_code=status.HTTP_302_FOUND,
)
@household_logout_router.get(
    "/logout",
    summary="Sign out on the household listener",
    responses={302: {"description": "Cookies cleared; back to the sign-in page."}},
    status_code=status.HTTP_302_FOUND,
)
async def household_logout(request: Request) -> Response:
    from ..endpoints import (
        _extract_token_from_request,
        _revoke_browser_sessions_on_logout,
        token_manager,
    )

    try:
        await _revoke_browser_sessions_on_logout(request)
        token = _extract_token_from_request(request)
        if token and token_manager:
            await token_manager.create_logout_endpoint_handler(token, request)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("household logout: token withdrawal incomplete: %s", exc)

    response = RedirectResponse(url="/auth/member-login", status_code=302)
    security = get_config().security
    for name, path in (("gadnet_access_token", "/"), ("gadnet_refresh_token", "/auth")):
        response.set_cookie(
            key=name,
            value="",
            max_age=0,
            httponly=True,
            secure=True,
            samesite="strict",
            domain=security.COOKIE_DOMAIN,
            path=path,
        )
    return response


__all__ = ["household_logout_router", "member_login_router", "safe_redirect"]
