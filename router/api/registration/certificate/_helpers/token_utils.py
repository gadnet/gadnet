#!/usr/bin/env python3

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from fastapi import Request
from fastapi.responses import JSONResponse

from api.i18n import _

from ....core.config import get_config
from ....core.database import db
from ....infrastructure.error_handling.error_responses import APIResponseHelper
from ....infrastructure.logging.logger_factory import get_module_logger
from ....network.utilities import get_client_ip

if TYPE_CHECKING:
    from ....auth.models import User


def get_csrf_token_from_request(request: Request) -> str:
    return request.cookies.get("__Host-csrf_token", "")


async def check_rate_limit(
    request: Request, key_prefix: str, max_requests: int = 10, window_seconds: int = 60
) -> JSONResponse | None:
    from ....infrastructure.middleware.rate_limiting import (
        RateLimitStatus,
        unified_rate_limiter,
    )

    client_ip = get_client_ip(request)
    rate_key = f"{key_prefix}:{client_ip}"

    try:
        status, details = await unified_rate_limiter.check_rate_limit(
            identifier=rate_key,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )

        if status == RateLimitStatus.LIMITED:
            retry_after = details.get("retry_after", window_seconds)
            return APIResponseHelper.rate_limit_error(
                "Too many requests", retry_after=retry_after
            )

    except Exception as e:
        get_module_logger(__name__).warning(f"Rate limiter fallback: {e}")
        rate_data = await db.get(rate_key)
        if rate_data and rate_data.get("count", 0) >= max_requests:
            return APIResponseHelper.rate_limit_error(
                "Too many requests", retry_after=window_seconds
            )
        await db.set(
            rate_key,
            {"count": (rate_data or {}).get("count", 0) + 1},
            expire=window_seconds,
        )

    return None


def generate_webauthn_registration_options(
    username: str, challenge: str, user_handle: str
) -> dict[str, Any]:
    config = get_config()
    return {
        "challenge": challenge,
        "rp": {"id": config.pwa.RP_ID, "name": config.pwa.RP_NAME},
        "user": {
            "id": user_handle,
            "name": username,
            "displayName": f"{username} (Admin)",
        },
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257},
        ],
        "authenticatorSelection": {
            "authenticatorAttachment": "platform",
            "userVerification": "required",
            "residentKey": "required",
            "requireResidentKey": True,
        },
        "timeout": 300000,
        "attestation": "none",
    }


async def create_2fa_complete_response(
    username: str,
    roles: list,
    client_ip: str,
    cert_serial: str,
    auth_method: str,
    device_fingerprint: dict | None = None,
    request: Request | None = None,
) -> tuple[JSONResponse, Any]:
    token_response = await _create_2fa_tokens_for_account(
        username, client_ip, cert_serial, auth_method, device_fingerprint, request
    )

    access_token = token_response.access_token

    response_data = {
        "success": True,
        "message": _("2FA verification complete"),
        "access_token": access_token,
        "refresh_token": token_response.refresh_token,
        "token_type": "bearer",
        "expires_in": token_response.expires_in,
        "expires_at": (
            datetime.now(UTC) + timedelta(seconds=token_response.expires_in)
        ).isoformat(),
        "username": username,
    }

    response = JSONResponse(content=response_data)
    return response, token_response


@asynccontextmanager
async def verified_certificate_account(
    username: str | None,
    *,
    require_admin: bool = False,
    expected_uuid: str | None = None,
) -> AsyncIterator["User"]:
    from ....auth.models import User
    from ....auth.security_lock import account_lock
    from ....core.exceptions import AuthenticationError, AuthorizationError

    if not isinstance(username, str) or not username:
        raise AuthenticationError("Account is unavailable for authentication")
    async with account_lock(username):
        user_data = await db.get_user_safe(username)
        if not isinstance(user_data, dict):
            raise AuthenticationError("Account is unavailable for authentication")
        try:
            user = User.model_validate(user_data)
        except (TypeError, ValueError):
            raise AuthenticationError(
                "Account is unavailable for authentication"
            ) from None
        if user.username != username or not user.is_active:
            raise AuthenticationError("Account is unavailable for authentication")
        if expected_uuid is not None and user.uuid != expected_uuid:
            raise AuthenticationError("Account identity changed during authentication")
        if require_admin and "admin" not in user.roles:
            raise AuthorizationError("Account has no administrator authority")
        yield user


async def _create_2fa_tokens_for_account(
    username: str,
    client_ip: str,
    cert_serial: str,
    auth_method: str,
    device_fingerprint: dict | None,
    request: Request | None,
) -> Any:
    from ....auth.tokens import token_manager

    async with verified_certificate_account(username) as user:
        extra_claims = {
            "auth_method": auth_method,
            "client_ip": client_ip,
            "certificate_serial": str(cert_serial),
            "2fa_verified": True,
        }
        if device_fingerprint:
            extra_claims["device_fingerprint"] = device_fingerprint
        return await token_manager.create_tokens(
            user=user,
            request=request,
            extra_claims=extra_claims,
            access_token_ttl_minutes=480,
        )


def set_auth_cookie(response: JSONResponse, token: Any) -> JSONResponse:
    access_token = (
        getattr(token, "access_token", token) if not isinstance(token, str) else token
    )
    refresh_token = (
        getattr(token, "refresh_token", None) if not isinstance(token, str) else None
    )

    response.set_cookie(
        key="gadnet_access_token",
        value=access_token,
        max_age=28800,
        httponly=True,
        secure=True,
        samesite="lax",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/",
    )

    if refresh_token:
        response.set_cookie(
            key="gadnet_refresh_token",
            value=refresh_token,
            max_age=get_config().security.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
            httponly=True,
            secure=True,
            samesite="lax",
            domain=get_config().security.COOKIE_DOMAIN,
            path="/auth",
        )

    return response
