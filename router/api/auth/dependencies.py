#!/usr/bin/env python3

import hmac
import ipaddress
from copy import deepcopy

from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from api.i18n import _

from ..core.database import db
from ..core.exceptions import (
    HTTPAuthenticationError,
    HTTPAuthorizationError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
)
from ..core.lazy import get_security_manager as _get_security_manager
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.validation.validation_utils import ValidationUtils
from ..network.utilities import get_client_ip
from .models import User

_MOCK_ADMIN_UUID = "00000000-0000-4000-8000-000000000001"


_USER_LOOKUP_MEMO: dict[str, tuple[float, dict]] = {}
_USER_LOOKUP_MEMO_MAX = 64


def invalidate_user_lookup_memo(username: str | None = None) -> None:
    if username is None:
        _USER_LOOKUP_MEMO.clear()
    else:
        _USER_LOOKUP_MEMO.pop(username, None)


async def get_user_by_username(username: str) -> dict | None:
    import time

    from ..core.config import _get_system_value

    now = time.monotonic()
    hit = _USER_LOOKUP_MEMO.get(username)
    if hit is not None and hit[0] > now:
        return deepcopy(hit[1])

    user = await db.get_user_safe(username)
    ttl = int(_get_system_value("AUTH_USER_LOOKUP_TTL_SEC", 3, int))
    if user is not None and ttl > 0:
        if len(_USER_LOOKUP_MEMO) >= _USER_LOOKUP_MEMO_MAX:
            _USER_LOOKUP_MEMO.clear()
        _USER_LOOKUP_MEMO[username] = (now + ttl, deepcopy(user))
    return deepcopy(user)


security_scheme = HTTPBearer()


async def get_current_user_with_cookie_support(request: Request) -> User:
    token = None

    token = request.cookies.get("gadnet_access_token")

    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]

    if not token:
        raise HTTPAuthenticationError("No authentication token provided")

    return await _authenticate_token(token)


async def _authenticate_token(token: str) -> User:
    try:
        payload = await _get_security_manager().validate_jwt_token(token, "access")
        if not payload:
            raise HTTPAuthenticationError("Invalid or expired token")

        username = payload.get("sub")
        if not username:
            raise HTTPAuthenticationError("Invalid token payload")

        user_data = await get_user_by_username(username)
        if not user_data:
            raise HTTPAuthenticationError("User not found")

        user = User(**user_data)
        if not user.is_active:
            raise HTTPAuthenticationError("Account disabled")

        get_module_logger(__name__).debug(
            f"Successfully authenticated user: {username}"
        )
        return user

    except HTTPAuthenticationError:
        raise
    except HTTPException:
        raise
    except KeyError as e:
        get_module_logger(__name__).error(f"Token payload missing required field: {e}")
        raise HTTPAuthenticationError(f"Invalid token structure: missing {e}")
    except ValueError as e:
        get_module_logger(__name__).error(f"Token value error: {e}")
        raise HTTPAuthenticationError(f"Token processing error: {e}")
    except Exception as e:
        get_module_logger(__name__).error(f"Unexpected authentication error: {e}")
        raise HTTPAuthenticationError("Authentication service error")


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
) -> User:
    try:
        if not credentials or not credentials.credentials:
            raise HTTPAuthenticationError("No authentication token provided")

        return await _authenticate_token(credentials.credentials)

    except HTTPAuthenticationError:
        raise
    except HTTPException:
        raise
    except KeyError as e:
        get_module_logger(__name__).error(f"Token payload missing required field: {e}")
        raise HTTPAuthenticationError(f"Invalid token structure: missing {e}")
    except ValueError as e:
        get_module_logger(__name__).error(f"Token data validation error: {e}")
        raise HTTPAuthenticationError("Invalid token data format")
    except Exception as e:
        get_module_logger(__name__).critical(
            f"SECURITY: Unexpected authentication error: {type(e).__name__}: {e}"
        )
        raise HTTPAuthenticationError("Authentication service temporarily unavailable")


def _get_mock_admin_from_request(request: Request) -> User | None:
    import os as _os

    from ..core.config import (
        ENVIRONMENT,
    )
    from ..network.utilities import get_client_ip as _gci

    _mock_admin_requested = _os.getenv("GADNET_TEST_MOCK_ADMIN") == "1"
    if _mock_admin_requested and ENVIRONMENT == "production":
        raise RuntimeError("GADNET_TEST_MOCK_ADMIN must NOT be set in production")

    if ENVIRONMENT in ("development", "testing") and _mock_admin_requested:
        _client_host = _gci(request) if request.client else ""
        if _client_host in {"127.0.0.1", "::1", "localhost"}:
            get_module_logger(__name__).debug(
                "Dev-launcher mock admin: returning synthetic admin user"
            )
            return User(
                uuid=_MOCK_ADMIN_UUID,
                username="windows-test-admin",
                full_name="Windows Test Admin",
                email="admin@localhost.local",
                hashed_password="mock-not-used",
                roles=["admin"],
                is_active=True,
            )

    return None


async def get_current_user_from_request(request: Request) -> User:
    mock_admin = _get_mock_admin_from_request(request)
    if mock_admin is not None:
        return mock_admin

    cached_user = getattr(request.state, "user_obj", None)
    if cached_user is not None:
        return cached_user

    if hasattr(request.state, "user") and request.state.user:
        user_data = request.state.user
        username = user_data.get("sub")
        if username:
            user_db_data = await get_user_by_username(username)
            if user_db_data:
                user = User(**user_db_data)
                if user.is_active:
                    get_module_logger(__name__).debug(
                        f"User authenticated via certificate: {username}"
                    )
                    request.state.user_obj = user
                    return user
                raise HTTPAuthenticationError("Account disabled")

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:]
        user = await _authenticate_token(token)
        request.state.user_obj = user
        return user

    if hasattr(request.state, "cert_username") and getattr(
        request.state, "webauthn_admin", False
    ):
        username = request.state.cert_username
        user_db_data = await get_user_by_username(username)
        if user_db_data:
            user = User(**user_db_data)
            if user.is_active:
                get_module_logger(__name__).debug(
                    f"User authenticated via WebAuthn middleware: {username}"
                )
                request.state.user_obj = user
                return user

    cookie_token = request.cookies.get("gadnet_access_token")
    if cookie_token:
        user = await _authenticate_token(cookie_token)
        request.state.user_obj = user
        return user

    raise HTTPAuthenticationError("No authentication provided")


def require_roles(required_roles: list[str]):

    async def check_roles(
        request: Request,
        current_user: User = Depends(get_current_user_from_request),
    ) -> User:
        available_roles = current_user.roles
        if getattr(request.state, "household_listener", False) is True:
            available_roles = [role for role in available_roles if role == "user"]
        if not any(role in available_roles for role in required_roles):
            get_module_logger(__name__).warning(
                f"Access denied for user {current_user.username} "
                f"on {request.method} {request.url.path}: "
                f"required {required_roles}, has {current_user.roles}"
            )
            try:
                from ..infrastructure.logging.audit_logger import audit_logger

                client_host = get_client_ip(request)
                await audit_logger.log_authorization_failure(
                    username=current_user.username,
                    resource=f"{request.method} {request.url.path}",
                    required_roles=list(required_roles),
                    user_roles=list(current_user.roles),
                    ip_address=client_host,
                )
            except Exception as audit_err:
                get_module_logger(__name__).debug(
                    "audit_logger.log_authorization_failure suppressed: %s",
                    audit_err,
                )
            raise HTTPAuthorizationError(
                f"Requires one of: {', '.join(required_roles)}"
            )

        get_module_logger(__name__).debug(
            f"Role check passed for user {current_user.username} on {request.url.path}"
        )
        return current_user

    return check_roles


require_admin = require_roles(["admin"])

require_super_admin = require_roles(["super_admin"])


def require_recent_webauthn(max_age_sec: int = 300):

    async def check(
        request: Request,
        current_user: User = Depends(get_current_user_from_request),
    ) -> User:
        from .fresh_proof import has_fresh_proof

        if not await has_fresh_proof(
            request, current_user.username, max_age_sec, allow_tls=False
        ):
            raise HTTPAuthenticationError(
                _("Recent WebAuthn verification required for this action.")
            )
        return current_user

    return check


async def require_key_export_proof(
    request: Request,
    current_user: User = Depends(require_admin),
) -> User:
    from .fresh_proof import has_fresh_proof

    if not await has_fresh_proof(request, current_user.username, purpose="key-export"):
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            detail={
                "message": _(
                    "Recent identity verification required before exporting keys."
                ),
                "step_up_required": True,
                "return_to": (
                    "/admin/certificates"
                    if "/ca/" in request.url.path
                    else "/admin/recovery"
                ),
                "username": current_user.username,
            },
        )
    return current_user


async def require_new_passkey_proof(
    request: Request,
    current_user: User = Depends(require_admin),
) -> User:
    from .fresh_proof import has_fresh_proof

    if not await has_fresh_proof(request, current_user.username):
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            detail={
                "message": _(
                    "Confirm it is you (passkey sign-in within the last 5 minutes, "
                    "or the admin certificate) before adding a passkey."
                ),
                "step_up_required": True,
                "return_to": "/admin/credentials",
                "username": current_user.username,
            },
        )
    return current_user


async def require_update_admin_proof(
    request: Request,
    current_user: User = Depends(require_admin),
) -> User:
    from .fresh_proof import has_fresh_proof

    if not await has_fresh_proof(request, current_user.username):
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            detail={
                "message": _(
                    "Confirm it is you (passkey sign-in within the last 5 minutes, "
                    "or the admin certificate) before changing system updates."
                ),
                "step_up_required": True,
                "return_to": "/admin/settings",
                "username": current_user.username,
            },
        )
    return current_user


async def require_est_admin_proof(
    request: Request,
    current_user: User = Depends(require_admin),
) -> User:
    from .fresh_proof import has_fresh_proof

    if not await has_fresh_proof(request, current_user.username):
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            detail={
                "message": _(
                    "Confirm it is you (passkey sign-in within the last 5 minutes, "
                    "or the admin certificate) before managing EST enrollment."
                ),
                "step_up_required": True,
                "return_to": "/admin/est",
                "username": current_user.username,
            },
        )
    return current_user


async def require_monitoring_off_proof(
    request: Request,
    current_user: User = Depends(require_admin),
) -> User:
    from .fresh_proof import has_fresh_proof

    if not await has_fresh_proof(request, current_user.username):
        raise HTTPException(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            detail={
                "message": _(
                    "Confirm it is you (passkey sign-in within the last 5 minutes, "
                    "or the admin certificate) before turning off WordPress monitoring."
                ),
                "step_up_required": True,
                "return_to": "/admin/plugins",
                "username": current_user.username,
            },
        )
    return current_user


async def validate_network_access(request: Request):
    client_ip = get_client_ip(request)

    try:
        if not await ValidationUtils.validate_network_access_async(client_ip):
            get_module_logger(__name__).warning(
                f"Network access denied for IP: {client_ip}"
            )
            raise HTTPAuthorizationError("Network access denied")

        get_module_logger(__name__).debug(
            f"Network access validated for IP: {client_ip}"
        )

    except HTTPAuthorizationError:
        raise
    except ipaddress.AddressValueError as e:
        get_module_logger(__name__).error(
            f"Invalid IP address format for {client_ip}: {e}"
        )
        raise HTTPAuthorizationError("Invalid client IP address")
    except Exception as e:
        get_module_logger(__name__).error(
            f"Network validation error for {client_ip}: {type(e).__name__}: {e}"
        )
        raise HTTPAuthorizationError("Network validation service unavailable")


async def validate_device_access(
    request: Request, current_user: User = Depends(get_current_user)
):
    try:
        device_fingerprint = request.headers.get("x-device-fingerprint")
        if not device_fingerprint:
            get_module_logger(__name__).warning(
                f"No device fingerprint provided for user {current_user.username}"
            )
            raise HTTPAuthorizationError("Device fingerprint required")

        device_key = f"user_device:{current_user.username}:{device_fingerprint}"
        device_data = await db.get(device_key)

        if not device_data:
            get_module_logger(__name__).warning(
                f"Unregistered device access attempt by {current_user.username}: {device_fingerprint}"
            )
            raise HTTPAuthorizationError("Device not registered")

        if not device_data.get("is_active", True):
            get_module_logger(__name__).warning(
                f"Disabled device access attempt by {current_user.username}: {device_fingerprint}"
            )
            raise HTTPAuthorizationError("Device is disabled")

        get_module_logger(__name__).debug(
            f"Device access validated for user {current_user.username}"
        )

    except HTTPAuthorizationError:
        raise
    except HTTPException:
        raise
    except KeyError as e:
        get_module_logger(__name__).error(
            f"Device data missing required field for {current_user.username}: {e}"
        )
        raise HTTPAuthorizationError("Invalid device registration data")
    except Exception as e:
        get_module_logger(__name__).error(
            f"Device validation error for {current_user.username}: {type(e).__name__}: {e}"
        )
        raise HTTPAuthorizationError("Device validation service unavailable")


def require_api_key(api_key_header: str = "X-API-Key"):

    async def validate_api_key(request: Request):
        api_key = request.headers.get(api_key_header)
        if not api_key:
            raise HTTPAuthenticationError(f"Missing {api_key_header} header")

        api_key_data = await db.get(f"api_key:{api_key}")
        if not api_key_data:
            get_module_logger(__name__).warning(
                f"Invalid API key attempted: {api_key[:8]}..."
            )
            raise HTTPAuthenticationError("Invalid API key")

        if not api_key_data.get("is_active", True):
            get_module_logger(__name__).warning(
                f"Disabled API key attempted: {api_key[:8]}..."
            )
            raise HTTPAuthenticationError("API key is disabled")

        api_key_data["last_used"] = db.get_current_timestamp()
        await db.set(f"api_key:{api_key}", api_key_data)

        get_module_logger(__name__).debug(f"API key validated: {api_key[:8]}...")
        return api_key_data

    return validate_api_key


async def rate_limit_dependency(request: Request):
    try:
        client_ip = get_client_ip(request)

        rate_limit_key = f"rate_limit_ip:{client_ip}"
        current_requests = await db.get(rate_limit_key) or 0

        from ..core.config import get_config
        from ..infrastructure.middleware.rate_limiting.types import parse_rate_limit

        config = get_config()
        max_requests, window_seconds = parse_rate_limit(
            config.security.RATE_LIMIT_PER_MINUTE
        )

        if current_requests >= max_requests:
            get_module_logger(__name__).warning(
                f"Rate limit exceeded for IP {client_ip}: {current_requests}/{max_requests}"
            )
            raise HTTPRateLimitError(detail=_("Rate limit exceeded"))

        await db.set(rate_limit_key, current_requests + 1, expire=window_seconds)

        get_module_logger(__name__).debug(
            f"Rate limit check passed for IP {client_ip}: {current_requests + 1}/{max_requests}"
        )

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Rate limit check error for {get_client_ip(request)}: {e}"
        )
        raise HTTPServiceUnavailableError(
            detail=_("Rate limiting service unavailable - access denied for security"),
        ) from e


async def verify_csrf_token(
    request: Request, x_csrf_token: str = Header(None, alias="X-CSRF-Token")
) -> bool:
    path = request.url.path
    method = request.method
    try:
        if not x_csrf_token:
            get_module_logger(__name__).warning(
                f"CSRF token missing from {get_client_ip(request)} on {method} {path}"
            )
            raise HTTPAuthorizationError(
                detail=_("CSRF token missing - request blocked for security"),
            )

        session_token = request.cookies.get("__Host-csrf_token")
        if not session_token:
            get_module_logger(__name__).warning(
                f"No session CSRF token for {get_client_ip(request)} on {method} {path}"
            )
            raise HTTPAuthorizationError(
                detail=_("No session CSRF token - please refresh page"),
            )

        if len(x_csrf_token) < 16 or len(session_token) < 16:
            get_module_logger(__name__).warning(
                f"Invalid CSRF token format from {get_client_ip(request)} on {method} {path}"
            )
            raise HTTPAuthorizationError(detail=_("Invalid CSRF token format"))

        if not hmac.compare_digest(x_csrf_token, session_token):
            get_module_logger(__name__).warning(
                f"Invalid CSRF token from {get_client_ip(request)} on {method} {path}"
            )
            raise HTTPAuthorizationError(
                detail=_("Invalid CSRF token - request blocked"),
            )

        get_module_logger(__name__).debug(
            f"CSRF token validated for {get_client_ip(request)} on {path}"
        )
        return True

    except HTTPException:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"CSRF validation error: {type(e).__name__}: {e}"
        )
        raise HTTPServiceUnavailableError(
            detail=_(
                "CSRF protection service unavailable - access denied for security"
            ),
        ) from e


async def verify_csrf_token_state_changing(
    request: Request, x_csrf_token: str = Header(None, alias="X-CSRF-Token")
) -> bool:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return True
    return await verify_csrf_token(request, x_csrf_token)


def create_permission_checker(resource: str, action: str):

    async def check_permission(current_user: User = Depends(get_current_user)) -> User:
        try:
            permissions_key = f"user_permissions:{current_user.username}"
            permissions = await db.get(permissions_key) or {}

            resource_permissions = permissions.get(resource, [])

            if action not in resource_permissions and "all" not in resource_permissions:
                get_module_logger(__name__).warning(
                    f"Permission denied for user {current_user.username}: {action} on {resource}"
                )
                raise HTTPAuthorizationError(
                    f"Permission denied: {action} on {resource}"
                )

            get_module_logger(__name__).debug(
                f"Permission granted for user {current_user.username}: {action} on {resource}"
            )
            return current_user

        except HTTPAuthorizationError:
            raise
        except HTTPException:
            raise
        except KeyError as e:
            get_module_logger(__name__).error(
                f"Permission data missing field for {current_user.username}: {e}"
            )
            raise HTTPAuthorizationError("Invalid permission structure")
        except TypeError as e:
            get_module_logger(__name__).error(
                f"Permission type error for {current_user.username}: {e}"
            )
            raise HTTPAuthorizationError("Invalid permission data type")
        except Exception as e:
            get_module_logger(__name__).critical(
                f"SECURITY: Permission check system error for {current_user.username}: {type(e).__name__}: {e}"
            )
            raise HTTPAuthorizationError(
                "Permission validation service unavailable - access denied"
            )

    return check_permission


def require_device_ownership(operation: str = "access"):

    async def validate_ownership(
        mac_address: str, current_user: User = Depends(get_current_user)
    ) -> str:
        try:
            from ..devices import device_ownership_manager

            await device_ownership_manager.validate_device_access(
                mac_address, current_user, operation
            )

            get_module_logger(__name__).debug(
                f"Device ownership validated: {current_user.username} can {operation} device {mac_address}"
            )
            return mac_address

        except HTTPAuthorizationError:
            raise
        except Exception as e:
            get_module_logger(__name__).error(
                f"Device ownership validation error: {type(e).__name__}: {e}"
            )
            raise HTTPAuthorizationError(
                "Device ownership validation service unavailable - access denied"
            )

    return validate_ownership
