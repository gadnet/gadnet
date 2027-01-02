import base64
import binascii
import json
import secrets
import time
import traceback as _traceback_module
import urllib.parse
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeGuard

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from ..core.config import get_config
from ..core.exceptions import (
    AuthenticationError,
    HTTPAuthenticationError,
    HTTPInternalError,
    NetworkError,
)
from ..core.redirects import safe_local_path
from ..core.responses import (
    ErrorCodes,
    error_response,
    internal_error_response,
    service_unavailable_response,
    unauthorized_response,
)
from ..infrastructure.errors.responses import (
    ADMIN_RESPONSES,
    AUTH_RESPONSES,
    PUBLIC_RESPONSES,
)
from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.utilities import get_client_ip
from .dependencies import get_current_user_with_cookie_support, require_admin
from .models import UnlockRequest, User
from .schemas import (
    AuthAdminStatusResponse,
    AuthCertificate2FAResponse,
    AuthCertSessionResponse,
    AuthCsrfTokenResponse,
    AuthLoginAction,
    AuthLoginActions,
    AuthLoginOptionsResponse,
    AuthLogoutResponse,
    AuthRefreshMethodNotAllowedResponse,
    AuthRefreshResponse,
    AuthSessionConfigResponse,
    AuthStatusResponse,
    AuthTokenStatsResponse,
    AuthUnlockChallengeResponse,
    AuthUnlockResponse,
    AuthUserTokenStatsResponse,
    AuthWebAuthnBeginResponse,
    AuthWebAuthnCompleteResponse,
    AuthWebAuthnDiagnosticsResponse,
    MeResponse,
    RefreshTokenRequest,
    SecureCertificateRequest,
    SecureWebAuthnRequest,
)

if TYPE_CHECKING:
    from ..core.database import UnifiedDatabase


def _verify_pin_url(
    cert_serial: str, redirect: str | None, reason: str | None = None
) -> str:
    url = "/registration/certificate/verify-pin?cert_serial=" + urllib.parse.quote(
        cert_serial, safe=""
    )
    if reason:
        url += f"&reason={reason}"
    if redirect:
        url += f"&redirect={urllib.parse.quote(redirect, safe='/')}"
    return url


def _validate_redirect_url(redirect: str | None) -> str | None:
    if not redirect:
        return None
    if safe_local_path(redirect) is None:
        get_module_logger(__name__).warning(
            f"Blocked open redirect attempt: {redirect!r}"
        )
        return None
    return redirect


auth_router = APIRouter(prefix="/auth", tags=["authentication"])

me_router = APIRouter(tags=["authentication"])


@me_router.get(
    "/api/me",
    response_model=MeResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Return identity of the currently authenticated user",
)
async def get_me(
    current_user: User = Depends(get_current_user_with_cookie_support),
) -> MeResponse:
    return MeResponse(
        username=current_user.username,
        user_uuid=current_user.uuid,
        roles=list(current_user.roles or []),
    )


_audit_silent_logger = get_module_logger(__name__)

try:
    from ..security.manager import security_manager
    from . import webauthn_manager
    from .middleware import limiter

    from .services import two_fa_manager
    from .services.two_fa_manager import TwoFANotConfiguredError
    from .tokens import token_manager

    _import_error = None
except ImportError as e:
    _import_error = str(e)
    get_module_logger(__name__).error(
        f"CRITICAL: Failed to import authentication dependencies: {e}"
    )
    get_module_logger(__name__).error(f"Traceback:\n{_traceback_module.format_exc()}")
    security_manager = None
    webauthn_manager = None
    token_manager = None
    limiter = None
    two_fa_manager = None
    TwoFANotConfiguredError = Exception  # type: ignore[misc]


def _check_managers_initialized() -> JSONResponse | None:
    missing = []
    if security_manager is None:
        missing.append("security_manager")
    if token_manager is None:
        missing.append("token_manager")
    if two_fa_manager is None:
        missing.append("two_fa_manager")

    if missing:
        get_module_logger(__name__).error(
            f"Auth managers not initialized: {missing}. Import error: {_import_error}"
        )
        return service_unavailable_response(
            message="Authentication service temporarily unavailable", retry_after=5
        )
    return None


_RATE_LIMIT_WRAPPERS: dict[tuple[str, str], Any] = {}


def _rate_limit_endpoint_name(request: Request) -> tuple[str, str]:
    ep = None
    if getattr(request, "scope", None) and "endpoint" in request.scope:
        ep = request.scope["endpoint"]
    return (
        getattr(ep, "__module__", __name__),
        getattr(ep, "__name__", "_rate_check"),
    )


async def _apply_rate_limit(request: Request, limit_string: str) -> None:
    module, name = _rate_limit_endpoint_name(request)
    cache_key = (f"{module}.{name}", limit_string)
    wrapper = _RATE_LIMIT_WRAPPERS.get(cache_key)
    if wrapper is None:
        stale = [k for k in _RATE_LIMIT_WRAPPERS if k[0] == cache_key[0]]
        for k in stale:
            _RATE_LIMIT_WRAPPERS.pop(k, None)
        if stale:
            for attr in (
                "_route_limits",
                "_dynamic_route_limits",
                "_Limiter__marked_for_limiting",
            ):
                registry = getattr(limiter, attr, None)
                if isinstance(registry, dict):
                    registry.pop(cache_key[0], None)

        async def _rate_check(request: Request) -> None:
            pass

        _rate_check.__name__ = name
        _rate_check.__module__ = module
        wrapper = limiter.limit(limit_string)(_rate_check)
        _RATE_LIMIT_WRAPPERS[cache_key] = wrapper

    await wrapper(request)


async def _validate_and_decode_certificate(
    cert_request: "SecureCertificateRequest", client_ip: str
) -> tuple[str, str, str | None, JSONResponse | None]:
    username = cert_request.username
    certificate_b64 = cert_request.certificate
    device_fingerprint = cert_request.device_fingerprint

    if not username or not certificate_b64:
        raise HTTPAuthenticationError("Username and certificate required")

    import re as _re

    if len(username) > 64 or not _re.match(r"^[a-zA-Z][a-zA-Z0-9_-]*$", username):
        if security_manager:
            await security_manager.record_failed_attempt(
                client_ip, "certificate_invalid_username"
            )
        raise HTTPAuthenticationError("Invalid username format")

    try:
        certificate_pem = base64.b64decode(certificate_b64).decode()
        if not certificate_pem.startswith("-----BEGIN CERTIFICATE-----"):
            raise ValueError("Invalid PEM format")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        if security_manager:
            await security_manager.record_failed_attempt(
                client_ip, "certificate_decode_error"
            )
        raise HTTPAuthenticationError("Invalid certificate encoding or format")

    return username, certificate_pem, device_fingerprint, None


async def _verify_certificate_for_user(
    certificate_pem: str,
    username: str,
    client_ip: str,
    device_fingerprint: str | None,
) -> Any:
    cert_verification_result = await security_manager.verify_certificate_enhanced(
        certificate_pem,
        username,
        client_ip=client_ip,
        device_fingerprint=device_fingerprint,
    )

    if not cert_verification_result.valid:
        await security_manager.record_failed_attempt(
            client_ip, f"certificate_{cert_verification_result.failure_reason}"
        )
        await security_manager.log_security_event(
            severity="HIGH",
            event_type="certificate_authentication_failed",
            details={
                "username": username,
                "client_ip": client_ip,
                "failure_reason": cert_verification_result.failure_reason,
                "certificate_serial": cert_verification_result.certificate_serial,
            },
        )
        raise HTTPAuthenticationError(
            f"Certificate authentication failed: {cert_verification_result.failure_reason}"
        )

    return cert_verification_result


async def _get_and_validate_user_for_cert(
    username: str, client_ip: str, certificate_serial: str
) -> Any:
    from ..core.database import db
    from .models import User

    user_data = await db.get_user_safe(username)
    if not user_data:
        await security_manager.record_failed_attempt(
            client_ip, "certificate_user_not_found"
        )
        raise HTTPAuthenticationError("User not found")

    user = User(**user_data)

    if not user.is_active or not user.is_admin():
        await security_manager.record_failed_attempt(
            client_ip, "certificate_unauthorized_user"
        )
        raise HTTPAuthenticationError(
            "Certificate authentication only allowed for active admin users"
        )

    user_cert_serial = (
        user_data.get("certificate_serial")
        if isinstance(user_data, dict)
        else getattr(user, "certificate_serial", None)
    )

    if user_cert_serial:
        if str(certificate_serial) != str(user_cert_serial):
            await security_manager.record_failed_attempt(
                client_ip, "certificate_not_bound_to_user"
            )
            get_module_logger(__name__).warning(
                f"Certificate serial {certificate_serial} not bound to user {username} (expected: {user_cert_serial})"
            )
            raise HTTPAuthenticationError("Certificate not authorized for this user")
        get_module_logger(__name__).info(
            f"FLOW: Certificate serial {certificate_serial} verified for user {username}"
        )
    else:
        await security_manager.record_failed_attempt(
            client_ip, "user_has_no_certificates"
        )
        get_module_logger(__name__).warning(
            f"FLOW: User {username} has no certificate_serial in database"
        )
        raise HTTPAuthenticationError("User has no authorized certificates")

    return user


async def _create_certificate_auth_response(
    user: Any,
    client_ip: str,
    certificate_serial: str,
    device_fingerprint: str | None,
) -> JSONResponse:
    import secrets

    from ..core.database import db

    try:
        await two_fa_manager.verify_2fa_required(str(certificate_serial))
    except TwoFANotConfiguredError:
        get_module_logger(__name__).critical(
            f"SECURITY: Certificate login DENIED - 2FA not configured for {user.username}, "
            f"cert:{certificate_serial[:16]}..."
        )
        await security_manager.log_security_event(
            severity="HIGH",
            event_type="certificate_login_denied_no_2fa",
            details={
                "username": user.username,
                "client_ip": client_ip,
                "certificate_serial": str(certificate_serial),
                "reason": "2FA_NOT_CONFIGURED",
            },
        )
        return error_response(
            error="Two-factor authentication must be configured before admin access",
            error_code=ErrorCodes.AUTH_2FA_REQUIRED,
            status_code=403,
            details={"setup_url": "/admin/setup/2fa"},
        )

    two_fa_status = await two_fa_manager.get_2fa_status(str(certificate_serial))
    two_fa_method = two_fa_status.method.value if two_fa_status.method else "pin"

    partial_token = secrets.token_urlsafe(48)

    partial_auth_data = {
        "username": user.username,
        "roles": user.roles,
        "client_ip": client_ip,
        "certificate_serial": str(certificate_serial),
        "device_fingerprint": device_fingerprint,
        "created_at": datetime.now(UTC).isoformat(),
        "step": "certificate_verified",
        "two_fa_method": two_fa_method,
    }
    await db.set(f"cert_partial_auth:{partial_token}", partial_auth_data, expire=300)

    get_module_logger(__name__).info(
        f"FLOW[CERT-LOGIN]: 2FA required for {user.username}, "
        f"serial: {certificate_serial[:16]}..., method: {two_fa_method}, partial_token issued"
    )

    await security_manager.log_security_event(
        severity="LOW",
        event_type="certificate_2fa_required",
        details={
            "username": user.username,
            "client_ip": client_ip,
            "certificate_serial": str(certificate_serial),
            "two_fa_method": two_fa_method,
        },
    )

    if two_fa_method == "passkey":
        verify_message = "Certificate verified. Please complete passkey verification."
        verify_url = "/registration/certificate/verify-passkey"
    else:
        verify_message = (
            "Certificate verified. Please enter your certificate PIN to complete login."
        )
        verify_url = "/registration/certificate/verify-pin"

    return JSONResponse(
        content={
            "success": True,
            "requires_2fa": True,
            "cert_serial": str(certificate_serial),
            "partial_token": partial_token,
            "two_fa_method": two_fa_method,
            "message": verify_message,
            "verify_url": verify_url,
            "expires_in": 300,
        }
    )


@auth_router.post(
    "/certificate",
    response_model=AuthCertificate2FAResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Certificate-based admin login (2FA gated)",
    tags=["Authentication"],
)
async def certificate_login(request: Request, cert_request: SecureCertificateRequest):
    if not limiter:
        return service_unavailable_response("Authentication service unavailable")

    manager_error = _check_managers_initialized()
    if manager_error:
        return manager_error

    await _apply_rate_limit(request, "5 per minute")

    try:
        client_ip = get_client_ip(request)
        get_module_logger(__name__).info(
            f"FLOW[CERT-LOGIN]: Certificate login attempt from {client_ip} for user: {cert_request.username}"
        )

        username, certificate_pem, device_fingerprint, _ = (
            await _validate_and_decode_certificate(cert_request, client_ip)
        )
        get_module_logger(__name__).info(
            f"FLOW[CERT-LOGIN]: Certificate decoded for {username}"
        )

        cert_result = await _verify_certificate_for_user(
            certificate_pem, username, client_ip, device_fingerprint
        )
        get_module_logger(__name__).info(
            f"FLOW[CERT-LOGIN]: Certificate verified, serial: {cert_result.certificate_serial}"
        )

        user = await _get_and_validate_user_for_cert(
            username, client_ip, cert_result.certificate_serial
        )
        get_module_logger(__name__).info(
            f"FLOW[CERT-LOGIN]: User validated: {username}, roles: {user.roles}"
        )

        if device_fingerprint:
            device_bound = await security_manager.validate_device_binding(
                username, device_fingerprint, client_ip
            )
            if not device_bound:
                await security_manager.record_failed_attempt(
                    client_ip, "certificate_device_binding_failed"
                )
                raise HTTPAuthenticationError("Device binding validation failed")
            get_module_logger(__name__).info(
                f"FLOW[CERT-LOGIN]: Device binding validated for {username}"
            )

        get_module_logger(__name__).info(
            f"FLOW[CERT-LOGIN]: SUCCESS - Creating auth response for {username}"
        )
        return await _create_certificate_auth_response(
            user, client_ip, cert_result.certificate_serial, device_fingerprint
        )

    except HTTPAuthenticationError:
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"Certificate authentication error: {e}")
        await security_manager.log_security_event(
            severity="CRITICAL",
            event_type="certificate_authentication_system_error",
            details={
                "error": str(e),
                "client_ip": get_client_ip(request),
                "username": (
                    cert_request.username
                    if hasattr(cert_request, "username")
                    else "unknown"
                ),
            },
        )
        raise HTTPInternalError("Certificate authentication system error")


@auth_router.get(
    "/webauthn/diagnostics",
    response_model=AuthWebAuthnDiagnosticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="WebAuthn environment dump (admin debug)",
    tags=["Authentication"],
)
async def webauthn_diagnostics(request: Request):
    from .dependencies import get_current_user_from_request

    try:
        current_user = await get_current_user_from_request(request)
        if not current_user or "admin" not in current_user.roles:
            return JSONResponse(
                content={"error": "Admin access required"}, status_code=403
            )
    except Exception:
        get_module_logger(__name__).debug(
            "Authentication check failed for diagnostics endpoint"
        )
        return JSONResponse(
            content={"error": "Authentication required"}, status_code=401
        )

    config = get_config()

    allowed_origins = getattr(config.security, "WEBAUTHN_ALLOWED_ORIGINS", []) or []

    from ..core.config import SYSTEM_CONFIG

    rp_id = getattr(
        config.pwa, "RP_ID", SYSTEM_CONFIG.get("DEFAULT_HOSTNAME", "gadnet")
    )
    rp_name = getattr(config.pwa, "RP_NAME", "GADNET")

    return {
        "server_time": datetime.now(UTC).isoformat(),
        "client_ip": get_client_ip(request),
        "is_https": request.url.scheme == "https",
        "protocol": request.url.scheme,
        "host": request.url.hostname,
        "port": request.url.port,
        "origin": request.headers.get("origin"),
        "rp_id": rp_id,
        "rp_name": rp_name,
        "allowed_origins": allowed_origins,
        "webauthn_enabled": webauthn_manager is not None,
        "headers": {
            "user_agent": (request.headers.get("user-agent", ""))[:150],
            "sec_fetch_mode": request.headers.get("sec-fetch-mode"),
            "sec_fetch_site": request.headers.get("sec-fetch-site"),
        },
        "troubleshooting_tips": [
            "Ensure you are using HTTPS (WebAuthn requires secure context)",
            "Check if your browser supports WebAuthn (Chrome 67+, Firefox 60+, Safari 13+, Edge 79+)",
            "If in captive portal, open a full browser and navigate to the URL manually",
            "Verify the CA certificate is installed if using custom CA",
        ],
    }


@auth_router.post(
    "/webauthn/authenticate/begin",
    response_model=AuthWebAuthnBeginResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Generate WebAuthn authentication challenge",
    tags=["Authentication"],
)
async def webauthn_auth_begin(
    request: Request, response: Response, username: str | None = None
):
    await _apply_rate_limit(request, "40 per minute")

    try:
        if not webauthn_manager:
            raise HTTPInternalError("WebAuthn service unavailable")

        if not security_manager:
            raise HTTPInternalError("Security service unavailable")

        if username:
            if (
                not isinstance(username, str)
                or len(username) == 0
                or len(username) > 64
            ):
                get_module_logger(__name__).warning(
                    f"Invalid username length in WebAuthn request from {get_client_ip(request)}"
                )
                raise HTTPAuthenticationError("Invalid username format")

            if not username.replace("_", "").replace("-", "").isalnum():
                await security_manager.record_failed_attempt(
                    get_client_ip(request), "webauthn_invalid_username"
                )
                get_module_logger(__name__).warning(
                    f"Invalid username format in WebAuthn request from {get_client_ip(request)}: {username}"
                )
                raise HTTPAuthenticationError("Invalid username format")

        from .webauthn.utils import issue_ceremony_cookie

        ceremony_binding = issue_ceremony_cookie(response)
        options = await webauthn_manager.generate_authentication_options(
            username, ceremony_binding=ceremony_binding
        )
        return {"success": True, "options": options}
    except HTTPAuthenticationError:
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"WebAuthn auth begin error: {e}")
        raise HTTPInternalError("Authentication setup failed")


async def _validate_webauthn_request(
    response: "SecureWebAuthnRequest", client_ip: str
) -> JSONResponse | None:
    if not response.id or not response.response:
        await security_manager.record_failed_attempt(
            client_ip, "webauthn_incomplete_request"
        )
        get_module_logger(__name__).warning(
            f"Incomplete WebAuthn request from {client_ip}"
        )
        return unauthorized_response("Invalid authentication request")

    if len(response.id) < 16 or len(response.id) > 1024:
        await security_manager.record_failed_attempt(
            client_ip, "webauthn_invalid_credential_id"
        )
        get_module_logger(__name__).warning(
            f"Invalid credential ID length from {client_ip}: {len(response.id)}"
        )
        return unauthorized_response("Invalid credential format")

    return None


async def _check_webauthn_rate_limit(client_ip: str) -> JSONResponse | None:
    is_limited, limit_info = await security_manager.check_rate_limit(
        client_ip, limit_per_minute=10, increment=True
    )
    if is_limited:
        get_module_logger(__name__).warning(
            f"WebAuthn rate limit exceeded for {client_ip}"
        )
        from ..core.responses import rate_limit_response

        return rate_limit_response(
            message="Too many authentication attempts",
            retry_after=limit_info.get("retry_after", 60),
        )
    return None


async def _convert_webauthn_response(
    response: "SecureWebAuthnRequest", client_ip: str
) -> tuple[Any | None, JSONResponse | None]:
    from pydantic import ValidationError as PydanticValidationError

    from ..core.exceptions import ValidationError
    from .webauthn import WebAuthnAuthenticationResponse

    try:
        webauthn_data = {
            "id": response.id,
            "rawId": response.rawId,
            "raw_id": response.raw_id,
            "response": response.response,
            "type": response.type,
        }
        return WebAuthnAuthenticationResponse(**webauthn_data), None
    except (ValidationError, PydanticValidationError):
        await security_manager.record_failed_attempt(
            client_ip, "webauthn_validation_error"
        )
        get_module_logger(__name__).warning(
            "WebAuthn data validation failed from %s", client_ip
        )
        return None, unauthorized_response("Invalid authentication data")


async def _verify_webauthn_authentication(
    webauthn_response: Any, request: Request, client_ip: str
) -> tuple[bool, Any | None, str | JSONResponse | None]:
    from ..core.exceptions import AuthenticationError

    from ..infrastructure.logging.audit_logger import audit_logger

    try:
        from .webauthn.utils import read_ceremony_cookie

        success, user = await webauthn_manager.verify_authentication(
            webauthn_response,
            username=None,
            ceremony_binding=read_ceremony_cookie(request),
        )
        if success and user:
            try:
                await audit_logger.log_auth_attempt(
                    username=getattr(user, "username", None) or "unknown",
                    success=True,
                    ip_address=client_ip,
                    method="webauthn",
                )
            except Exception as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            return True, user, None
        try:
            await audit_logger.log_auth_attempt(
                username="unknown",
                success=False,
                ip_address=client_ip,
                method="webauthn",
                failure_reason="webauthn_assertion_invalid",
            )
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        return False, None, None
    except AuthenticationError as ae:
        await security_manager.record_failed_attempt(
            client_ip, f"webauthn_auth_error_{ae.error_code}"
        )
        try:
            await audit_logger.log_auth_attempt(
                username="unknown",
                success=False,
                ip_address=client_ip,
                method="webauthn",
                failure_reason=f"webauthn_auth_error_{ae.error_code}",
            )
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        get_module_logger(__name__).warning(
            f"WebAuthn authentication error from {client_ip}: {ae.message}"
        )
        return False, None, unauthorized_response("Authentication verification failed")
    except Exception as ve:
        await security_manager.record_failed_attempt(
            client_ip, "webauthn_verification_exception"
        )
        try:
            await audit_logger.log_auth_attempt(
                username="unknown",
                success=False,
                ip_address=client_ip,
                method="webauthn",
                failure_reason="webauthn_verification_exception",
            )
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )
        get_module_logger(__name__).exception(
            f"WebAuthn verification exception from {client_ip}: {ve}"
        )
        return False, None, internal_error_response("Authentication service error")


async def _validate_user_and_device(
    user: Any, request: Request, client_ip: str
) -> JSONResponse | None:
    if not user.is_active:
        await security_manager.record_failed_attempt(
            client_ip, "webauthn_inactive_user"
        )
        get_module_logger(__name__).warning(
            f"WebAuthn authentication attempt for inactive user {user.username} from {client_ip}"
        )
        return unauthorized_response("Account not active")

    if get_config().security.DEVICE_FINGERPRINTING_ENABLED:
        device_fingerprint = request.headers.get("X-Device-Fingerprint")
        if device_fingerprint:
            device_valid = await security_manager.validate_device_binding(
                user.username, device_fingerprint, client_ip
            )
            if not device_valid:
                await security_manager.record_failed_attempt(
                    client_ip, "webauthn_device_binding_failed"
                )
                get_module_logger(__name__).warning(
                    f"Device binding validation failed for {user.username} from {client_ip}"
                )
                return unauthorized_response("Device not recognized")

    return None


def _webauthn_user_uuid(user: Any) -> str | None:
    if isinstance(user, User) and "uuid" not in user.model_fields_set:
        return None
    return getattr(user, "uuid", None)


async def _handle_webauthn_zone_assignment(
    user: Any,
    client_ip: str,
    provisioning_out: dict | None = None,
    credential_id: str | None = None,
) -> dict | None:
    from ..registration.certificate._helpers.token_utils import (
        verified_certificate_account,
    )

    try:
        async with verified_certificate_account(
            getattr(user, "username", None),
            require_admin=True,
            expected_uuid=_webauthn_user_uuid(user),
        ) as account:
            return await _assign_current_webauthn_zone(
                account, client_ip, provisioning_out, credential_id
            )
    except Exception as error:
        if provisioning_out is not None:
            provisioning_out.clear()
        get_module_logger(__name__).warning(
            "FLOW[WEBAUTHN-AUTH]: Current admin publication refused (%s)",
            type(error).__name__,
        )
        return None


async def _assign_current_webauthn_zone(
    user: Any,
    client_ip: str,
    provisioning_out: dict | None = None,
    credential_id: str | None = None,
) -> dict | None:
    try:
        from ..certificates.network import cert_ip_binding_manager
        from ..core.database import db

        existing_ids = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip)
        existing_device_uuid = existing_ids.get("device_uuid") if existing_ids else None

        existing_serial = (
            existing_ids.get("certificate_serial") if existing_ids else None
        )
        if existing_serial and existing_serial != existing_device_uuid:
            cert_binding = await cert_ip_binding_manager.get_binding(
                existing_serial, identifier_type="cert"
            )
            if cert_binding and cert_binding.username == user.username:
                get_module_logger(__name__).info(
                    f"FLOW[WEBAUTHN-AUTH]: {client_ip} is bound to the certificate "
                    f"of {user.username} (cert:{existing_serial[:16]}...) - "
                    "keeping that binding, no passkey binding"
                )
                return None

        passkey_serial = await _resolve_webauthn_passkey_serial(
            user, existing_device_uuid, credential_id, client_ip
        )
        if passkey_serial is None:
            return None

        if credential_id is not None:
            await db.set_nx(
                f"cert_pin:{credential_id}",
                {
                    "username": user.username,
                    "device_uuid": credential_id,
                    "two_fa_method": "passkey",
                    "status": "active",
                },
            )

        from .services.passkey_device_identity import device_serial_for

        device_serial = await device_serial_for(
            passkey_serial, user.username, client_ip, enroll=credential_id is not None
        )
        if device_serial is None:
            return None
        separate_device = device_serial != passkey_serial
        passkey_serial = device_serial

        if provisioning_out is not None:
            from .services.passkey_rebind import provisioning_for

            target = await provisioning_for(
                passkey_serial,
                user.username,
                client_ip,
                device_uuid=passkey_serial,
                enroll_if_missing=separate_device or passkey_serial == credential_id,
            )
            if target is not None:
                provisioning_out.update(target)
                user_uuid = _webauthn_user_uuid(user)
                if user_uuid is not None:
                    provisioning_out["user_uuid"] = user_uuid

        await _publish_current_passkey_grant(
            user, cert_ip_binding_manager, passkey_serial, client_ip, provisioning_out
        )
        return None

    except Exception as e:
        if provisioning_out is not None:
            provisioning_out.clear()
        get_module_logger(__name__).warning(
            f"FLOW[WEBAUTHN-AUTH]: Zone assignment failed for {user.username} "
            f"from {client_ip}: {e} — login will proceed without zone transition"
        )
        return None


async def _resolve_webauthn_passkey_serial(
    user: Any,
    existing_device_uuid: str | None,
    credential_id: str | None,
    client_ip: str,
) -> str | None:
    from ..core.database import db

    passkey_serial = credential_id or existing_device_uuid
    if credential_id and existing_device_uuid and existing_device_uuid != credential_id:
        bound = await db.get(f"cert_pin:{existing_device_uuid}")
        if (
            isinstance(bound, dict)
            and bound.get("username") == user.username
            and bound.get("two_fa_method") == "passkey"
            and bound.get("status", "active") == "active"
        ):
            passkey_serial = existing_device_uuid
    if not passkey_serial and webauthn_manager:
        try:
            creds = await webauthn_manager.get_user_credentials(user.username)
            if len(creds or []) == 1:
                passkey_serial = creds[0].credential_id
        except Exception as cred_err:
            get_module_logger(__name__).debug(
                f"FLOW[WEBAUTHN-AUTH]: could not resolve credential id for "
                f"{user.username}: {cred_err}"
            )

    if not passkey_serial:
        get_module_logger(__name__).info(
            f"FLOW[WEBAUTHN-AUTH]: No credential id for pure WebAuthn user "
            f"{user.username} — skipping direct cert binding (JWT-cookie auth)"
        )
        return None
    return passkey_serial


async def _publish_current_passkey_grant(
    user: Any,
    manager: Any,
    passkey_serial: str,
    client_ip: str,
    provisioning_out: dict | None,
) -> None:
    from .security_lock import IPS_MUTATION_LOCK_KEY, security_lock
    from .services.passkey_binding import confirm_passkey_publication_owners

    try:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            await confirm_passkey_publication_owners(
                manager, passkey_serial, user.username, _webauthn_user_uuid(user)
            )
            await _publish_checked_passkey_grant(
                user, manager, passkey_serial, client_ip, provisioning_out
            )
    except (NetworkError, OSError, TimeoutError) as owner_error:
        if provisioning_out is not None:
            provisioning_out.clear()
        get_module_logger(__name__).warning(
            "FLOW[WEBAUTHN-AUTH]: Publication ownership unconfirmed (%s: %s)",
            type(owner_error).__name__,
            owner_error,
        )


async def _publish_checked_passkey_grant(
    user: Any,
    manager: Any,
    passkey_serial: str,
    client_ip: str,
    provisioning_out: dict | None,
) -> None:
    from .services.passkey_binding import (
        confirm_new_passkey_binding,
        refresh_current_grant,
    )

    try:
        reused_current_grant = await refresh_current_grant(
            manager,
            passkey_serial,
            user.username,
            client_ip,
            user_uuid=_webauthn_user_uuid(user),
        )
    except NetworkError as owner_error:
        if provisioning_out is not None:
            provisioning_out.clear()
        get_module_logger(__name__).warning(
            "FLOW[WEBAUTHN-AUTH]: Binding ownership unconfirmed (%s)",
            type(owner_error).__name__,
        )
        return
    except Exception as refresh_error:
        get_module_logger(__name__).debug(
            "Existing passkey grant could not be refreshed; using checked provisioning: %s",
            refresh_error,
        )
        reused_current_grant = False
    if reused_current_grant:
        get_module_logger(__name__).info(
            "FLOW[WEBAUTHN-AUTH]: Refreshed verified authentication on the existing live admin grant"
        )
        return

    created = await manager.bind(
        certificate_serial=passkey_serial,
        ip_address=client_ip,
        zone="admin",
        username=user.username,
        user_uuid=_webauthn_user_uuid(user),
        device_uuid=passkey_serial,
        duration_hours=8,
        create_firewall_rule=True,
        two_fa_verified=True,
        two_fa_method="webauthn",
    )
    confirm_new_passkey_binding(
        created, passkey_serial, user.username, _webauthn_user_uuid(user), client_ip
    )
    get_module_logger(__name__).info(
        f"FLOW[WEBAUTHN-AUTH]: Direct IP binding created for pure WebAuthn user "
        f"{user.username} at {client_ip} (2FA pre-verified)"
    )
    return


async def _revoke_prior_webauthn_sessions(
    username: str, client_ip: str, new_access_token: str
) -> None:
    new_session_id = None
    try:
        payload = security_manager.verify_jwt_token(new_access_token)
        if payload:
            new_session_id = payload.get("sid")
    except Exception as decode_err:
        get_module_logger(__name__).debug(
            f"New WebAuthn token un-decodable for {username} from "
            f"{client_ip}: {type(decode_err).__name__}: {decode_err}"
        )

    if not new_session_id:
        get_module_logger(__name__).warning(
            f"WebAuthn re-auth: new session id unavailable for {username} "
            f"from {client_ip}; skipping prior-session sweep"
        )
        return

    try:
        from .session import session_manager

        revoked = await session_manager.revoke_other_user_sessions(
            username,
            keep_session_id=new_session_id,
            reason="webauthn_reauth_invalidates_prior",
        )
        if revoked:
            get_module_logger(__name__).info(
                f"WebAuthn re-auth: revoked {revoked} prior session(s) for "
                f"{username} from {client_ip} (kept {new_session_id})"
            )
    except Exception as revoke_err:
        get_module_logger(__name__).warning(
            f"WebAuthn re-auth: prior session sweep failed for "
            f"{username} from {client_ip}: "
            f"{type(revoke_err).__name__}: {revoke_err}"
        )


async def _create_webauthn_success_response(
    user: Any,
    request: Request,
    client_ip: str,
    credential_id: str,
    start_time: float,
    vlan_transition_data: dict | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> JSONResponse:
    from ..registration.certificate._helpers.token_utils import (
        verified_certificate_account,
    )

    async with verified_certificate_account(
        getattr(user, "username", None), expected_uuid=_webauthn_user_uuid(user)
    ) as account:
        return await _create_current_webauthn_success_response(
            account,
            request,
            client_ip,
            credential_id,
            start_time,
            vlan_transition_data=vlan_transition_data,
            extra_claims=extra_claims,
        )


async def _create_current_webauthn_success_response(
    user: Any,
    request: Request,
    client_ip: str,
    credential_id: str,
    start_time: float,
    vlan_transition_data: dict | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> JSONResponse:
    tokens = await security_manager.create_tokens(
        user,
        request,
        extra_claims={
            "auth_method": "webauthn",
            "2fa_verified": True,
            "webauthn_credential_id": credential_id,
            "auth_proof_id": secrets.token_urlsafe(24),
            **(extra_claims or {}),
        },
    )

    await _revoke_prior_webauthn_sessions(user.username, client_ip, tokens.access_token)
    from .fresh_proof import record_fresh_proof

    await record_fresh_proof(user.username, tokens.access_token)

    auth_duration = time.time() - start_time
    await security_manager.log_security_event(
        severity="LOW",
        event_type="webauthn_authentication_success",
        details={
            "username": user.username,
            "client_ip": client_ip,
            "user_agent": request.headers.get("user-agent"),
            "auth_duration_ms": round(auth_duration * 1000, 2),
            "credential_id": credential_id[:16] + "...",
        },
    )
    from .services.admin_alerts import announce_admin_sign_in

    await announce_admin_sign_in(user, client_ip=client_ip, method="a passkey")

    response_content = {
        "success": True,
        "access_token": tokens.access_token,
        "refresh_token": tokens.refresh_token,
        "token_type": tokens.token_type,
        "expires_in": tokens.expires_in,
        "user_id": user.uuid,
        "username": user.username,
    }
    if vlan_transition_data is not None:
        response_content["vlan_transition"] = vlan_transition_data

    response = JSONResponse(content=response_content)

    return _set_webauthn_session_cookies(response, tokens)


def _set_webauthn_session_cookies(response: JSONResponse, tokens: Any) -> JSONResponse:
    _config = get_config()
    cookie_secure = True
    if _config.debug_mode:
        get_module_logger(__name__).warning(
            "SECURITY WARNING: Debug mode enabled - cookies should use HTTPS. "
            "Ensure HTTPS is configured even in development."
        )
        cookie_secure = not getattr(_config, "allow_insecure_cookies", False)

    response.delete_cookie(
        key="gadnet_access_token",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/",
    )
    response.delete_cookie(
        key="gadnet_refresh_token",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/auth",
    )

    response.set_cookie(
        key="gadnet_access_token",
        value=tokens.access_token,
        max_age=tokens.expires_in,
        httponly=True,
        secure=cookie_secure,
        samesite="lax",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/",
    )

    response.set_cookie(
        key="gadnet_refresh_token",
        value=tokens.refresh_token,
        max_age=86400,
        httponly=True,
        secure=cookie_secure,
        samesite="lax",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/auth",
    )

    return response


async def _complete_verified_webauthn_login(
    user: Any, request: Request, client_ip: str, credential_id: str, start_time: float
) -> JSONResponse:
    user_error = await _validate_user_and_device(user, request, client_ip)
    if user_error:
        return user_error

    vlan_transition_data = None
    provisioning: dict = {}
    if user.is_admin():
        vlan_transition_data = await _handle_webauthn_zone_assignment(
            user,
            client_ip,
            provisioning_out=provisioning,
            credential_id=credential_id,
        )

    try:
        success_response = await _create_webauthn_success_response(
            user,
            request,
            client_ip,
            credential_id,
            start_time,
            vlan_transition_data=vlan_transition_data,
        )
        if provisioning:
            from ..registration.certificate.verification_routes import (
                _attach_admin_provisioning,
            )

            _attach_admin_provisioning(success_response, **provisioning)
            get_module_logger(__name__).info(
                f"FLOW[WEBAUTHN-AUTH]: {user.username} signed in from new "
                f"address {client_ip} - admin provisioning deferred"
            )
        await security_manager.reset_failed_attempts(client_ip)
        return success_response
    except AuthenticationError:
        return unauthorized_response("Authentication failed")
    except Exception as te:
        await security_manager.record_failed_attempt(
            client_ip, "webauthn_token_creation_failed"
        )
        get_module_logger(__name__).error(
            f"Token creation failed for {user.username} from {client_ip}: {te}"
        )
        return internal_error_response("Session creation failed")


@auth_router.post(
    "/webauthn/authenticate/complete",
    response_model=AuthWebAuthnCompleteResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Complete WebAuthn authentication and mint session tokens",
    tags=["Authentication"],
)
async def webauthn_auth_complete(request: Request, response: SecureWebAuthnRequest):
    manager_error = _check_managers_initialized()
    if manager_error:
        return manager_error

    client_ip = get_client_ip(request)
    start_time = time.time()

    try:
        validation_error = await _validate_webauthn_request(response, client_ip)
        if validation_error:
            return validation_error

        rate_limit_error = await _check_webauthn_rate_limit(client_ip)
        if rate_limit_error:
            return rate_limit_error

        webauthn_response, convert_error = await _convert_webauthn_response(
            response, client_ip
        )
        if convert_error:
            return convert_error

        success, user, failure_info = await _verify_webauthn_authentication(
            webauthn_response, request, client_ip
        )

        if isinstance(failure_info, JSONResponse):
            return failure_info

        if success and user:
            return await _complete_verified_webauthn_login(
                user, request, client_ip, response.id, start_time
            )
        else:
            failure_type = failure_info or "unknown"
            await security_manager.record_failed_attempt(
                client_ip, f"webauthn_auth_failed_{failure_type}"
            )
            get_module_logger(__name__).warning(
                f"WebAuthn authentication failed from {client_ip}: {failure_type}"
            )
            return unauthorized_response("Authentication failed")

    except Exception as e:
        error_id = secrets.token_hex(8)
        await security_manager.log_security_event(
            severity="HIGH",
            event_type="webauthn_authentication_system_error",
            details={
                "error_id": error_id,
                "client_ip": client_ip,
                "error_type": type(e).__name__,
                "user_agent": request.headers.get("user-agent"),
            },
        )
        get_module_logger(__name__).exception(
            f"WebAuthn auth complete system error [{error_id}]: {e}"
        )
        return service_unavailable_response(
            "Authentication service temporarily unavailable"
        )


def _build_logout_response_clearing_cookies(
    content: dict, *, status_code: int = 200
) -> JSONResponse:
    response = JSONResponse(content=content, status_code=status_code)

    _logout_config = get_config()
    _logout_secure = True
    if _logout_config.debug_mode and getattr(
        _logout_config, "allow_insecure_cookies", False
    ):
        _logout_secure = False

    response.set_cookie(
        key="gadnet_access_token",
        value="",
        max_age=0,
        httponly=True,
        secure=_logout_secure,
        samesite="lax",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/",
    )

    response.set_cookie(
        key="gadnet_refresh_token",
        value="",
        max_age=0,
        httponly=True,
        secure=_logout_secure,
        samesite="lax",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/auth",
    )

    response.headers["Clear-Site-Data"] = '"cache", "cookies"'

    return response


def _extract_token_from_request(request: Request) -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:]

    return request.cookies.get("gadnet_access_token")


async def _revoke_browser_sessions_on_logout(request: Request) -> int:
    try:
        from ..wp_agent import plugin_host

        await plugin_host.withdraw_sessions_for_address(get_client_ip(request))
        caller = _logout_token_username(request)
        if caller:
            await plugin_host.withdraw_sessions_for_user(caller)
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).warning(f"plugin session withdrawal: {exc}")
    try:
        token = _extract_token_from_request(request)
        if not token or not security_manager:
            return 0
        payload = security_manager.verify_jwt_token(token)
        if payload and payload.get("type", "access") != "access":
            payload = None
        username = (payload or {}).get("username") or (payload or {}).get("sub")
        if not username:
            return 0
        from ..browser import store as browser_store
        from .services.member_enrolment import revoke_admin_device_link

        await revoke_admin_device_link(str(username))
        return await browser_store.revoke_all_for_user(str(username), reason="logout")
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"browser session revoke on logout: {exc}")
        return 0


def _logout_token_username(request: Request) -> str | None:
    token = _extract_token_from_request(request)
    if not token:
        return None
    try:
        import jwt as _jwt

        security_cfg = get_config().security
        claims = _jwt.decode(
            token,
            security_cfg.JWT_SECRET_KEY,
            algorithms=[security_cfg.JWT_ALGORITHM],
            audience=security_cfg.JWT_AUDIENCE,
            issuer=security_cfg.JWT_ISSUER,
            options={"require": ["exp", "iat", "aud", "iss"], "verify_exp": False},
        )
    except Exception:
        return None
    from .tokens.manager import token_kind_ok

    if not token_kind_ok(token, claims, "access"):
        return None
    username = claims.get("username")
    return str(username) if username else None


async def _resolve_logout_binding(request: Request) -> tuple[str, str] | None:
    cert_serial = getattr(request.state, "cert_serial", None)
    if cert_serial:
        return "cert", str(cert_serial)

    if request.headers.get("sec-fetch-site", "").strip().lower() == "cross-site":
        return None

    from ..certificates.network.ip_binding import cert_ip_binding_manager

    client_ip = get_client_ip(request)
    if client_ip:
        ids = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip) or {}
        device_uuid = ids.get("device_uuid")
        serial = ids.get("certificate_serial")
        if device_uuid or serial:
            binding = None
            if device_uuid:
                binding = await cert_ip_binding_manager.get_binding_by_uuid(device_uuid)
            if binding is None and serial:
                binding = await cert_ip_binding_manager.get_binding(
                    serial, identifier_type="cert"
                )
            caller = _logout_token_username(request)
            owner = getattr(binding, "username", None) if binding else None
            if caller and owner and caller != owner:
                return None
            if device_uuid:
                return "uuid", str(device_uuid)
            return "cert", str(serial)

    from ..certificates.tls_peer import get_tls_peer_cert_pem

    pem = get_tls_peer_cert_pem(request)
    if pem:
        from cryptography import x509

        return "cert", str(x509.load_pem_x509_certificate(pem.encode()).serial_number)
    return None


async def _revoke_cert_binding_on_logout(request: Request, reason: str) -> bool:
    try:
        resolved = await _resolve_logout_binding(request)
        if resolved is None:
            return False
        kind, identifier = resolved

        from ..certificates.network.ip_binding import cert_ip_binding_manager

        if kind == "uuid":
            unbound = await cert_ip_binding_manager.unbind_by_uuid(identifier)
        else:
            unbound = await cert_ip_binding_manager.unbind(identifier)
        if unbound:
            get_module_logger(__name__).info(
                f"AUTH: unbound certificate {kind}:{identifier[:16]}... on {reason}"
            )
            if security_manager:
                await security_manager.log_security_event(
                    severity="MEDIUM",
                    event_type="cert_binding_revoked",
                    details={
                        "reason": reason,
                        "binding_kind": kind,
                        "certificate_serial": identifier,
                        "client_ip": get_client_ip(request),
                    },
                )
        return unbound
    except Exception as e:
        get_module_logger(__name__).warning(
            f"AUTH: failed to unbind certificate on {reason}: {e}"
        )
        return False


@auth_router.post(
    "/logout",
    response_model=AuthLogoutResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Log out current session and clear auth cookies",
    tags=["Authentication"],
)
async def logout(request: Request):
    if not limiter:
        return service_unavailable_response("Authentication service unavailable")

    if not security_manager:
        return service_unavailable_response("Security service unavailable")

    await _apply_rate_limit(request, get_config().security.AUTH_RATE_LIMIT)

    from ..admin.voice.presence import logout as release_voice_presence

    await release_voice_presence(request)

    try:
        await _revoke_cert_binding_on_logout(request, "logout")
        await _revoke_browser_sessions_on_logout(request)

        token = _extract_token_from_request(request)
        if not token:
            return _build_logout_response_clearing_cookies(
                {"success": True, "message": "Logged out"}
            )

        if not token_manager:
            return service_unavailable_response("Token service unavailable")

        result = await token_manager.create_logout_endpoint_handler(token, request)

        status_code = 200 if result["success"] else 400
        return _build_logout_response_clearing_cookies(result, status_code=status_code)

    except Exception as e:
        get_module_logger(__name__).exception(f"Logout error: {e}")
        return internal_error_response("Logout failed")


@auth_router.get(
    "/logout",
    status_code=status.HTTP_302_FOUND,
    summary="Log out (browser GET) — clears cookies and redirects to /auth/login",
    tags=["Authentication"],
    responses={302: {"description": "Redirect to /auth/login after clearing cookies."}},
)
async def logout_get(request: Request):
    from ..admin.voice.presence import logout as release_voice_presence

    await release_voice_presence(request)
    try:
        await _revoke_cert_binding_on_logout(request, "logout")
        await _revoke_browser_sessions_on_logout(request)

        token = _extract_token_from_request(request)
        if token and token_manager:
            try:
                await token_manager.create_logout_endpoint_handler(token, request)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Token invalidation on GET logout: {e}"
                )

    except Exception as e:
        get_module_logger(__name__).exception(f"GET logout error: {e}")

    from starlette.responses import RedirectResponse

    response = RedirectResponse(url="/auth/login", status_code=302)

    _logout_config = get_config()
    _logout_secure = True
    if _logout_config.debug_mode and getattr(
        _logout_config, "allow_insecure_cookies", False
    ):
        _logout_secure = False

    response.set_cookie(
        key="gadnet_access_token",
        value="",
        max_age=0,
        httponly=True,
        secure=_logout_secure,
        samesite="strict",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/",
    )

    response.set_cookie(
        key="gadnet_refresh_token",
        value="",
        max_age=0,
        httponly=True,
        secure=_logout_secure,
        samesite="strict",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/auth",
    )

    response.headers["Clear-Site-Data"] = '"cache", "cookies"'

    return response


async def _extract_refresh_token(
    request: Request, refresh_request: RefreshTokenRequest, client_ip: str
) -> tuple[str | None, JSONResponse | None]:
    refresh_token = refresh_request.refresh_token

    if not refresh_token:
        refresh_token = request.cookies.get("gadnet_refresh_token")
        get_module_logger(__name__).debug(
            f"Refresh token read from HttpOnly cookie for {client_ip}"
        )
    else:
        get_module_logger(__name__).debug(
            f"Refresh token read from request body for {client_ip}"
        )

    if not refresh_token:
        await security_manager.record_failed_attempt(client_ip, "refresh_token_missing")
        get_module_logger(__name__).warning(
            f"Token refresh failed from {client_ip}: No refresh token provided"
        )
        return None, JSONResponse(
            content={
                "success": False,
                "message": "Refresh token required. Please log in again.",
            },
            status_code=401,
        )

    return refresh_token, None


async def _check_refresh_token_blacklist(
    refresh_token: str,
    request: Request,
    client_ip: str,
    device_fingerprint: str | None,
) -> JSONResponse | None:
    if await token_manager.is_token_blacklisted(refresh_token):
        await security_manager.record_failed_attempt(
            client_ip, "refresh_token_blacklisted"
        )
        get_module_logger(__name__).warning(
            f"Attempted refresh with blacklisted token from {client_ip}"
        )
        from ..infrastructure.logging.audit_logger import hash_pii_for_audit

        await security_manager.log_security_event(
            severity="HIGH",
            event_type="blacklisted_token_refresh_attempt",
            details={
                "client_ip": client_ip,
                "user_agent": request.headers.get("user-agent"),
                "device_fingerprint_hmac": hash_pii_for_audit(device_fingerprint),
            },
        )
        return JSONResponse(
            content={
                "success": False,
                "message": "Invalid or expired token. Please log in again.",
            },
            status_code=401,
        )
    return None


async def _build_refresh_success_response(
    new_access_token: str,
    new_refresh_token: str,
    request: Request,
    client_ip: str,
    device_fingerprint: str | None,
    start_time: float,
) -> JSONResponse:
    refresh_duration = time.time() - start_time
    from ..infrastructure.logging.audit_logger import hash_pii_for_audit

    await security_manager.log_security_event(
        severity="LOW",
        event_type="token_refresh_success",
        details={
            "client_ip": client_ip,
            "user_agent": request.headers.get("user-agent"),
            "device_fingerprint_hmac": hash_pii_for_audit(device_fingerprint),
            "duration_ms": round(refresh_duration * 1000, 2),
        },
    )

    from .tokens import token_monitor

    payload = token_manager.verify_token(new_access_token)
    if payload:
        username = payload.get("username") or payload.get("sub")
        session_id = payload.get("sid", "unknown")
        await token_monitor.record_token_refreshed(username, session_id, client_ip)

    get_module_logger(__name__).info(f"Token refreshed successfully from {client_ip}")

    response = JSONResponse(
        content={
            "success": True,
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
            "token_type": "bearer",
            "expires_in": get_config().security.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "message": "Tokens refreshed successfully",
        }
    )

    _refresh_config = get_config()
    _refresh_secure = True
    if _refresh_config.debug_mode and getattr(
        _refresh_config, "allow_insecure_cookies", False
    ):
        _refresh_secure = False

    response.set_cookie(
        key="gadnet_access_token",
        value=new_access_token,
        max_age=_refresh_config.security.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        secure=_refresh_secure,
        samesite="strict",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/",
    )

    response.set_cookie(
        key="gadnet_refresh_token",
        value=new_refresh_token,
        max_age=_refresh_config.security.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
        httponly=True,
        secure=_refresh_secure,
        samesite="strict",
        domain=get_config().security.COOKIE_DOMAIN,
        path="/auth",
    )

    return response


async def _handle_refresh_error(
    error: Exception, request: Request, client_ip: str, original_token: str | None
) -> JSONResponse:
    error_message = str(error)

    await security_manager.record_failed_attempt(client_ip, "refresh_token_error")
    get_module_logger(__name__).warning(
        f"Token refresh error from {client_ip}: {error_message}"
    )

    await security_manager.log_security_event(
        severity="MEDIUM",
        event_type="token_refresh_failed",
        details={
            "client_ip": client_ip,
            "error": error_message,
            "user_agent": request.headers.get("user-agent"),
        },
    )

    from .tokens import token_monitor

    username = None
    if original_token:
        try:
            payload = token_manager.verify_token(original_token)
            username = (
                (payload.get("username") or payload.get("sub")) if payload else None
            )
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Could not extract username from refresh token: {e}"
            )

    await token_monitor.record_failed_refresh(username, client_ip, error_message)

    terminal = _refresh_error_is_terminal(error_message)
    response = JSONResponse(
        content={
            "success": False,
            "message": (
                "Session expired. Please log in again."
                if terminal
                else "Session out of sync. Please retry or log in again."
            ),
        },
        status_code=401,
    )
    if terminal:
        response.delete_cookie(
            key="gadnet_refresh_token",
            domain=get_config().security.COOKIE_DOMAIN,
            path="/auth",
        )
    return response


_TRANSIENT_REFRESH_ERRORS = ("out of sync", "try again")


def _refresh_error_is_terminal(error_message: str) -> bool:
    lowered = error_message.lower()
    return not any(marker in lowered for marker in _TRANSIENT_REFRESH_ERRORS)


@auth_router.get(
    "/refresh",
    response_model=AuthRefreshMethodNotAllowedResponse,
    status_code=405,
    summary="Method not allowed — refresh requires POST",
    tags=["Authentication"],
    responses={
        405: {
            "model": AuthRefreshMethodNotAllowedResponse,
            "description": "Method not allowed; use POST.",
        }
    },
)
async def refresh_token_get_not_allowed(request: Request):
    return JSONResponse(
        status_code=405,
        content={
            "success": False,
            "message": "Method not allowed. Use POST to refresh tokens.",
        },
    )


@auth_router.post(
    "/refresh",
    response_model=AuthRefreshResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Exchange refresh token for new access + refresh pair",
    tags=["Authentication"],
)
async def refresh_token(request: Request, refresh_request: RefreshTokenRequest):
    if not limiter:
        return service_unavailable_response("Authentication service unavailable")

    manager_error = _check_managers_initialized()
    if manager_error:
        return manager_error

    await _apply_rate_limit(request, get_config().security.REFRESH_RATE_LIMIT)

    client_ip = get_client_ip(request)
    start_time = time.time()

    try:
        from .session import session_manager

        get_module_logger(__name__).debug(f"Token refresh attempt from {client_ip}")

        token, error_response = await _extract_refresh_token(
            request, refresh_request, client_ip
        )
        if error_response:
            return error_response

        device_fingerprint = refresh_request.device_fingerprint

        blacklist_response = await _check_refresh_token_blacklist(
            token, request, client_ip, device_fingerprint
        )
        if blacklist_response:
            return blacklist_response

        idle_seconds: int | None = None
        raw_idle = request.headers.get("X-Idle-Seconds")
        if raw_idle is not None:
            try:
                idle_seconds = max(0, int(raw_idle))
            except (ValueError, TypeError):
                idle_seconds = None

        try:
            new_access_token, new_refresh_token = await session_manager.refresh_tokens(
                refresh_token=token,
                ip_address=client_ip,
                device_fingerprint=device_fingerprint,
                access_token=request.cookies.get("gadnet_access_token"),
                idle_seconds=idle_seconds,
            )

            if not new_access_token or not new_refresh_token:
                get_module_logger(__name__).warning(
                    f"Token refresh returned empty from {client_ip}"
                )
                return JSONResponse(
                    content={
                        "success": False,
                        "message": "Invalid or expired refresh token. Please log in again.",
                    },
                    status_code=401,
                )

            return await _build_refresh_success_response(
                new_access_token,
                new_refresh_token,
                request,
                client_ip,
                device_fingerprint,
                start_time,
            )

        except Exception as refresh_error:
            return await _handle_refresh_error(
                refresh_error, request, client_ip, refresh_request.refresh_token
            )

    except Exception as e:
        error_id = secrets.token_hex(8)
        get_module_logger(__name__).exception(
            f"Token refresh system error [{error_id}] from {client_ip}: {e}"
        )

        await security_manager.log_security_event(
            severity="CRITICAL",
            event_type="token_refresh_system_error",
            details={
                "error_id": error_id,
                "client_ip": client_ip,
                "error_type": type(e).__name__,
                "user_agent": request.headers.get("user-agent"),
            },
        )

        return JSONResponse(
            content={
                "success": False,
                "message": "Token refresh service temporarily unavailable",
                "error_id": error_id,
            },
            status_code=500,
        )


@auth_router.get(
    "/unlock-challenge",
    response_model=AuthUnlockChallengeResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Generate WebAuthn challenge for screen unlock",
    tags=["Authentication"],
)
async def get_unlock_challenge(request: Request):
    try:
        from .dependencies import get_current_user_from_request

        try:
            current_user = await get_current_user_from_request(request)
        except Exception:
            get_module_logger(__name__).debug(
                "Authentication check failed for unlock-challenge endpoint"
            )
            return JSONResponse(
                content={"error": "Authentication required"}, status_code=401
            )

        if not current_user:
            return JSONResponse(
                content={"error": "Authentication required"}, status_code=401
            )

        from .webauthn.utils import new_ceremony_binding, set_ceremony_cookie

        ceremony_binding = new_ceremony_binding()
        options = await webauthn_manager.generate_authentication_options(
            current_user.username, ceremony_binding=ceremony_binding
        )
        response = JSONResponse(
            content={
                "challenge": options["challenge"],
                "rpId": options.get("rpId") or webauthn_manager.rp_id,
                "allowCredentials": options.get("allowCredentials", []),
                "timeout": options.get("timeout", 60000),
                "userVerification": options.get("userVerification", "required"),
            }
        )
        set_ceremony_cookie(response, ceremony_binding)
        return response

    except Exception as e:
        get_module_logger(__name__).exception(f"Error generating unlock challenge: {e}")
        return JSONResponse(
            content={"error": "Failed to generate challenge"}, status_code=500
        )


@auth_router.get(
    "/session-config",
    response_model=AuthSessionConfigResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Return session and lock-screen configuration",
    tags=["Authentication"],
)
async def get_session_config(request: Request):
    try:
        config = get_config()
        return JSONResponse(
            content={
                "lock_screen_timeout_minutes": config.security.LOCK_SCREEN_TIMEOUT_MINUTES,
                "lock_screen_max_attempts": config.security.LOCK_SCREEN_MAX_ATTEMPTS,
                "session_timeout_minutes": config.security.SESSION_TIMEOUT_MINUTES,
                "session_refresh_minutes": config.security.SESSION_REFRESH_MINUTES,
                "idle_logout_minutes": config.security.SESSION_TIMEOUT_MINUTES,
                "absolute_timeout_minutes": (
                    config.security.SESSION_ABSOLUTE_TIMEOUT_SECONDS // 60
                ),
            }
        )
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to get session config: {e}")
        return JSONResponse(
            content={"error": "Failed to load session configuration"},
            status_code=500,
        )


def _unlock_response(
    message: str, status_code: int, *, success: bool = False
) -> JSONResponse:
    return JSONResponse(
        content={"success": success, "message": message}, status_code=status_code
    )


def _unlock_claims_belong_to_user(claims: dict[str, Any], user: User) -> bool:
    username = claims.get("username")
    if username:
        return username == user.username
    subject = claims.get("sub")
    return bool(subject and subject in (user.username, getattr(user, "uuid", None)))


async def _resolve_unlock_method(
    request: Request, user: User, token: str | None
) -> tuple[str, str | None]:
    method = getattr(request.state, "auth_method", None)
    serial = getattr(request.state, "cert_serial", None)
    claims = getattr(request.state, "user", None)
    if isinstance(claims, dict) and _unlock_claims_belong_to_user(claims, user):
        method = method or claims.get("auth_method")
        serial = serial or claims.get("cert_serial")
    if token and (not method or (method == "certificate" and not serial)):
        try:
            claims = await token_manager.validate_token(token, "access")
        except Exception:
            get_module_logger(__name__).debug("Could not resolve unlock token claims")
        else:
            if isinstance(claims, dict) and _unlock_claims_belong_to_user(claims, user):
                method = method or claims.get("auth_method")
                serial = serial or claims.get("cert_serial")
    return method or "certificate", serial


async def _finish_unlock(user: User, method: str, client_ip: str) -> JSONResponse:
    get_module_logger(__name__).info(
        "Screen unlocked via %s for %s", method, user.username
    )
    if security_manager:
        await security_manager.log_security_event(
            severity="LOW",
            event_type="screen_unlocked",
            details={"username": user.username, "method": method, "ip": client_ip},
        )
    return _unlock_response("Screen unlocked", 200, success=True)


async def _unlock_with_webauthn(
    request: Request,
    user: User,
    data: UnlockRequest,
    token: str | None,
    client_ip: str,
) -> JSONResponse:
    if (
        not data.credential_id
        or not data.client_data_json
        or not data.authenticator_data
        or not data.signature
    ):
        return _unlock_response("No verification data provided", 400)
    if not webauthn_manager:
        return _unlock_response("WebAuthn not available", 503)
    try:
        from .webauthn import WebAuthnAuthenticationResponse
        from .webauthn.utils import read_ceremony_cookie

        assertion = WebAuthnAuthenticationResponse(
            id=data.credential_id,
            rawId=data.credential_id,
            response={
                "clientDataJSON": data.client_data_json,
                "authenticatorData": data.authenticator_data,
                "signature": data.signature,
            },
        )
        verified, owner = await webauthn_manager.verify_authentication(
            assertion,
            username=user.username,
            ceremony_binding=read_ceremony_cookie(request),
        )
        if not verified or owner is None or owner.username != user.username:
            return _unlock_response("Biometric verification failed", 401)
        if token:
            from .fresh_proof import record_fresh_proof

            await record_fresh_proof(user.username, token)
        return await _finish_unlock(user, "webauthn", client_ip)
    except Exception:
        get_module_logger(__name__).warning("WebAuthn unlock verification failed")
        return _unlock_response("Verification failed", 401)


async def _unlock_with_certificate_pin(
    user: User, serial: str | None, pin: str, client_ip: str
) -> JSONResponse:
    if not serial:
        return _unlock_response("Certificate information not found", 400)
    try:
        from .services.pin_validator import pin_validator
    except ImportError:
        get_module_logger(__name__).error("PIN validator not available")
        return _unlock_response("PIN verification not available", 503)
    try:
        result = await pin_validator.validate_certificate_pin(
            serial, pin, client_ip, identifier_type="cert"
        )
        if result.is_locked:
            return _unlock_response("Too many unlock attempts. Please wait.", 429)
        if not result.is_valid:
            return _unlock_response(result.error_message or "Invalid PIN", 401)
        return await _finish_unlock(user, "pin", client_ip)
    except Exception:
        get_module_logger(__name__).warning("PIN unlock verification failed")
        return _unlock_response("Verification failed", 401)


@auth_router.post(
    "/unlock",
    response_model=AuthUnlockResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Verify identity to unlock screen after inactivity",
    tags=["Authentication"],
)
async def unlock_screen(request: Request) -> JSONResponse:
    from ..infrastructure.middleware.body_size import decode_request_json
    from .dependencies import get_current_user_from_request

    try:
        if limiter:
            try:
                await _apply_rate_limit(request, get_config().security.AUTH_RATE_LIMIT)
            except Exception:
                return _unlock_response("Too many unlock attempts. Please wait.", 429)

        try:
            user = await get_current_user_from_request(request)
        except Exception:
            return _unlock_response("Session expired. Please login again.", 401)
        if not user:
            return _unlock_response("Session expired. Please login again.", 401)

        try:
            data = UnlockRequest(**decode_request_json(await request.body()))
        except (ValueError, TypeError, RecursionError):
            return _unlock_response("Invalid request", 400)

        token = _extract_token_from_request(request)
        method, serial = await _resolve_unlock_method(request, user, token)
        client_ip = get_client_ip(request)
        if method == "webauthn":
            return await _unlock_with_webauthn(request, user, data, token, client_ip)
        if method == "certificate" and data.pin:
            return await _unlock_with_certificate_pin(user, serial, data.pin, client_ip)
        return _unlock_response("No verification data provided", 400)
    except Exception:
        get_module_logger(__name__).exception("Unlock endpoint error")
        return _unlock_response("Unlock service temporarily unavailable", 500)


@auth_router.get(
    "/token-stats",
    response_model=AuthTokenStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="JWT token lifecycle metrics (admin)",
    tags=["Authentication"],
)
async def get_token_metrics(
    request: Request,
    current_user: User = Depends(require_admin),
):
    del request, current_user
    try:
        from .tokens import token_monitor

        metrics = await token_monitor.get_metrics()
        return JSONResponse(content={"success": True, "metrics": metrics})
    except Exception as e:
        get_module_logger(__name__).exception(f"Failed to get token metrics: {e}")
        raise HTTPInternalError("Failed to retrieve token metrics") from e


@auth_router.get(
    "/token-stats/user/{username}",
    response_model=AuthUserTokenStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Per-user JWT token metrics (admin)",
    tags=["Authentication"],
)
async def get_user_token_metrics(
    username: str,
    current_user: User = Depends(require_admin),
):
    del current_user
    try:
        from .tokens import token_monitor

        user_metrics = await token_monitor.get_user_token_stats(username)
        return JSONResponse(content={"success": True, "user_metrics": user_metrics})
    except Exception as e:
        get_module_logger(__name__).exception(f"Failed to get user token metrics: {e}")
        raise HTTPInternalError("Failed to retrieve user token metrics") from e


@auth_router.get(
    "/csrf-token",
    response_model=AuthCsrfTokenResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Issue a CSRF token for double-submit cookie pattern",
    tags=["Authentication"],
)
async def get_csrf_token(request: Request):
    try:
        from ..infrastructure.middleware.csrf.utils import CSRFTokenManager

        client_ip = get_client_ip(request)
        csrf_token = await CSRFTokenManager.generate_token(
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
            portal_type="https",
        )

        response = JSONResponse(content={"csrf_token": csrf_token, "expires_in": 3600})

        _csrf_config = get_config()
        _csrf_secure = True
        if _csrf_config.debug_mode and getattr(
            _csrf_config, "allow_insecure_cookies", False
        ):
            _csrf_secure = False

        _csrf_cookie_name = "__Host-csrf_token" if _csrf_secure else "csrf_token"
        response.set_cookie(
            key=_csrf_cookie_name,
            value=csrf_token,
            max_age=3600,
            httponly=False,
            secure=_csrf_secure,
            samesite="strict",
            path="/",
        )

        get_module_logger(__name__).debug(
            f"CSRF token generated for {get_client_ip(request)}"
        )

        return response

    except Exception as e:
        get_module_logger(__name__).exception(f"Failed to generate CSRF token: {e}")
        return JSONResponse(
            content={"error": "Failed to generate CSRF token"}, status_code=500
        )


@auth_router.get(
    "/status",
    response_model=AuthStatusResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Authentication service health (debug)",
    tags=["Authentication"],
)
async def auth_status(request: Request):
    return JSONResponse(
        content={
            "status": (
                "healthy"
                if all(
                    [
                        security_manager,
                        token_manager,
                        two_fa_manager,
                        limiter,
                        webauthn_manager,
                    ]
                )
                else "degraded"
            ),
            "managers": {
                "security_manager": (
                    "initialized" if security_manager else "NOT INITIALIZED"
                ),
                "token_manager": "initialized" if token_manager else "NOT INITIALIZED",
                "two_fa_manager": (
                    "initialized" if two_fa_manager else "NOT INITIALIZED"
                ),
                "limiter": "initialized" if limiter else "NOT INITIALIZED",
                "webauthn_manager": (
                    "initialized" if webauthn_manager else "NOT INITIALIZED"
                ),
            },
            "import_error": "See the server log" if _import_error else None,
        }
    )


def _render_webauthn_login_page(
    request: Request, redirect: str | None, admin_username: str
) -> HTMLResponse:
    from ..core.config import _get_system_value
    from ..i18n import _, get_current_language

    raw_app_name = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    csp_nonce = getattr(request.state, "csp_nonce", None)
    if not csp_nonce:
        csp_nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = csp_nonce

    lang = get_current_language()
    t_title = _("Sign in - %(app)s") % {"app": raw_app_name}
    t_heading = _("Sign in to %(app)s") % {"app": raw_app_name}
    t_lead = _("Use your passkey to authenticate")
    t_click = _("Click below to sign in with your passkey.")
    t_sign_in = _("Sign in with passkey")
    t_retry = _("Try Again")
    t_lost = _("Lost your passkey? Emergency Recovery")
    js = {
        "starting": _("Starting passkey authentication..."),
        "options_failed": _("Failed to get authentication options"),
        "waiting": _("Waiting for passkey..."),
        "verifying": _("Verifying..."),
        "redirecting": _("Authenticated! Redirecting..."),
        "auth_failed": _("Authentication failed"),
        "cancelled": _("Passkey request was cancelled or timed out."),
        "failed_prefix": _("Authentication failed: "),
    }

    html = _auth_templates.env.get_template("webauthn_login.html").render(
        lang=lang,
        t_title=t_title,
        t_heading=t_heading,
        t_lead=t_lead,
        t_click=t_click,
        t_sign_in=t_sign_in,
        t_retry=t_retry,
        t_lost=t_lost,
        csp_nonce=csp_nonce,
        js_redirect=safe_local_path(redirect) or "/admin/",
        js_username=admin_username,
        js=js,
    )
    return HTMLResponse(content=html)


async def _configured_admin_row(
    db: "UnifiedDatabase", marker: Any
) -> dict[str, Any] | None:
    username = marker.get("username") if isinstance(marker, dict) else None
    return (
        await db.get_user_safe(username)
        if isinstance(username, str) and username
        else None
    )


async def _legacy_admin_rows(db: "UnifiedDatabase") -> AsyncIterator[dict[str, Any]]:
    for key in (await db.keys("users:*"))[:10]:
        row = await db.get(key)
        if _is_admin_role_row(row):
            yield row


def _is_admin_role_row(row: Any) -> TypeGuard[dict[str, Any]]:
    return (
        isinstance(row, dict)
        and isinstance(row.get("roles"), list)
        and "admin" in row["roles"]
    )


def _active_login_admin(row: Any) -> TypeGuard[dict[str, Any]]:
    return (
        _is_admin_role_row(row)
        and isinstance(row.get("username"), str)
        and bool(row["username"])
        and row.get("is_active", True) is True
    )


async def _resolve_admin_login_state() -> (
    tuple[bool, tuple[dict[str, Any], str] | None]
):
    from ..core.admin_state import ADMIN_CONFIGURED_KEY, admin_flag_configured
    from ..core.database import db
    from .services.admin_authenticator import admin_authenticator_kind

    marker = await db.get(ADMIN_CONFIGURED_KEY)
    configured = admin_flag_configured(marker)
    row = await _configured_admin_row(db, marker)
    if _active_login_admin(row):
        kind = await admin_authenticator_kind(db, row)
        if kind:
            return True, (row, kind)

    async for candidate in _legacy_admin_rows(db):
        configured = True
        if _active_login_admin(candidate):
            kind = await admin_authenticator_kind(db, candidate)
            if kind:
                return True, (candidate, kind)
    return configured, None


@auth_router.get(
    "/admin-status",
    response_model=AuthAdminStatusResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Public probe: has an admin been configured?",
    tags=["Authentication"],
)
async def admin_status() -> JSONResponse:
    from ..dev.seed import _seed_is_enabled

    dev_mock_enabled = _seed_is_enabled()
    try:
        configured, admin = await _resolve_admin_login_state()
        has_credentials = admin is not None
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Could not read admin status (%s)", type(exc).__name__
        )
        configured, has_credentials = True, True
    return JSONResponse(
        {
            "admin_configured": configured,
            "has_credentials": has_credentials,
            "dev_mock_enabled": dev_mock_enabled,
        }
    )


@auth_router.post(
    "/cert-session",
    response_model=AuthCertSessionResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Bootstrap admin JWT from a verified certificate-IP binding",
    tags=["Authentication"],
)
async def cert_session(request: Request):
    client_ip = get_client_ip(request)

    rate_limited = await _apply_rate_limit_safely(request, "cert_session", 20, 60)
    if rate_limited:
        return rate_limited

    managers_check = _check_managers_initialized()
    if managers_check:
        return managers_check

    existing_token = request.cookies.get("gadnet_access_token")
    if existing_token:
        from .session import session_manager
        from .session.manager import SessionStatus

        existing_session = await session_manager.validate_session(
            existing_token, client_ip, device_fingerprint=None
        )
        if existing_session and existing_session.status == SessionStatus.ACTIVE:
            return JSONResponse(
                content={
                    "success": True,
                    "username": existing_session.user_id,
                    "auth_method": "existing_session",
                    "expires_in": 480 * 60,
                }
            )

    try:
        from ..certificates.network import cert_ip_binding_manager
    except ImportError as exc:
        get_module_logger(__name__).warning(
            f"cert-session: cert_ip_binding_manager unavailable: {exc}"
        )
        return unauthorized_response(
            message="Certificate session unavailable",
            error_code=ErrorCodes.AUTH_CERTIFICATE_INVALID,
        )

    identifiers = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip)
    device_uuid = identifiers.get("device_uuid")
    cert_serial = identifiers.get("certificate_serial")

    if not device_uuid and not cert_serial:
        return unauthorized_response(
            message="No certificate binding for this client",
            error_code=ErrorCodes.AUTH_CERTIFICATE_INVALID,
        )

    binding = None
    if device_uuid:
        binding = await cert_ip_binding_manager.get_binding_by_uuid(device_uuid)
    if not binding and cert_serial:
        binding = await cert_ip_binding_manager.get_binding(
            cert_serial, identifier_type="cert"
        )

    if not binding or not binding.two_fa_verified or not binding.username:
        return unauthorized_response(
            message="Certificate binding not verified",
            error_code=ErrorCodes.AUTH_CERTIFICATE_INVALID,
        )

    minted = await _mint_certificate_session(request, client_ip, binding)
    if minted is None:
        return unauthorized_response(
            message="Bound user is not an active admin",
            error_code=ErrorCodes.AUTH_CERTIFICATE_INVALID,
        )
    user, tokens, auth_method = minted
    response = JSONResponse(
        content={
            "success": True,
            "username": user.username,
            "auth_method": auth_method,
            "expires_in": 480 * 60,
        }
    )
    from ..registration.certificate._helpers.token_utils import set_auth_cookie

    set_auth_cookie(response, tokens)
    return response


async def _mint_certificate_session(
    request: Request, client_ip: str, binding: Any
) -> tuple[User, Any, str] | None:
    from ..core.database import db as _db

    if token_manager is None:
        return None
    if not binding or not getattr(binding, "two_fa_verified", False):
        return None
    username = getattr(binding, "username", None)
    if not username:
        return None
    user_data = await _db.get_user_safe(username)
    if not user_data:
        return None
    user = User(**user_data)
    if not user.is_active or not user.is_admin():
        return None

    extra_claims = {
        "auth_method": "certificate_2fa",
        "client_ip": client_ip,
        "certificate_serial": str(binding.certificate_serial),
        "2fa_verified": True,
    }

    from .session import session_manager

    existing_session = await session_manager.find_active_admin_session_for_ip(
        user.username, client_ip
    )
    if existing_session is not None:
        from types import SimpleNamespace

        access_token, refresh_token, _reissued = (
            await session_manager.reissue_tokens_for_session(
                existing_session,
                user_roles=user.roles,
                extra_claims=extra_claims,
                user_uuid=user.uuid,
                access_token_ttl_minutes=480,
            )
        )
        get_module_logger(__name__).info(
            f"cert-session: reissued tokens in place onto "
            f"{existing_session.session_id} for {user.username} "
            f"(IP:{client_ip}) - no new session minted"
        )
        return (
            user,
            SimpleNamespace(access_token=access_token, refresh_token=refresh_token),
            "certificate_reissued",
        )

    token_response = await token_manager.create_tokens(
        user=user,
        request=request,
        extra_claims=extra_claims,
        access_token_ttl_minutes=480,
    )
    get_module_logger(__name__).info(
        f"cert-session: issued JWT for {user.username} from cert binding "
        f"(IP:{client_ip}, cert:{str(binding.certificate_serial)[:16]}...)"
    )
    return user, token_response, "certificate"


async def _certificate_session_redirect(
    request: Request, client_ip: str, binding: Any, redirect: str | None
) -> RedirectResponse | None:
    try:
        minted = await _mint_certificate_session(request, client_ip, binding)
    except Exception as exc:
        get_module_logger(__name__).warning(
            f"FLOW[AUTH-LOGIN]: certificate session from binding failed: {exc}"
        )
        return None
    if minted is None:
        return None
    user, tokens, auth_method = minted
    from ..registration.certificate._helpers.token_utils import set_auth_cookie

    response = RedirectResponse(
        url=safe_local_path(redirect) or "/admin/", status_code=303
    )
    set_auth_cookie(response, tokens)
    get_module_logger(__name__).info(
        f"FLOW[AUTH-LOGIN]: certificate admin ({user.username}) from bound, "
        f"2FA-verified {client_ip} - session minted from the binding "
        f"({auth_method}), no PIN asked"
    )
    return response


async def _apply_rate_limit_safely(
    request: Request, key_prefix: str, max_requests: int, window_seconds: int
) -> JSONResponse | None:
    try:
        from ..infrastructure.middleware.rate_limiting import (
            RateLimitStatus,
            unified_rate_limiter,
        )

        client_ip = get_client_ip(request)
        status, details = await unified_rate_limiter.check_rate_limit(
            identifier=f"{key_prefix}:{client_ip}",
            max_requests=max_requests,
            window_seconds=window_seconds,
        )
        if status == RateLimitStatus.LIMITED:
            from ..core.responses import rate_limit_response

            retry_after = details.get("retry_after", window_seconds)
            return rate_limit_response(
                message="Too many requests", retry_after=retry_after
            )
    except Exception as exc:
        get_module_logger(__name__).debug(
            f"Rate limiter unavailable for {key_prefix}: {exc}"
        )
    return None


_LOGIN_ERROR_PAGE = """<!DOCTYPE html>
<html lang="@@LANG@@">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>@@PAGE_TITLE@@</title>
    <style>
        body { font-family: system-ui, sans-serif; background: #0a0a0f; color: #e0e0e0;
               display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
        .card { background: #1a1a2e; border: 1px solid #333; border-radius: 12px;
                 padding: 2rem; max-width: 420px; width: 90%; text-align: center; }
        h1 { color: #ff6b6b; font-size: 1.4rem; margin-bottom: 0.5rem; }
        p { color: #aaa; line-height: 1.6; margin: 1rem 0; }
        .actions { display: flex; flex-direction: column; gap: 0.75rem; margin-top: 1.5rem; }
        a { display: block; padding: 0.75rem 1.5rem; border-radius: 8px; text-decoration: none;
             font-weight: 500; transition: opacity 0.2s; }
        a:hover { opacity: 0.85; }
        .primary { background: #4a90d9; color: #fff; }
        .secondary { background: #2a2a3e; color: #ccc; border: 1px solid #444; }
    </style>
</head>
<body>
    <div class="card">
        <h1>@@TITLE@@</h1>
        <p>@@MESSAGE@@</p>
        <div class="actions">
            @@PRIMARY@@<a href="/auth/emergency-recovery" class="secondary">@@RECOVERY@@</a>
        </div>
    </div>
</body>
</html>"""


def _render_login_error_page(
    title: str, message: str, primary: tuple[str, str] | None = None
) -> HTMLResponse:
    import html as _html

    from ..i18n import _, get_current_language

    esc = _html.escape
    primary_html = (
        f'<a href="{esc(primary[0])}" class="primary">{esc(primary[1])}</a>'
        if primary
        else ""
    )
    content = (
        _LOGIN_ERROR_PAGE.replace("@@LANG@@", esc(get_current_language()))
        .replace("@@PAGE_TITLE@@", esc(_("Login - GADNET")))
        .replace("@@RECOVERY@@", esc(_("Emergency Recovery")))
        .replace("@@TITLE@@", esc(title))
        .replace("@@MESSAGE@@", esc(message))
        .replace("@@PRIMARY@@", primary_html)
    )
    return HTMLResponse(content=content, status_code=200)


_auth_templates = Jinja2Templates(
    directory=str(Path(__file__).parent.parent / "templates")
)
from api.i18n import register_asset_version as _register_asset_version  # noqa: E402
from api.i18n import register_jinja_globals as _register_jinja_globals  # noqa: E402

_register_jinja_globals(_auth_templates)
_register_asset_version(_auth_templates)


@auth_router.get(
    "/emergency-recovery",
    summary="Emergency administrator recovery page (12-word seed phrase form)",
    tags=["Authentication"],
    response_class=HTMLResponse,
    responses={200: {"description": "HTML recovery form."}},
    status_code=status.HTTP_200_OK,
)
async def emergency_recovery_page(request: Request) -> HTMLResponse:
    get_module_logger(__name__).info(
        "FLOW[RECOVERY-PAGE]: emergency recovery page requested from "
        f"{get_client_ip(request)}"
    )
    return _auth_templates.TemplateResponse(
        request=request,
        name="emergency_recovery.html",
        context={
            "request": request,
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "config": {"domain": "GADNET"},
            "version": get_config().pwa.APP_VERSION,
        },
    )


def _login_api_options(reason: str | None, redirect: str | None) -> JSONResponse:
    return JSONResponse(
        content=AuthLoginOptionsResponse(
            success=False,
            error=reason or "authentication_required",
            message="Certificate authentication required for admin access",
            auth_options=AuthLoginActions(
                certificate=AuthLoginAction(
                    url="/auth/certificate",
                    method="POST",
                    description="Submit certificate for authentication",
                ),
                setup=AuthLoginAction(
                    url="/registration/certificate",
                    method="GET",
                    description="Start certificate setup flow",
                ),
            ),
            redirect=redirect,
        ).model_dump()
    )


def _rejected_certificate_login() -> HTMLResponse:
    from ..i18n import _

    return _render_login_error_page(
        _("Certificate Rejected"),
        _(
            "The router refused the certificate your browser presented "
            "for this address, so the PIN cannot sign you in. The "
            "certificate may come from an earlier installation of the "
            "router or may have been revoked. Use Emergency Recovery "
            "to enrol this device again - it needs the recovery phrase "
            "generated in Admin > Recovery."
        ),
    )


async def _bound_admin_login(
    request: Request,
    redirect: str | None,
    reason: str | None,
    reauthenticate: str | None,
) -> Response | None:
    from ..certificates.network.ip_binding import (
        cert_ip_binding_manager,
        is_passkey_cert,
    )

    client_ip = get_client_ip(request)
    try:
        ids = await cert_ip_binding_manager.get_identifiers_for_ip(client_ip)
        serial = ids.get("certificate_serial") if ids else None
        if not serial:
            return None
        binding = await cert_ip_binding_manager.get_binding(serial)
        if binding and binding.two_fa_verified and reason == "certificate_rejected":
            return _rejected_certificate_login()
        device_uuid = ids.get("device_uuid")
        passkey = await is_passkey_cert(serial)
        if not passkey and device_uuid and device_uuid != serial:
            passkey = await is_passkey_cert(device_uuid)

        if not binding:
            if not passkey:
                return RedirectResponse(
                    _verify_pin_url(serial, redirect, reason="rebind"), status_code=303
                )
            return None
        if not binding.two_fa_verified:
            if not passkey:
                return RedirectResponse(
                    _verify_pin_url(serial, redirect), status_code=303
                )
            return None
        if reason is None and not reauthenticate and not passkey:
            return await _certificate_session_redirect(
                request, client_ip, binding, redirect
            )
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Could not resolve login binding (%s)", type(exc).__name__
        )
    return None


async def _resolve_login_admin() -> tuple[dict[str, Any], str] | None:
    try:
        _, admin = await _resolve_admin_login_state()
        return admin
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Could not resolve administrator login method (%s)", type(exc).__name__
        )
        return None


@auth_router.get(
    "/login",
    summary="Login landing page (HTML / JSON / redirect)",
    tags=["Authentication"],
    responses={
        200: {
            "description": "HTML login page or JSON authentication options.",
            "model": AuthLoginOptionsResponse,
            "content": {"text/html": {"schema": {"type": "string"}}},
        },
        303: {"description": "Redirect to PIN verification or the admin panel."},
    },
    status_code=status.HTTP_200_OK,
)
async def login_page(
    request: Request,
    reason: str | None = None,
    redirect: str | None = None,
    reauthenticate: str | None = None,
) -> Response:
    from ..i18n import _

    redirect = _validate_redirect_url(redirect)
    if "application/json" in request.headers.get("accept", ""):
        return _login_api_options(reason, redirect)

    explicit = reauthenticate == "1"
    admin = await _resolve_login_admin() if explicit else None
    if admin is not None and admin[1] == "passkey":
        return _render_webauthn_login_page(request, redirect, admin[0]["username"])

    bound = await _bound_admin_login(request, redirect, reason, reauthenticate)
    if bound is not None:
        return bound

    if not explicit:
        admin = await _resolve_login_admin()
    if admin is not None:
        row, kind = admin
        if kind == "passkey":
            return _render_webauthn_login_page(request, redirect, row["username"])
        if kind == "certificate":
            return RedirectResponse(
                _verify_pin_url(
                    str(row["certificate_serial"]), redirect, reason="rebind"
                ),
                status_code=303,
            )

    return _render_login_error_page(
        _("Authentication Required"),
        _(
            "No active session found. Please authenticate using your registered "
            "passkey or recovery method."
        ),
        primary=("/auth/login?reauthenticate=1", _("Retry Passkey Login")),
    )
