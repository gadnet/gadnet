#!/usr/bin/env python3

import asyncio
import time
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from fastapi import Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.middleware.base import RequestResponseEndpoint

from ..core.config import get_config
from ..core.database import db
from ..core.lazy import get_security_manager as _get_security_manager
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.csrf import is_csrf_exempt
from ..infrastructure.validation.validation_utils import ValidationUtils
from ..infrastructure.validation.validators import (
    RequestValidationError,
    request_validator,
)
from ..network.utilities import get_client_ip
from . import refusal_counters
from .constants import HOUSEHOLD_SESSION_SCOPE, SESSION_SCOPE_CLAIM

_BROWSER_TUNNEL_PATHS: tuple[str, ...] = (
    "/browser/policy",
    "/browser/events",
    "/browser/passkey-status",
    "/browser/notifications",
    "/browser/notifications/ack",
    "/browser/unlock-requests",
    "/browser/usage",
    "/browser/call-state",
)
_BROWSER_TUNNEL_PREFIXES: tuple[str, ...] = ("/browser/filters/",)

limiter = Limiter(key_func=get_remote_address)


def _display_identity(user: dict[str, Any] | None) -> str:
    if not user:
        return "anonymous"
    return user.get("username") or user.get("sub") or "anonymous"


_BACKGROUND_LOG_TASKS: set[asyncio.Task] = set()


def _spawn_logging_task(coro, name: str) -> asyncio.Task:
    task = asyncio.create_task(coro, name=name)
    _BACKGROUND_LOG_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_LOG_TASKS.discard)
    return task


def _readonly_get_audit_mode() -> str:
    try:
        from ..core.config import _get_system_value

        mode = (
            (_get_system_value("AUDIT_LOG_READONLY_GETS", "async") or "async")
            .strip()
            .lower()
        )
        return mode if mode in ("async", "sync", "off") else "async"
    except Exception:
        return "async"


def _parse_reset_time(reset_time_value, default: float | None = None) -> float:
    if default is None:
        default = time.time() + 60
    if reset_time_value is None:
        return default
    if isinstance(reset_time_value, (int, float)):
        return float(reset_time_value)
    if isinstance(reset_time_value, str):
        try:
            dt = datetime.fromisoformat(reset_time_value.replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            return default
    return default


_AUTH_RECOVERY_PATHS = frozenset(
    {
        "/auth/csrf-token",
        "/auth/admin-status",
        "/auth/login",
        "/auth/logout",
        "/health",
    }
)

_AUTH_REFRESH_PATHS = frozenset({"/auth/refresh"})


_CAPTIVE_RATE_LIMIT_PREFIXES = (
    "/captive-portal/",
    "/static/",
    "/hotspot-detect.html",
    "/generate_204",
    "/gen_204",
    "/ncsi.txt",
    "/connecttest.txt",
    "/success.txt",
    "/canonical.html",
    "/redirect",
    "/registration/admin/",
    "/registration/certificate",
)


class AuthenticationMiddleware:

    def __init__(self):
        self.exempt_paths = [
            "/health",
            "/readyz",
            "/livez",
            "/api/restart-status",
            "/metrics",
            "/auth/login",
            "/auth/session-config",
            "/auth/csrf-token",
            "/auth/webauthn/authenticate",
            "/admin/setup",
            "/hotspot-detect.html",
            "/generate_204",
            "/gen_204",
            "/ncsi.txt",
            "/connecttest.txt",
            "/success.txt",
            "/canonical.html",
            "/redirect",
            "/pki/",
            "/captive-portal/",
            "/static/",
            "/admin/api/generate-setup-qr-initial",
            "/admin/api/setup/manual-token-initial",
            "/admin/api/validate-setup-pin",
            "/registration/admin/",
            "/registration/certificate",
            "/auth/enrol/",
            "/browser/pair",
            "/browser/token",
            "/browser/rekey",
            "/browser/posture",
            "/browser/cert",
            "/browser/vault/unlock",
            "/browser-install/",
            "/auth/refresh",
            "/auth/logout",
            "/auth/emergency-recovery",
            "/admin/emergency-recovery",
            "/auth/admin-status",
            "/.well-known/webauthn",
            "/.well-known/captive-portal",
            "/internal/",
            "/api/v1/push/receipt",
            "/api/v1/push/rekey",
            "/sw.js",
            "/favicon.ico",
            "/admin/manifest.json",
            "/admin/sw.js",
        ]

        from ..core.config import LEGACY_WEBPUSH_PAGE_PATHS, get_faq_page_path

        self.exempt_paths.append(get_faq_page_path())
        self.exempt_paths.extend(LEGACY_WEBPUSH_PAGE_PATHS)

        from ..network.captive_portal.ca_downloads import ROOT_CA_ALIAS_PATHS

        self.exempt_paths.extend(ROOT_CA_ALIAS_PATHS)

    async def _resolve_browser_tunnel(
        self, token: str, request: Request
    ) -> dict | None:
        from ..browser import store as browser_store

        try:
            return await browser_store.verify_tunnel_token(
                token, get_client_ip(request)
            )
        except browser_store.TokenAddressMismatch:
            raise
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                "browser tunnel token lookup failed: %s", exc
            )
            return None

    def _is_exempt_path(self, path: str) -> bool:
        for exempt in self.exempt_paths:
            if exempt.endswith("/"):
                if path.startswith(exempt):
                    return True
            elif path == exempt or path.startswith(exempt + "/"):
                return True
        return False

    async def __call__(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        start_time = time.time()
        if self._allow_development_loopback(request):
            return await call_next(request)

        try:
            path = request.url.path
            admin_username = getattr(request.state, "cert_username", None)
            if not getattr(request.state, "cert_verified", False):
                admin_username = None
            device_fingerprint = self.device_fingerprint(request)
            limited = await self._enforce_request_rate_limit(
                request, path, device_fingerprint, admin_username
            )
            if limited is not None:
                return limited

            if self._is_exempt_path(path):
                return await call_next(request)

            validation_result = await self._validate_request(request, path)
            refused = await self._validation_refusal(request, validation_result)
            if refused is not None:
                return refused

            if admin_username:
                request.state.user = {
                    "sub": admin_username,
                    "username": admin_username,
                    "auth_method": "certificate",
                    "cert_serial": getattr(request.state, "cert_serial", None),
                }
                return await call_next(request)

            client_ip = get_client_ip(request)
            if not await ValidationUtils.validate_network_access_async(client_ip):
                get_module_logger(__name__).warning(
                    "Network access denied for IP: %s", client_ip
                )
                await refusal_counters.record_refusal(refusal_counters.NETWORK_DENIED)
                return JSONResponse(
                    status_code=403, content={"detail": "Network access denied"}
                )

            return await self._authenticate_session(
                request, call_next, device_fingerprint, validation_result, start_time
            )

        except RequestValidationError as e:
            get_module_logger(__name__).warning(
                f"Request validation error from {get_client_ip(request)}: {e.detail}"
            )
            return JSONResponse(status_code=e.status_code, content={"detail": e.detail})
        except Exception as e:
            get_module_logger(__name__).error(f"Authentication middleware error: {e}")
            return JSONResponse(
                status_code=500, content={"detail": "Internal server error"}
            )

    async def _authenticate_session(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
        device_fingerprint: str | None,
        validation_result: dict[str, Any],
        start_time: float,
    ) -> Response:
        path = request.url.path
        auth_header = request.headers.get("Authorization", "")
        bearer_from_header = auth_header.startswith("Bearer ")
        token = (
            auth_header.split(" ")[1]
            if bearer_from_header
            else request.cookies.get("gadnet_access_token")
        )
        if not token:
            return self._unauthenticated_response(request, reason="auth_required")

        if bearer_from_header and (
            path in _BROWSER_TUNNEL_PATHS or path.startswith(_BROWSER_TUNNEL_PREFIXES)
        ):
            response = await self._forward_browser_tunnel(
                request, token, validation_result, call_next
            )
            if response is not None:
                return response

        payload = await self._authorise_jwt(token, device_fingerprint)
        if payload is None:
            return self._unauthenticated_response(request, reason="invalid_token")

        request.state.user = payload
        request.state.validation_result = validation_result

        denied = self._admin_prefix_role_gate(request, payload)
        if denied is not None:
            return denied

        response = await call_next(request)
        await self._log_request(
            request, response, time.time() - start_time, validation_result
        )
        return response

    @staticmethod
    def _allow_development_loopback(request: Request) -> bool:
        from ..core.config import ENVIRONMENT

        if ENVIRONMENT not in ("development", "testing"):
            return False
        client_host = get_client_ip(request) if request.client else ""
        if client_host not in ("127.0.0.1", "::1", "localhost"):
            get_module_logger(__name__).warning(
                "Dev-mode auth bypass rejected for non-loopback client %r",
                client_host,
            )
            return False
        request.state.cert_verified = True
        request.state.windows_test_mode = True
        request.state.user = {
            "sub": "windows-test-admin",
            "auth_method": "windows_mock",
        }
        return True

    @staticmethod
    def _rate_limit_type(path: str) -> str:
        if path in _AUTH_REFRESH_PATHS:
            return "auth_refresh"
        if path in _AUTH_RECOVERY_PATHS:
            return "auth_recovery"
        if path.startswith(_CAPTIVE_RATE_LIMIT_PREFIXES):
            if not path.startswith("/static/") and "/api/" in path:
                return "captive_portal_api"
            return "captive_portal"
        return "api"

    async def _enforce_request_rate_limit(
        self,
        request: Request,
        path: str,
        device_fingerprint: str | None,
        admin_username: str | None,
    ) -> JSONResponse | None:
        client_ip = get_remote_address(request)
        limit_type = self._rate_limit_type(path)
        (
            rate_limited,
            limit_info,
        ) = await _get_security_manager().check_enhanced_rate_limit(
            client_ip,
            device_fingerprint=device_fingerprint,
            user_id=None,
            limit_type=limit_type,
            increment=True,
        )
        if not rate_limited:
            return None

        if admin_username:
            get_module_logger(__name__).warning(
                "Rate limit hit by authenticated admin %s (limit_type=%s)",
                client_ip,
                limit_type,
            )
            return None

        violations = limit_info.get("violations", [])
        blocked_layers = limit_info.get("blocked_layers", 0)
        total_layers = limit_info.get("total_layers", 1)
        remaining = limit_info.get("remaining", 0)
        get_module_logger(__name__).warning(
            "Enhanced rate limit exceeded for %s: %s/%s layers blocked",
            client_ip,
            blocked_layers,
            total_layers,
        )
        response_content = {
            "error": "Rate limit exceeded",
            "retry_after": limit_info.get("reset_time", time.time() + 60),
            "remaining": remaining,
            "blocked_layers": blocked_layers,
            "security_notice": "Multiple rate limiting layers detected violations",
        }
        config = get_config()
        if config.debug_mode and not config.is_production and violations:
            response_content["violations"] = [
                {
                    "layer": violation.get("identifier", "unknown"),
                    "remaining": violation.get("remaining", 0),
                }
                for violation in violations[:3]
            ]

        reset_timestamp = _parse_reset_time(limit_info.get("reset_time"))
        await refusal_counters.record_refusal(refusal_counters.RATE_LIMITED)
        return JSONResponse(
            status_code=429,
            content=response_content,
            headers={
                "X-RateLimit-Remaining": str(remaining),
                "X-RateLimit-Reset": str(int(reset_timestamp)),
                "X-RateLimit-Layers-Blocked": str(blocked_layers),
                "X-RateLimit-Total-Layers": str(total_layers),
                "Retry-After": str(max(60, int(reset_timestamp - time.time()))),
            },
        )

    @staticmethod
    async def _validate_request(request: Request, path: str) -> dict[str, Any]:
        if getattr(request.state, "request_validated", False):
            return request.state.validation_result
        return await request_validator.validate_api_request(
            request,
            expected_fields=None,
            require_csrf=not is_csrf_exempt(path, request.method),
        )

    @staticmethod
    async def _validation_refusal(
        request: Request, validation_result: dict[str, Any]
    ) -> JSONResponse | None:
        if validation_result["valid"]:
            return None

        await request_validator.log_validation_result(request, validation_result)
        if validation_result.get("threats"):
            get_module_logger(__name__).warning(
                "Security threats detected from %s: %s",
                get_client_ip(request),
                validation_result["threats"],
            )
            await refusal_counters.record_refusal(refusal_counters.THREAT)
            return JSONResponse(
                status_code=403,
                content={"detail": "Request blocked due to security concerns"},
            )
        if "Rate limit exceeded" in str(validation_result.get("warnings", [])):
            await refusal_counters.record_refusal(refusal_counters.RATE_LIMITED)
            return JSONResponse(
                status_code=429, content={"detail": "Rate limit exceeded"}
            )
        return None

    async def _forward_browser_tunnel(
        self,
        request: Request,
        token: str,
        validation_result: dict[str, Any],
        call_next: RequestResponseEndpoint,
    ) -> Response | None:
        from ..browser import store as browser_store

        try:
            tunnel = await self._resolve_browser_tunnel(token, request)
        except browser_store.TokenAddressMismatch:
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                content={
                    "success": False,
                    "error": "token_ip_mismatch",
                    "message": "Token used from another address; refresh it.",
                },
            )
        if tunnel is None:
            return None

        request.state.user = {
            "sub": tunnel["username"],
            "username": tunnel["username"],
            "auth_method": "browser_tunnel",
            "browser_session_id": tunnel["session_id"],
        }
        request.state.browser_tunnel = tunnel
        request.state.validation_result = validation_result
        return await call_next(request)

    @staticmethod
    def device_fingerprint(request: Request) -> str | None:
        if not get_config().security.STRICT_VALIDATION_ENABLED:
            return None
        device_info = {
            "user_agent": request.headers.get("User-Agent", ""),
            "platform": request.headers.get("Sec-CH-UA-Platform", ""),
            "language": request.headers.get("Accept-Language", ""),
        }
        return ValidationUtils.validate_device_fingerprint(device_info)

    @staticmethod
    async def authorise_jwt_for_request(
        token: str, request: Request
    ) -> dict[str, Any] | None:
        return await AuthenticationMiddleware._authorise_jwt(
            token, AuthenticationMiddleware.device_fingerprint(request)
        )

    @staticmethod
    async def _authorise_jwt(
        token: str, device_fingerprint: str | None
    ) -> dict[str, Any] | None:
        security = _get_security_manager()
        if not security.verify_jwt_token(token, device_fingerprint):
            return None
        payload = await security.validate_jwt_token(token, "access")
        if not payload:
            return None
        if payload.get(SESSION_SCOPE_CLAIM) == HOUSEHOLD_SESSION_SCOPE:
            return None
        return payload

    def _admin_prefix_role_gate(
        self, request: Request, payload: Any
    ) -> Response | None:
        if not request.url.path.startswith("/admin/"):
            return None
        roles = payload.get("roles") if isinstance(payload, dict) else None
        if isinstance(roles, list) and "admin" in roles:
            return None
        username = payload.get("sub") if isinstance(payload, dict) else None
        get_module_logger(__name__).warning(
            f"Admin prefix refused for non-admin session '{username}' on "
            f"{request.method} {request.url.path} (host {request.headers.get('host', '')!r})"
        )
        accept = request.headers.get("Accept", "")
        if "text/html" in accept and not request.url.path.startswith("/admin/api/"):
            return RedirectResponse(url="/member/", status_code=303)
        return JSONResponse(
            status_code=403,
            content={
                "error": "admin_role_required",
                "message": "This account is not an administrator.",
            },
        )

    def _unauthenticated_response(
        self, request: Request, reason: str = "auth_required"
    ) -> Response:
        accept = request.headers.get("Accept", "")
        if "text/html" in accept:
            redirect_path = quote(str(request.url.path), safe="")
            return RedirectResponse(
                url=f"/auth/login?reason={reason}&redirect={redirect_path}",
                status_code=303,
            )
        return JSONResponse(
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
            content={"detail": "Authentication required"},
        )

    async def _log_request(
        self,
        request: Request,
        response: Response,
        process_time: float,
        validation_result: dict[str, Any] | None = None,
    ):
        try:
            user = getattr(request.state, "user", {})
            username = _display_identity(user)

            log_data = {
                "timestamp": datetime.now(UTC).isoformat(),
                "method": request.method,
                "path": str(request.url.path),
                "client_ip": get_client_ip(request),
                "user_agent": request.headers.get("User-Agent"),
                "username": username,
                "status_code": response.status_code,
                "process_time": round(process_time, 3),
            }

            if validation_result:
                log_data.update(
                    {
                        "validation_valid": validation_result.get("valid", True),
                        "threats_count": len(validation_result.get("threats", [])),
                        "warnings_count": len(validation_result.get("warnings", [])),
                        "threats": validation_result.get("threats", [])[
                            :3
                        ],
                        "security_level": (
                            "high" if validation_result.get("threats") else "normal"
                        ),
                    }
                )

            current_time = int(time.time())
            log_key = f"api_log:{current_time}:{username}:{uuid.uuid4().hex[:8]}"
            _spawn_logging_task(
                self._write_api_log(log_key, log_data, current_time),
                name=f"api-log:{request.method}:{request.url.path}",
            )

            if validation_result and validation_result.get("threats"):
                get_module_logger(__name__).warning(
                    f"Security event: {username}@{get_client_ip(request)} - {validation_result['threats']}"
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging request: {e}")

    @staticmethod
    async def _write_api_log(
        log_key: str, log_data: dict[str, Any], current_time: int
    ) -> None:
        try:
            await db.set(
                log_key,
                log_data,
                expire=86400 * 30,
            )
            await db.zadd("index:api_log", log_key, current_time)
        except Exception as e:
            get_module_logger(__name__).error(f"Error writing api log: {e}")


class AuditLogMiddleware:

    def __init__(self):
        self.sensitive_paths = [
            "/auth/",
            "/admin/",
            "/api/devices/authorize",
            "/api/mobile/register",
        ]

    async def __call__(self, request: Request, call_next):
        start_time = time.time()

        try:
            response = await call_next(request)

            if any(request.url.path.startswith(path) for path in self.sensitive_paths):
                try:
                    await self._log_sensitive_operation(
                        request, response, time.time() - start_time
                    )
                except Exception as audit_err:
                    get_module_logger(__name__).error(
                        f"Audit logging failed (non-fatal): {audit_err}"
                    )

            return response

        except Exception as e:
            try:
                await self._log_security_event(request, "ERROR", str(e))
            except Exception as audit_err:
                get_module_logger(__name__).error(
                    f"Security event logging failed (non-fatal): {audit_err}"
                )
            raise

    async def _log_sensitive_operation(
        self, request: Request, response: Response, duration: float
    ):
        try:
            readonly = request.method in ("GET", "HEAD", "OPTIONS")
            mode = _readonly_get_audit_mode() if readonly else "sync"
            if mode == "off":
                return

            user = getattr(request.state, "user", {})

            from ..infrastructure.logging.audit_logger import audit_logger

            details = {
                "method": request.method,
                "path": str(request.url.path),
                "status_code": response.status_code,
                "duration_ms": round(duration * 1000, 1),
                "user_agent": request.headers.get("User-Agent"),
            }
            if mode == "async":
                await audit_logger.enqueue_security_event(
                    event_type="api_access",
                    username=_display_identity(user),
                    ip_address=get_client_ip(request),
                    details=details,
                    severity="low",
                )
            else:
                await audit_logger.log_security_event(
                    event_type="api_access",
                    username=_display_identity(user),
                    ip_address=get_client_ip(request),
                    details=details,
                    severity="low",
                )

            get_module_logger(__name__).info(
                f"Audit: {_display_identity(user)} accessed {request.url.path} - {response.status_code}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Audit logging error: {e}")

    async def _log_security_event(
        self, request: Request, event_type: str, details: str
    ):
        try:
            user = getattr(request.state, "user", {})
            username = _display_identity(user)

            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=event_type,
                username=username,
                ip_address=get_client_ip(request),
                details={"path": str(request.url.path), "details": details},
                severity="medium",
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Security event logging error: {e}")


class RateLimitMiddleware:

    async def __call__(self, request: Request, call_next):
        try:
            client_ip = get_client_ip(request)
            path = request.url.path

            limit_map = {
                "auth": 100,
                "webauthn": 100,
                "api": 1000,
            }
            if "/auth/" in path:
                limit_type = "auth"
            elif "webauthn" in path:
                limit_type = "webauthn"
            else:
                limit_type = "api"

            is_limited, limit_info = await _get_security_manager().check_rate_limit(
                client_ip, limit_per_minute=limit_map[limit_type], increment=True
            )

            if is_limited:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded"},
                    headers={
                        "X-RateLimit-Remaining": str(limit_info.get("remaining", 0)),
                        "Retry-After": "60",
                    },
                )

            return await call_next(request)
        except Exception as e:
            get_module_logger(__name__).error(
                f"Rate limiting error for {get_client_ip(request)}: {e}"
            )
            get_module_logger(__name__).critical(
                "SECURITY: Rate limiting failed - DENYING ACCESS for safety"
            )
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Rate limiting system error - access denied for security"
                },
            )


auth_middleware = AuthenticationMiddleware()
rate_limit_middleware = RateLimitMiddleware()

audit_log_middleware = AuditLogMiddleware()
