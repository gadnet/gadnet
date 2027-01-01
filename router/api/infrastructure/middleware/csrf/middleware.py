#!/usr/bin/env python3

import secrets
import time
from datetime import UTC, datetime

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from ...http.client_ip import get_client_ip
from ...logging import get_module_logger
from ...logging.http_diagnostics import request_diagnostic_headers
from ..access_log import redact_secrets
from .exempt import (
    EXCLUDED_EXACT_PATHS,
    EXCLUDED_PREFIXES,
    ORIGIN_ONLY_PATHS,
    ORIGIN_ONLY_PREFIXES,
    matches_path_prefix,
)
from .utils import csrf_tokens_match, read_json_csrf_token

_audit_silent_logger = get_module_logger(__name__)


def _get_db():
    from ....core.database import db

    return db


class CSRFProtectionMiddleware(BaseHTTPMiddleware):

    def __init__(self, app, **kwargs):
        super().__init__(app)

        self.cookie_name = kwargs.get("cookie_name", "__Host-csrf_token")
        self.header_name = kwargs.get("header_name", "X-CSRF-Token")
        self.token_lifetime = kwargs.get("token_lifetime", 3600)
        self.secure_cookie = kwargs.get("secure_cookie", True)
        self.same_site = kwargs.get("same_site", "strict")

        self.protected_methods = {"POST", "PUT", "DELETE", "PATCH"}

        self.excluded_exact_paths = set(EXCLUDED_EXACT_PATHS)
        self.excluded_prefixes = EXCLUDED_PREFIXES
        self.origin_only_paths = set(ORIGIN_ONLY_PATHS)
        self.origin_only_prefixes = ORIGIN_ONLY_PREFIXES
        self._allowed_origins: set[str] | None = None
        self.api_exclusions = set()

    async def dispatch(self, request: Request, call_next):
        try:
            if self._should_exclude_path(request.url.path):
                return await call_next(request)

            if (
                request.url.path in self.origin_only_paths
                or matches_path_prefix(request.url.path, self.origin_only_prefixes)
            ) and request.method in self.protected_methods:
                if not self._validate_origin_only(request):
                    get_module_logger(__name__).warning(
                        f"CSRF origin check failed for {request.method} "
                        f"{redact_secrets(request.url.path)} from "
                        f"{get_client_ip(request)}"
                    )
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": "CSRF_ORIGIN_REJECTED",
                            "message": (
                                "Cross-site request blocked by "
                                "Origin/Sec-Fetch-Site policy"
                            ),
                            "code": "INVALID_ORIGIN",
                        },
                    )
                response = await call_next(request)
                await self._add_csrf_token_to_response(request, response)
                return response

            if request.method not in self.protected_methods:
                response = await call_next(request)
                await self._add_csrf_token_to_response(request, response)
                return response

            csrf_valid = await self._validate_csrf_token(request)

            if not csrf_valid:
                header_token = (
                    request.headers.get(self.header_name)
                    or request.headers.get("X-CSRFToken")
                    or request.headers.get("Csrf-Token")
                    or ""
                )
                cookie_token = request.cookies.get(self.cookie_name, "") or ""
                fail_reason = getattr(request.state, "csrf_fail_reason", "unknown")
                get_module_logger(__name__).warning(
                    "CSRF validation failed for %s %s from %s "
                    "[reason=%s header_present=%s cookie_present=%s]",
                    request.method,
                    redact_secrets(request.url.path),
                    get_client_ip(request),
                    fail_reason,
                    bool(header_token),
                    bool(cookie_token),
                )
                await self._log_csrf_violation(request)

                return JSONResponse(
                    status_code=403,
                    content={
                        "error": "CSRF_VALIDATION_FAILED",
                        "message": "CSRF token validation failed",
                        "code": "INVALID_CSRF_TOKEN",
                    },
                )

            response = await call_next(request)
            await self._add_csrf_token_to_response(request, response)
            return response

        except Exception as e:
            get_module_logger(__name__).error(f"CSRF middleware error: {e}")
            return JSONResponse(
                status_code=500,
                content={
                    "error": "CSRF_MIDDLEWARE_ERROR",
                    "message": "CSRF protection error",
                },
            )

    def _should_exclude_path(self, path: str) -> bool:
        if path in self.excluded_exact_paths:
            return True
        if path in self.api_exclusions:
            return True
        if matches_path_prefix(path, self.excluded_prefixes):
            return True
        return False

    def _load_allowed_origins(self) -> set[str]:
        if self._allowed_origins is not None:
            return self._allowed_origins

        origins: set[str] = set()
        try:
            from ....core.config import ENVIRONMENT, _get_system_value

            hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
            router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
            admin_port = _get_system_value("GADNET_PORT", "8443")

            for host in (
                f"admin.{hostname}",
                f"setup.{hostname}",
                hostname,
                router_ip,
            ):
                origins.add(f"https://{host}")
                origins.add(f"https://{host}:{admin_port}")

            if ENVIRONMENT in ("development", "testing"):
                dev_port = _get_system_value("DEV_HTTP_PORT", "8080")
                for host in ("127.0.0.1", "localhost"):
                    origins.add(f"http://{host}:{dev_port}")
        except Exception as e:
            get_module_logger(__name__).warning(
                f"CSRF origin-gate: failed to load allowed origins ({e}); "
                f"fail-closed."
            )

        self._allowed_origins = origins
        return origins

    def _validate_origin_only(self, request: Request) -> bool:
        sec_fetch_site = request.headers.get("sec-fetch-site", "").lower()
        origin = request.headers.get("origin", "")

        if not sec_fetch_site or not origin:
            return False

        if sec_fetch_site not in ("same-origin", "same-site"):
            return False

        allowed = self._load_allowed_origins()
        if origin not in allowed:
            return False

        return True

    async def _validate_csrf_token(self, request: Request) -> bool:
        try:
            header_token = ""
            cookie_token = ""

            possible_headers = [
                request.headers.get(self.header_name, ""),
                request.headers.get("X-CSRFToken", ""),
                request.headers.get("Csrf-Token", ""),
            ]

            for token in possible_headers:
                if token and not header_token:
                    header_token = token

            cookie_token = request.cookies.get(self.cookie_name, "")

            if not header_token:
                header_token = await read_json_csrf_token(request)

            tokens_match = csrf_tokens_match(header_token, cookie_token)
            format_valid = await self._validate_token_format_and_expiry_constant_time(
                request, header_token
            )
            tokens_present = bool(header_token.strip()) and bool(cookie_token.strip())

            if not (tokens_match and format_valid and tokens_present):
                if not tokens_present:
                    reason = "token_missing"
                elif not format_valid:
                    reason = "invalid_format"
                else:
                    reason = "mismatch"
                try:
                    request.state.csrf_fail_reason = reason
                except Exception:
                    pass
                get_module_logger(__name__).info(
                    "csrf_validation_failure",
                    extra={"csrf_fail_reason": reason},
                )
                await self._add_security_delay()
                return False

            return True

        except Exception as e:
            get_module_logger(__name__).error(
                "CSRF token validation error (%s)",
                type(e).__name__,
                extra={"csrf_fail_reason": "validator_exception"},
            )
            await self._add_security_delay()
            return False

    async def _add_security_delay(self):
        import asyncio

        delay = secrets.randbelow(5) / 1000 + 0.001
        await asyncio.sleep(delay)

    async def _validate_token_format_and_expiry_constant_time(
        self, request: Request, token: str
    ) -> bool:
        try:
            format_valid = True
            store_valid = True
            expiry_valid = True

            token_length = len(token) if token else 0
            length_valid = 32 <= token_length <= 128

            if not length_valid:
                format_valid = False

            lookup_token = token or "dummy_token_for_constant_time_lookup"
            token_key = f"csrf_token:{lookup_token}"

            prefetch = getattr(request.state, "integrity_prefetch", None) or {}
            if token_key in prefetch:
                token_data = prefetch[token_key]
            else:
                token_data = await _get_db().get(token_key)

            if not token_data:
                store_valid = False
            elif isinstance(token_data, dict):
                created_at = token_data.get("created_at", 0)
                if isinstance(created_at, str):
                    try:
                        created_at = datetime.fromisoformat(created_at).timestamp()
                    except ValueError:
                        created_at = 0
                current_time = time.time()
                time_diff = current_time - float(created_at)
                if time_diff > self.token_lifetime:
                    expiry_valid = False
                    if store_valid and token:
                        await _get_db().delete(token_key)
            else:
                expiry_valid = False

            await self._add_security_delay()
            return format_valid and store_valid and expiry_valid

        except Exception as e:
            await self._add_security_delay()
            get_module_logger(__name__).error(
                f"Constant-time token validation error: {e}"
            )
            return False

    async def _generate_csrf_token(self, request: Request | None = None) -> str:
        try:
            from .utils import CSRFTokenManager

            client_ip = "unknown"
            user_agent = None

            if request:
                client_ip = get_client_ip(request)
                user_agent = request.headers.get("user-agent")

            return await CSRFTokenManager.generate_token(
                client_ip=client_ip, user_agent=user_agent, portal_type="https"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"CSRF token generation error: {e}")
            fallback_token = secrets.token_urlsafe(32)

            try:
                fallback_key = f"csrf_token:{fallback_token}"
                fallback_data = {
                    "created_at": time.time(),
                    "token": fallback_token,
                    "version": 1,
                    "fallback": True,
                }
                await _get_db().set(
                    fallback_key, fallback_data, expire=self.token_lifetime
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            return fallback_token

    async def _add_csrf_token_to_response(self, request: Request, response: Response):
        try:
            cookie_prefix = f"{self.cookie_name}=".encode()
            handler_set_cookie = False
            try:
                for name, value in getattr(response, "raw_headers", []) or []:
                    if name.lower() == b"set-cookie" and value.startswith(
                        cookie_prefix
                    ):
                        handler_set_cookie = True
                        break
            except (TypeError, ValueError):
                handler_set_cookie = False

            if handler_set_cookie:
                pass
            else:
                existing_token = request.cookies.get(self.cookie_name, "")
                if existing_token and await self._is_existing_csrf_cookie_valid(
                    request, existing_token
                ):
                    response.set_cookie(
                        key=self.cookie_name,
                        value=existing_token,
                        max_age=self.token_lifetime,
                        httponly=False,
                        secure=self.secure_cookie,
                        samesite=self.same_site,
                        path="/",
                    )
                    response.headers[self.header_name] = existing_token
                else:
                    token = await self._generate_csrf_token(request)
                    response.set_cookie(
                        key=self.cookie_name,
                        value=token,
                        max_age=self.token_lifetime,
                        httponly=False,
                        secure=self.secure_cookie,
                        samesite=self.same_site,
                        path="/",
                    )
                    response.headers[self.header_name] = token

            response.headers["X-CSRF-Protection"] = "active"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["X-Content-Type-Options"] = "nosniff"

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error adding CSRF token to response: {e}"
            )

    async def _is_existing_csrf_cookie_valid(
        self, request: Request, token: str
    ) -> bool:
        try:
            if not token or not (32 <= len(token) <= 128):
                return False
            token_key = f"csrf_token:{token}"
            prefetch = getattr(request.state, "integrity_prefetch", None) or {}
            token_data = (
                prefetch[token_key]
                if token_key in prefetch
                else await _get_db().get(token_key)
            )
            if not token_data or not isinstance(token_data, dict):
                return False
            created_at = token_data.get("created_at", 0)
            if isinstance(created_at, str):
                try:
                    created_at = datetime.fromisoformat(created_at).timestamp()
                except ValueError:
                    return False
            if time.time() - float(created_at) > self.token_lifetime:
                return False
            return True
        except Exception:
            return False

    async def _log_csrf_violation(self, request: Request):
        try:
            from ....infrastructure.logging.audit_logger import audit_logger

            headers = request_diagnostic_headers(request.headers)
            violation_data = {
                "event_type": "csrf_violation",
                "user_agent": headers.get("user-agent", "unknown"),
                "method": request.method,
                "path": redact_secrets(request.url.path),
                "timestamp": datetime.now(UTC).isoformat(),
            }

            await audit_logger.log_security_event(
                event_type="csrf_protection_violation",
                ip_address=get_client_ip(request),
                details=violation_data,
                severity="high",
            )

        except Exception as e:
            get_module_logger(__name__).error(
                "Failed to log CSRF violation (%s)", type(e).__name__
            )
