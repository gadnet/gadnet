#!/usr/bin/env python3

import time

from fastapi import Header, Request
from fastapi.security import HTTPBearer

from ....core.exceptions import HTTPAuthorizationError
from ...http.client_ip import get_client_ip
from ...logging import get_module_logger
from ...logging.http_diagnostics import request_diagnostic_headers
from ..access_log import redact_secrets
from .utils import csrf_tokens_match, read_json_csrf_token


def _get_db():
    from ....core.database import db

    return db


csrf_security = HTTPBearer(
    scheme_name="CSRF Token",
    description="CSRF token must be provided in X-CSRF-Token header",
)


class CSRFProtector:

    def __init__(self, require_token: bool = True):
        self.require_token = require_token
        self.cookie_name = "__Host-csrf_token"
        self.header_name = "X-CSRF-Token"

    async def __call__(
        self,
        request: Request,
        x_csrf_token: str | None = Header(None, alias="X-CSRF-Token"),
    ) -> bool:
        if not self.require_token:
            return True

        cookie_token = request.cookies.get(self.cookie_name)
        header_token = x_csrf_token

        if not header_token:
            header_token = await read_json_csrf_token(request)

        if not cookie_token or not header_token:
            get_module_logger(__name__).warning(
                f"CSRF validation failed - missing tokens for {request.url.path} "
                f"from {get_client_ip(request)}"
            )
            raise HTTPAuthorizationError(detail="CSRF token missing or invalid")

        if not csrf_tokens_match(cookie_token, header_token):
            get_module_logger(__name__).warning(
                f"CSRF validation failed - token mismatch for {request.url.path} "
                f"from {get_client_ip(request)}"
            )
            await self._log_csrf_violation(request)

            raise HTTPAuthorizationError(detail="CSRF token validation failed")

        token_key = f"csrf_token:{header_token}"
        token_data = await _get_db().get(token_key)

        if not token_data:
            get_module_logger(__name__).warning(
                f"CSRF validation failed - token not in store for {request.url.path} "
                f"from {get_client_ip(request)}"
            )
            raise HTTPAuthorizationError(detail="CSRF token expired or invalid")

        if isinstance(token_data, dict):
            created_at = token_data.get("created_at", 0)
            try:
                from api.core.config import get_config

                csrf_timeout = get_config().security.CSRF_TOKEN_TIMEOUT
            except (RuntimeError, ImportError):
                csrf_timeout = 3600
            if time.time() - created_at > csrf_timeout:
                get_module_logger(__name__).debug("CSRF token expired")
                await _get_db().delete(token_key)
                raise HTTPAuthorizationError(detail="CSRF token has expired")

        get_module_logger(__name__).debug(
            f"CSRF validation successful for {request.url.path}"
        )
        return True

    async def _log_csrf_violation(self, request: Request):
        try:
            from datetime import UTC, datetime

            from ....infrastructure.logging.audit_logger import audit_logger

            headers = request_diagnostic_headers(request.headers)
            violation_data = {
                "event_type": "csrf_dependency_violation",
                "ip_address": get_client_ip(request),
                "user_agent": headers.get("user-agent", "unknown"),
                "method": request.method,
                "path": redact_secrets(request.url.path),
                "timestamp": datetime.now(UTC).isoformat(),
            }

            await audit_logger.log_security_event(
                event_type="csrf_dependency_violation",
                ip_address=get_client_ip(request),
                details=violation_data,
                severity="high",
            )

        except Exception as e:
            get_module_logger(__name__).error(
                "Failed to log CSRF violation (%s)", type(e).__name__
            )


require_csrf = CSRFProtector(require_token=True)
optional_csrf = CSRFProtector(require_token=False)


__all__ = [
    "CSRFProtector",
    "optional_csrf",
    "require_csrf",
]
