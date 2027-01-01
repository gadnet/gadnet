import json
from datetime import UTC, datetime

from fastapi import Request, Response
from fastapi.exceptions import ResponseValidationError
from redis.exceptions import RedisError

from api.core.config import get_config
from api.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    SecurityError,
    StorageError,
    ValidationError,
)

from ..http.client_ip import get_client_ip
from ..logging.http_diagnostics import (
    request_diagnostic_headers,
    request_diagnostic_route,
)
from ..logging.logger_factory import get_module_logger


class ErrorHandlingMiddleware:

    def __init__(self):
        try:
            from ..error_handling import ErrorCategory, ErrorSeverity, error_handler

            self.error_handler = error_handler
            self.ErrorCategory = ErrorCategory
            self.ErrorSeverity = ErrorSeverity
        except ImportError as e:
            get_module_logger(__name__).warning(
                f"Error handler dependencies not available: {e}"
            )
            self.error_handler = None
            self.ErrorCategory = None
            self.ErrorSeverity = None

    async def __call__(self, request: Request, call_next):
        try:
            response = await call_next(request)
            return response
        except Exception as e:
            if self._is_client_disconnect(e):
                return Response(status_code=499)
            return await self._handle_error(request, e)

    @staticmethod
    def _is_client_disconnect(error: Exception) -> bool:
        if isinstance(error, RuntimeError) and str(error) == "No response returned.":
            return True
        try:
            from starlette.requests import ClientDisconnect

            if isinstance(error, ClientDisconnect):
                return True
        except ImportError:
            pass
        return False

    async def _handle_error(self, request: Request, error: Exception):
        try:
            category, severity = self._categorize_error(error)

            endpoint = request_diagnostic_route(request)
            sanitized_headers = self._sanitize_headers(request.headers)

            if self.error_handler:
                error_context = await self.error_handler.handle_error(
                    error,
                    category,
                    severity,
                    context={
                        "endpoint": endpoint,
                        "method": request.method,
                        "headers": sanitized_headers,
                        "user_agent": sanitized_headers.get("user-agent", "unknown"),
                    },
                    client_ip=get_client_ip(request),
                    endpoint=endpoint,
                )
                error_id = getattr(error_context, "error_id", "unknown")
                timestamp = getattr(
                    error_context, "timestamp", datetime.now(UTC).isoformat()
                )
            else:
                error_id = "unknown"
                timestamp = datetime.now(UTC).isoformat()

            status_code, error_message = self._get_error_response(category, severity)

            error_response = {
                "error": error_message,
                "error_id": error_id,
                "timestamp": timestamp,
            }

            if get_config().debug_mode:
                error_response["debug_info"] = {
                    "endpoint": endpoint,
                    "method": request.method,
                    "category": (
                        category.value if hasattr(category, "value") else str(category)
                    ),
                    "severity": (
                        severity.value if hasattr(severity, "value") else str(severity)
                    ),
                }
            else:
                get_module_logger(__name__).error(
                    f"Production error sanitized - Error ID: {error_id}"
                )

            return Response(
                content=json.dumps(error_response),
                status_code=status_code,
                headers={"content-type": "application/json", "X-Error-ID": error_id},
            )

        except Exception as handler_error:
            get_module_logger(__name__).error(
                "Error in error handler (%s)", type(handler_error).__name__
            )
            return Response(
                content=json.dumps(
                    {
                        "error": "Internal server error",
                        "error_id": "system_error",
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                ),
                status_code=500,
                headers={"content-type": "application/json"},
            )

    def _categorize_error(self, error: Exception):
        if not self.ErrorCategory or not self.ErrorSeverity:
            return "SYSTEM", "MEDIUM"

        if isinstance(error, ResponseValidationError):
            return self.ErrorCategory.SYSTEM, self.ErrorSeverity.HIGH

        if isinstance(error, AuthenticationError):
            return self.ErrorCategory.AUTHENTICATION, self.ErrorSeverity.MEDIUM
        if isinstance(error, AuthorizationError):
            return self.ErrorCategory.AUTHORIZATION, self.ErrorSeverity.MEDIUM
        if isinstance(error, ValidationError):
            return self.ErrorCategory.VALIDATION, self.ErrorSeverity.LOW
        if isinstance(error, (RedisError, StorageError)):
            return self.ErrorCategory.DATABASE, self.ErrorSeverity.HIGH
        if isinstance(error, SecurityError):
            return self.ErrorCategory.SECURITY, self.ErrorSeverity.HIGH
        return self.ErrorCategory.SYSTEM, self.ErrorSeverity.MEDIUM

    def _sanitize_headers(self, headers):
        return request_diagnostic_headers(headers)

    def _get_error_response(self, category, severity):
        if not self.ErrorCategory or not self.ErrorSeverity:
            return 500, "Internal server error"

        if severity == self.ErrorSeverity.CRITICAL:
            return 500, "Critical system error occurred"
        if category == self.ErrorCategory.AUTHENTICATION:
            return 401, "Authentication failed"
        if category == self.ErrorCategory.AUTHORIZATION:
            return 403, "Access denied"
        if category == self.ErrorCategory.VALIDATION:
            return 400, "Invalid request"
        return 500, "Internal server error"
