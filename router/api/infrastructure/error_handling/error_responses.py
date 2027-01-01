#!/usr/bin/env python3

import secrets
from datetime import UTC, datetime
from typing import Any

from fastapi import Request, status
from fastapi.responses import JSONResponse

from ...core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    DeviceError,
    NetworkError,
    SessionCreationError,
    StorageError,
    ValidationError,
)
from ...core.responses import ErrorCodes
from ...infrastructure.logging.http_diagnostics import (
    error_diagnostic_frames,
    request_diagnostic_route,
)
from ...infrastructure.logging.logger_factory import get_module_logger
from ..http.client_ip import get_client_ip


class StandardErrorResponse:

    @staticmethod
    def create_error_response(
        error_code: str,
        message: str,
        status_code: int = 500,
        details: dict[str, Any] | None = None,
        request: Request | None = None,
        *,
        exception: Exception | None = None,
    ) -> JSONResponse:
        error_id = secrets.token_hex(8)
        timestamp = datetime.now(UTC).isoformat()

        log_details: dict[str, Any] = {
            "error_id": error_id,
            "error_code": error_code,
            "status_code": status_code,
        }

        if request:
            log_details.update(
                {
                    "method": request.method,
                    "route": request_diagnostic_route(request),
                    "client_ip": get_client_ip(request),
                }
            )

        if exception is not None:
            log_details["exception_type"] = type(exception).__name__
            log_details["frames"] = error_diagnostic_frames(exception)

        get_module_logger(__name__).error("Error response generated: %s", log_details)

        response_body = {
            "error": {
                "code": error_code,
                "message": message,
                "error_id": error_id,
                "timestamp": timestamp,
            }
        }

        if (
            details and status_code != 500
        ):
            response_body["error"]["details"] = details

        return JSONResponse(
            content=response_body,
            status_code=status_code,
            headers={"X-Error-ID": error_id, "X-Error-Code": error_code},
        )

    @staticmethod
    def handle_authentication_error(
        exc: AuthenticationError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.AUTH_INVALID_CREDENTIALS,
            message="Authentication failed",
            status_code=status.HTTP_401_UNAUTHORIZED,
            details={"type": "authentication_error"},
            request=request,
        )

    @staticmethod
    def handle_authorization_error(
        exc: AuthorizationError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.AUTH_INSUFFICIENT_PERMISSIONS,
            message="Access denied",
            status_code=status.HTTP_403_FORBIDDEN,
            details={"type": "authorization_error"},
            request=request,
        )

    @staticmethod
    def handle_validation_error(
        exc: ValidationError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.VALIDATION_INVALID_INPUT,
            message="Invalid input data",
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            details={"type": "validation_error", "validation_details": exc.details},
            request=request,
        )

    @staticmethod
    def handle_device_error(
        exc: DeviceError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.DEVICE_NOT_FOUND,
            message="Device operation failed",
            status_code=status.HTTP_400_BAD_REQUEST,
            details={"type": "device_error"},
            request=request,
        )

    @staticmethod
    def handle_network_error(
        exc: NetworkError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.NETWORK_FIREWALL_ERROR,
            message="Network operation failed",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            details={"type": "network_error"},
            request=request,
        )

    @staticmethod
    def handle_storage_error(
        exc: StorageError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.SERVER_DATABASE_ERROR,
            message="Data operation failed",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            details={"type": "storage_error"},
            request=request,
        )

    @staticmethod
    def handle_session_creation_error(
        exc: SessionCreationError, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.SESSION_CREATION_FAILED,
            message="Session creation failed",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            details={"type": "session_error"},
            request=request,
        )

    @staticmethod
    def handle_rate_limit_error(
        retry_after: int = 60, request: Request | None = None
    ) -> JSONResponse:
        response = StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.AUTH_RATE_LIMITED,
            message="Too many requests",
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            details={"retry_after": retry_after},
            request=request,
        )

        response.headers["Retry-After"] = str(retry_after)
        return response

    @staticmethod
    def handle_internal_error(
        exc: Exception, request: Request | None = None
    ) -> JSONResponse:
        return StandardErrorResponse.create_error_response(
            error_code=ErrorCodes.SERVER_INTERNAL_ERROR,
            message="An unexpected error occurred",
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            request=request,
            exception=exc,
        )


def create_error_response(
    error_code: str,
    message: str,
    status_code: int = 500,
    details: dict[str, Any] | None = None,
    request: Request | None = None,
) -> JSONResponse:
    return StandardErrorResponse.create_error_response(
        error_code, message, status_code, details, request
    )


def handle_authentication_error(
    exc: AuthenticationError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_authentication_error(exc, request)


def handle_authorization_error(
    exc: AuthorizationError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_authorization_error(exc, request)


def handle_validation_error(
    exc: ValidationError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_validation_error(exc, request)


def handle_device_error(
    exc: DeviceError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_device_error(exc, request)


def handle_network_error(
    exc: NetworkError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_network_error(exc, request)


def handle_storage_error(
    exc: StorageError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_storage_error(exc, request)


def handle_rate_limit_error(
    retry_after: int = 60, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_rate_limit_error(retry_after, request)


def handle_session_creation_error(
    exc: SessionCreationError, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_session_creation_error(exc, request)


def handle_internal_error(
    exc: Exception, request: Request | None = None
) -> JSONResponse:
    return StandardErrorResponse.handle_internal_error(exc, request)


class APIResponseHelper:

    @staticmethod
    def success(
        message: str = "Operation successful", data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        response = {"success": True, "message": message}
        if data:
            response.update(data)
        return response

    @staticmethod
    def error(
        message: str, status_code: int = 400, retry_after: int | None = None
    ) -> JSONResponse:
        content = {"success": False, "message": message}
        if retry_after is not None:
            content["retry_after"] = retry_after
        return JSONResponse(status_code=status_code, content=content)

    @staticmethod
    def validation_error(message: str = "Invalid input") -> JSONResponse:
        return APIResponseHelper.error(message, status_code=400)

    @staticmethod
    def rate_limit_error(
        message: str = "Too many requests", retry_after: int = 60
    ) -> JSONResponse:
        response = APIResponseHelper.error(
            message, status_code=429, retry_after=retry_after
        )
        response.headers["Retry-After"] = str(retry_after)
        return response

    @staticmethod
    def internal_error(message: str = "An error occurred") -> JSONResponse:
        return APIResponseHelper.error(message, status_code=500)

    @staticmethod
    def not_found(message: str = "Resource not found") -> JSONResponse:
        return APIResponseHelper.error(message, status_code=404)

    @staticmethod
    def unauthorized(message: str = "Authentication required") -> JSONResponse:
        return APIResponseHelper.error(message, status_code=401)

    @staticmethod
    def forbidden(message: str = "Access denied") -> JSONResponse:
        return APIResponseHelper.error(message, status_code=403)
