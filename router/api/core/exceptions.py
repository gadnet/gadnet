#!/usr/bin/env python3

import uuid
from typing import Any

from fastapi import HTTPException, status


def _generate_error_id() -> str:
    return str(uuid.uuid4())[:8].upper()


try:
    from ..infrastructure.logging.logger_factory import get_logger

    logger = get_logger(__name__)
except ImportError:
    import logging

    logger = logging.getLogger(__name__)


class ZeroTrustException(Exception):

    def __init__(
        self,
        message: str,
        details: dict[str, Any] | None = None,
        error_code: str | None = None,
        log_details: bool = True,
    ):
        self.message = message
        self.details = details or {}
        self.error_code = error_code or "GAD-0000"

        self.error_id = _generate_error_id()

        self.error_reference = f"{self.error_code}-{self.error_id}"

        if log_details:
            logger.error(
                "Error %s (%s)",
                self.error_reference,
                type(self).__name__,
                extra={
                    "error_id": self.error_id,
                    "error_code": self.error_code,
                    "error_reference": self.error_reference,
                    "exception_type": self.__class__.__name__,
                },
            )

        super().__init__(f"{message} [Error ID: {self.error_reference}]")


class AuthenticationError(ZeroTrustException):
    pass


class AuthorizationError(ZeroTrustException):
    pass


class DeviceError(ZeroTrustException):
    pass


class NetworkError(ZeroTrustException):
    pass


class StorageError(ZeroTrustException):
    pass


class NotFoundError(ZeroTrustException):
    pass


class ValidationError(ZeroTrustException):
    pass


class ConfigurationError(ZeroTrustException):
    pass


class SecurityError(ZeroTrustException):
    pass


class SystemOperationError(ZeroTrustException):
    pass


class RateLimitError(ZeroTrustException):
    pass


class WebAuthnError(ZeroTrustException):
    pass


class QRCodeError(ZeroTrustException):
    pass


class SessionCreationError(ZeroTrustException):
    pass


class _HTTPErrorWithTracking(HTTPException):

    _default_detail: str = "An error occurred"
    _error_prefix: str = "GAD-000"
    _status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR

    def __init__(
        self,
        detail: str | None = None,
        error_reference: str | None = None,
        headers: dict[str, Any] | None = None,
    ):
        if not error_reference:
            error_reference = f"{self._error_prefix}-{_generate_error_id()}"

        detail_dict = {
            "message": detail or self._default_detail,
            "error_reference": error_reference,
        }

        super().__init__(
            status_code=self._status_code, detail=detail_dict, headers=headers
        )


class HTTPAuthenticationError(_HTTPErrorWithTracking):

    _default_detail = "Authentication failed"
    _error_prefix = "AUTH-001"
    _status_code = status.HTTP_401_UNAUTHORIZED

    def __init__(
        self,
        detail: str = "Authentication failed",
        headers: dict[str, Any] | None = None,
        error_reference: str | None = None,
    ):
        super().__init__(
            detail=detail,
            error_reference=error_reference,
            headers=headers or {"WWW-Authenticate": "Bearer"},
        )


class HTTPAuthorizationError(_HTTPErrorWithTracking):

    _default_detail = "Access forbidden"
    _error_prefix = "AUTHZ-001"
    _status_code = status.HTTP_403_FORBIDDEN


class HTTPBadRequestError(_HTTPErrorWithTracking):

    _default_detail = "Bad request"
    _error_prefix = "GAD-400"
    _status_code = status.HTTP_400_BAD_REQUEST


class HTTPValidationError(_HTTPErrorWithTracking):

    _default_detail = "Validation failed"
    _error_prefix = "VAL-001"
    _status_code = status.HTTP_422_UNPROCESSABLE_CONTENT


class HTTPNotFoundError(_HTTPErrorWithTracking):

    _default_detail = "Resource not found"
    _error_prefix = "GAD-404"
    _status_code = status.HTTP_404_NOT_FOUND


class HTTPConflictError(_HTTPErrorWithTracking):

    _default_detail = "Resource conflict"
    _error_prefix = "GAD-409"
    _status_code = status.HTTP_409_CONFLICT


class HTTPGoneError(_HTTPErrorWithTracking):

    _default_detail = "Resource no longer available"
    _error_prefix = "GAD-410"
    _status_code = status.HTTP_410_GONE


class HTTPRateLimitError(_HTTPErrorWithTracking):

    _default_detail = "Rate limit exceeded"
    _error_prefix = "RATE-001"
    _status_code = status.HTTP_429_TOO_MANY_REQUESTS


class HTTPInternalError(_HTTPErrorWithTracking):

    _default_detail = "Internal server error"
    _error_prefix = "SYS-001"
    _status_code = status.HTTP_500_INTERNAL_SERVER_ERROR


class HTTPBadGatewayError(_HTTPErrorWithTracking):

    _default_detail = "Upstream service unavailable"
    _error_prefix = "GAD-502"
    _status_code = status.HTTP_502_BAD_GATEWAY


class HTTPServiceUnavailableError(_HTTPErrorWithTracking):

    _default_detail = "Service temporarily unavailable"
    _error_prefix = "GAD-503"
    _status_code = status.HTTP_503_SERVICE_UNAVAILABLE


def create_http_exception(
    error: ZeroTrustException,
    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR,
    headers: dict[str, Any] | None = None,
) -> HTTPException:
    from .config import get_config

    is_debug = get_config().debug_mode

    detail = {
        "message": error.message,
        "error_reference": error.error_reference,
        "error_code": error.error_code,
        "details": error.details if is_debug and hasattr(error, "details") else {},
    }

    return HTTPException(status_code=status_code, detail=detail, headers=headers)
