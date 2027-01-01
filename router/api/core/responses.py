#!/usr/bin/env python3

from typing import Any, Generic, Literal, TypeVar

from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

T = TypeVar("T")


class ErrorCodes:

    AUTH_INVALID_CREDENTIALS = "AUTH_INVALID_CREDENTIALS"
    AUTH_TOKEN_EXPIRED = "AUTH_TOKEN_EXPIRED"
    AUTH_TOKEN_INVALID = "AUTH_TOKEN_INVALID"
    AUTH_CERTIFICATE_INVALID = "AUTH_CERTIFICATE_INVALID"
    AUTH_CERTIFICATE_EXPIRED = "AUTH_CERTIFICATE_EXPIRED"
    AUTH_CERTIFICATE_REVOKED = "AUTH_CERTIFICATE_REVOKED"
    AUTH_2FA_REQUIRED = "AUTH_2FA_REQUIRED"
    AUTH_2FA_INVALID = "AUTH_2FA_INVALID"
    AUTH_SESSION_EXPIRED = "AUTH_SESSION_EXPIRED"
    AUTH_INSUFFICIENT_PERMISSIONS = "AUTH_INSUFFICIENT_PERMISSIONS"
    AUTH_RATE_LIMITED = "AUTH_RATE_LIMITED"
    AUTH_DEVICE_NOT_BOUND = "AUTH_DEVICE_NOT_BOUND"

    VALIDATION_INVALID_INPUT = "VALIDATION_INVALID_INPUT"
    VALIDATION_MISSING_FIELD = "VALIDATION_MISSING_FIELD"
    VALIDATION_INVALID_MAC = "VALIDATION_INVALID_MAC"
    VALIDATION_INVALID_FORMAT = "VALIDATION_INVALID_FORMAT"

    RESOURCE_NOT_FOUND = "RESOURCE_NOT_FOUND"
    RESOURCE_ALREADY_EXISTS = "RESOURCE_ALREADY_EXISTS"
    RESOURCE_CONFLICT = "RESOURCE_CONFLICT"
    RESOURCE_ACCESS_DENIED = "RESOURCE_ACCESS_DENIED"

    DEVICE_NOT_FOUND = "DEVICE_NOT_FOUND"
    DEVICE_NOT_AUTHORIZED = "DEVICE_NOT_AUTHORIZED"
    DEVICE_ALREADY_AUTHORIZED = "DEVICE_ALREADY_AUTHORIZED"
    DEVICE_ISOLATED = "DEVICE_ISOLATED"
    DEVICE_OWNERSHIP_DENIED = "DEVICE_OWNERSHIP_DENIED"

    NETWORK_ZONE_NOT_FOUND = "NETWORK_ZONE_NOT_FOUND"
    NETWORK_ZONE_INVALID = "NETWORK_ZONE_INVALID"
    NETWORK_FIREWALL_ERROR = "NETWORK_FIREWALL_ERROR"

    SERVER_INTERNAL_ERROR = "SERVER_INTERNAL_ERROR"
    SERVER_SERVICE_UNAVAILABLE = "SERVER_SERVICE_UNAVAILABLE"
    SERVER_DATABASE_ERROR = "SERVER_DATABASE_ERROR"
    SERVER_TIMEOUT = "SERVER_TIMEOUT"

    CERT_INVALID = "CERT_INVALID"
    CERT_EXPIRED = "CERT_EXPIRED"
    CERT_REVOKED = "CERT_REVOKED"
    CERT_NOT_FOUND = "CERT_NOT_FOUND"
    CERT_VERIFICATION_FAILED = "CERT_VERIFICATION_FAILED"

    SETUP_INVALID_PIN = "SETUP_INVALID_PIN"
    SETUP_EXPIRED = "SETUP_EXPIRED"
    SETUP_ALREADY_COMPLETE = "SETUP_ALREADY_COMPLETE"
    SETUP_INVALID_STATE = "SETUP_INVALID_STATE"

    DNS_CATEGORY_NOT_FOUND = "DNS_CATEGORY_NOT_FOUND"
    DNS_FILTER_ERROR = "DNS_FILTER_ERROR"
    DNS_BLOCKLIST_ERROR = "DNS_BLOCKLIST_ERROR"
    DNS_QUERY_FAILED = "DNS_QUERY_FAILED"

    WEBAUTHN_CHALLENGE_EXPIRED = "WEBAUTHN_CHALLENGE_EXPIRED"
    WEBAUTHN_CHALLENGE_INVALID = "WEBAUTHN_CHALLENGE_INVALID"
    WEBAUTHN_CREDENTIAL_NOT_FOUND = "WEBAUTHN_CREDENTIAL_NOT_FOUND"
    WEBAUTHN_VERIFICATION_FAILED = "WEBAUTHN_VERIFICATION_FAILED"
    WEBAUTHN_REGISTRATION_FAILED = "WEBAUTHN_REGISTRATION_FAILED"

    QR_GENERATION_FAILED = "QR_GENERATION_FAILED"
    QR_VALIDATION_FAILED = "QR_VALIDATION_FAILED"

    SESSION_CREATION_FAILED = "SESSION_CREATION_FAILED"
    SESSION_VALIDATION_FAILED = "SESSION_VALIDATION_FAILED"
    SESSION_EXPIRED = "SESSION_EXPIRED"

    BRUTE_FORCE_DETECTED = "BRUTE_FORCE_DETECTED"
    SUSPICIOUS_ACTIVITY = "SUSPICIOUS_ACTIVITY"

    BACKUP_FAILED = "BACKUP_FAILED"
    DATA_CORRUPTION = "DATA_CORRUPTION"


class APIResponse(BaseModel, Generic[T]):

    success: bool = True
    data: T | None = None
    message: str | None = None

    @classmethod
    def ok(cls, data: Any | None = None, message: str | None = None) -> "APIResponse":
        return cls(success=True, data=data, message=message)

    @classmethod
    def failure(cls, message: str, data: Any | None = None) -> "APIResponse":
        return cls(success=False, data=data, message=message)


class APIErrorResponse(BaseModel):

    success: Literal[False] = False
    error: str
    error_code: str
    details: dict[str, Any] | None = None
    retry_after: int | None = Field(
        default=None, description="Seconds to wait before retrying (for rate limiting)"
    )


class PaginatedResponse(BaseModel, Generic[T]):

    success: bool = True
    items: list[T]
    count: int = Field(description="Number of items in current page")
    total: int = Field(description="Total number of items available")
    offset: int = Field(default=0, description="Number of items skipped")
    limit: int = Field(description="Maximum items per page")
    has_more: bool = Field(default=False, description="Whether more items exist")

    @classmethod
    def create(
        cls, items: list[Any], total: int, offset: int = 0, limit: int = 100
    ) -> "PaginatedResponse":
        return cls(
            items=items,
            count=len(items),
            total=total,
            offset=offset,
            limit=limit,
            has_more=offset + len(items) < total,
        )


def success_response(
    data: Any | None = None, message: str | None = None, status_code: int = 200
) -> JSONResponse:
    content = {"success": True}
    if data is not None:
        content["data"] = data
    if message:
        content["message"] = message
    return JSONResponse(status_code=status_code, content=content)


def error_response(
    error: str,
    error_code: str,
    status_code: int = 400,
    details: dict[str, Any] | None = None,
    retry_after: int | None = None,
) -> JSONResponse:
    content = {"success": False, "error": error, "error_code": error_code}
    if details:
        content["details"] = details
    if retry_after:
        content["retry_after"] = retry_after

    headers = {}
    if retry_after:
        headers["Retry-After"] = str(retry_after)

    return JSONResponse(
        status_code=status_code, content=content, headers=headers or None
    )


def not_found_response(resource: str, identifier: str | None = None) -> JSONResponse:
    message = f"{resource} not found"
    if identifier:
        message = f"{resource} '{identifier}' not found"
    return error_response(
        error=message, error_code=ErrorCodes.RESOURCE_NOT_FOUND, status_code=404
    )


def unauthorized_response(
    message: str = "Authentication required",
    error_code: str = ErrorCodes.AUTH_INVALID_CREDENTIALS,
) -> JSONResponse:
    return error_response(error=message, error_code=error_code, status_code=401)


def forbidden_response(
    message: str = "Access denied",
    error_code: str = ErrorCodes.AUTH_INSUFFICIENT_PERMISSIONS,
) -> JSONResponse:
    return error_response(error=message, error_code=error_code, status_code=403)


def rate_limit_response(
    message: str = "Rate limit exceeded", retry_after: int = 60
) -> JSONResponse:
    return error_response(
        error=message,
        error_code=ErrorCodes.AUTH_RATE_LIMITED,
        status_code=429,
        retry_after=retry_after,
    )


def service_unavailable_response(
    message: str = "Service temporarily unavailable", retry_after: int = 5
) -> JSONResponse:
    return error_response(
        error=message,
        error_code=ErrorCodes.SERVER_SERVICE_UNAVAILABLE,
        status_code=503,
        retry_after=retry_after,
    )


def validation_error_response(
    message: str, details: dict[str, Any] | None = None
) -> JSONResponse:
    return error_response(
        error=message,
        error_code=ErrorCodes.VALIDATION_INVALID_INPUT,
        status_code=422,
        details=details,
    )


def internal_error_response(
    message: str = "An internal error occurred",
) -> JSONResponse:
    return error_response(
        error=message, error_code=ErrorCodes.SERVER_INTERNAL_ERROR, status_code=500
    )


__all__ = [
    "ErrorCodes",
    "APIResponse",
    "APIErrorResponse",
    "PaginatedResponse",
    "success_response",
    "error_response",
    "not_found_response",
    "unauthorized_response",
    "forbidden_response",
    "rate_limit_response",
    "service_unavailable_response",
    "validation_error_response",
    "internal_error_response",
]
