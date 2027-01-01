#!/usr/bin/env python3

from .models import (
    AuthAttempt,
    AuthorizationToken,
    AuthRequest,
    Device,
    DevicePolicy,
    DeviceSession,
    MobileDevice,
    QRSetupRequest,
    Session,
    TokenResponse,
    User,
    UserInfo,
    WebAuthnCredential,
)

_LAZY_IMPORTS = {
    "token_manager": (".tokens", "token_manager"),
    "user_authenticator": (".user_authenticator", "user_authenticator"),
    "audit_logger": ("..infrastructure.logging.security", "security_logger"),
    "get_current_user": (".dependencies", "get_current_user"),
    "get_current_user_from_request": (".dependencies", "get_current_user_from_request"),
    "get_current_user_with_cookie_support": (
        ".dependencies",
        "get_current_user_with_cookie_support",
    ),
    "require_admin": (".dependencies", "require_admin"),
    "require_roles": (".dependencies", "require_roles"),
    "validate_device_access": (".dependencies", "validate_device_access"),
    "rate_limit_dependency": (".dependencies", "rate_limit_dependency"),
    "require_api_key": (".dependencies", "require_api_key"),
    "create_permission_checker": (".dependencies", "create_permission_checker"),
    "WebAuthnManager": (".webauthn", "WebAuthnManager"),
    "WebAuthnRegistrationResponse": (".webauthn", "WebAuthnRegistrationResponse"),
    "WebAuthnAuthenticationResponse": (".webauthn", "WebAuthnAuthenticationResponse"),
    "webauthn_manager": (".webauthn", "webauthn_manager"),
    "AuthenticationMiddleware": (".middleware", "AuthenticationMiddleware"),
    "RateLimitMiddleware": (".middleware", "RateLimitMiddleware"),
    "AuditLogMiddleware": (".middleware", "AuditLogMiddleware"),
    "auth_middleware": (".middleware", "auth_middleware"),
    "rate_limit_middleware": (".middleware", "rate_limit_middleware"),
    "audit_log_middleware": (".middleware", "audit_log_middleware"),
    "limiter": (".middleware", "limiter"),
    "security_headers_middleware": (
        "..infrastructure.middleware.security_headers",
        "security_headers_middleware",
    ),
    "TokenMonitor": (".tokens", "TokenMonitor"),
    "token_monitor": (".tokens", "token_monitor"),
    "CredentialManager": (".credentials", "CredentialManager"),
    "credential_manager": (".credentials", "credential_manager"),
    "RecoveryManager": (".recovery", "RecoveryManager"),
    "recovery_manager": (".recovery", "recovery_manager"),
}


def __getattr__(name):
    if name in _LAZY_IMPORTS:
        module_path, attr_name = _LAZY_IMPORTS[name]
        import importlib

        module = importlib.import_module(module_path, __package__)
        value = getattr(module, attr_name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "User",
    "AuthRequest",
    "UserInfo",
    "TokenResponse",
    "Device",
    "MobileDevice",
    "Session",
    "DeviceSession",
    "AuthorizationToken",
    "DevicePolicy",
    "WebAuthnCredential",
    "AuthAttempt",
    "QRSetupRequest",
    "token_manager",
    "user_authenticator",
    "audit_logger",
    "get_current_user",
    "get_current_user_from_request",
    "get_current_user_with_cookie_support",
    "require_admin",
    "require_roles",
    "validate_device_access",
    "rate_limit_dependency",
    "require_api_key",
    "create_permission_checker",
    "WebAuthnManager",
    "WebAuthnRegistrationResponse",
    "WebAuthnAuthenticationResponse",
    "webauthn_manager",
    "AuthenticationMiddleware",
    "RateLimitMiddleware",
    "AuditLogMiddleware",
    "auth_middleware",
    "rate_limit_middleware",
    "audit_log_middleware",
    "limiter",
    "security_headers_middleware",
    "TokenMonitor",
    "token_monitor",
    "CredentialManager",
    "credential_manager",
    "RecoveryManager",
    "recovery_manager",
]
