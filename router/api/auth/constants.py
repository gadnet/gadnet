#!/usr/bin/env python3

WEBAUTHN_ONLY_PASSWORD: str = "webauthn_only"

SETUP_PENDING_PASSWORD: str = "setup_pending"

CERTIFICATE_ONLY_PASSWORD: str = "certificate_only"


DEFAULT_ADMIN_FULL_NAME: str = "Administrator"
DEFAULT_ADMIN_EMAIL_TEMPLATE: str = "{username}@gadnet.local"
DEFAULT_ADMIN_ROLES: list[str] = ["admin"]


SESSION_TYPE_WEB: str = "web"
SESSION_TYPE_WEBAUTHN: str = "webauthn"


AUTH_METHOD_PASSWORD: str = "password"


TOKEN_TYPE_ACCESS: str = "access"
TOKEN_TYPE_REFRESH: str = "refresh"


ROLE_ADMIN: str = "admin"

ACCESS_ROLES: tuple[str, ...] = ("user", "admin", "operator", "viewer")

POLICY_ROLE_SLUG_PATTERN: str = r"^[a-z0-9][a-z0-9_-]{1,31}$"
POLICY_ROLES_HARD_CAP: int = 16


KEY_PREFIX_USERS: str = "users:"
KEY_PREFIX_SESSIONS: str = "session:"
KEY_PREFIX_WEBAUTHN_CREDS: str = "user_webauthn_creds:"
KEY_PREFIX_WEBAUTHN_CHALLENGE: str = "webauthn_challenge:"
KEY_PREFIX_AUTH_ATTEMPT: str = "auth_attempt:"
KEY_PREFIX_SETUP_PIN: str = "setup_pin:"
KEY_PREFIX_SETUP_CHALLENGE: str = "setup_challenge:"
KEY_PREFIX_PIN_VALIDATION_SESSION: str = "pin_validation_session:"
KEY_PREFIX_WEBAUTHN_SETUP: str = "webauthn_setup:"
KEY_PREFIX_SETUP_REQUEST: str = "setup_request:"
KEY_PREFIX_ERROR_FREQUENCY: str = "error_frequency:"
KEY_PREFIX_SECURITY_INCIDENT: str = "security_incident:"
KEY_PREFIX_CAPTIVE_PORTAL_PENDING: str = "captive_portal:pending:"


__all__ = [
    "WEBAUTHN_ONLY_PASSWORD",
    "SETUP_PENDING_PASSWORD",
    "CERTIFICATE_ONLY_PASSWORD",
    "DEFAULT_ADMIN_FULL_NAME",
    "DEFAULT_ADMIN_EMAIL_TEMPLATE",
    "DEFAULT_ADMIN_ROLES",
    "SESSION_TYPE_WEB",
    "SESSION_TYPE_WEBAUTHN",
    "AUTH_METHOD_PASSWORD",
    "TOKEN_TYPE_ACCESS",
    "TOKEN_TYPE_REFRESH",
    "ROLE_ADMIN",
    "KEY_PREFIX_USERS",
    "KEY_PREFIX_SESSIONS",
    "KEY_PREFIX_WEBAUTHN_CREDS",
    "KEY_PREFIX_WEBAUTHN_CHALLENGE",
    "KEY_PREFIX_AUTH_ATTEMPT",
    "KEY_PREFIX_SETUP_PIN",
    "KEY_PREFIX_SETUP_CHALLENGE",
    "KEY_PREFIX_PIN_VALIDATION_SESSION",
    "KEY_PREFIX_WEBAUTHN_SETUP",
    "KEY_PREFIX_SETUP_REQUEST",
    "KEY_PREFIX_ERROR_FREQUENCY",
    "KEY_PREFIX_SECURITY_INCIDENT",
    "KEY_PREFIX_CAPTIVE_PORTAL_PENDING",
]


SESSION_SCOPE_CLAIM: str = "session_scope"
HOUSEHOLD_SESSION_SCOPE: str = "household"
