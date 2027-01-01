#!/usr/bin/env python3

from __future__ import annotations

EXCLUDED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/health",
        "/metrics",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/admin/sw.js",
        "/admin/manifest.json",
        "/auth/logout",
        "/auth/webauthn/authenticate/begin",
        "/auth/webauthn/authenticate/complete",
        "/admin/api/rum",
        "/api/v1/push/receipt",
        "/api/v1/push/rekey",
    }
)

EXCLUDED_PREFIXES: tuple[str, ...] = (
    "/static/",
    "/admin/static/",
    "/health",
    "/_health",
    "/pki/",
    "/internal/",
    "/browser/pair/redeem",
    "/browser/token",
    "/browser/notifications/ack",
    "/browser/rekey",
    "/browser/posture",
    "/browser/cert",
    "/browser/vault/unlock",
    "/browser/unlock-requests",
    "/browser/usage",
    "/browser/call-state",
)

ORIGIN_ONLY_PATHS: frozenset[str] = frozenset(
    {
        "/auth/refresh",
        "/auth/cert-session",
        "/admin/api/validate-setup-pin",
        "/admin/api/generate-setup-qr",
        "/admin/api/generate-setup-qr-initial",
        "/admin/api/setup/manual-token",
        "/admin/api/setup/manual-token-initial",
        "/registration/admin/validate-pin",
        "/registration/admin/webauthn/begin",
        "/registration/admin/webauthn/complete",
        "/admin/emergency-recovery",
    }
)

ORIGIN_ONLY_PREFIXES: tuple[str, ...] = (
    "/admin/api/generate-setup-qr",
    "/admin/api/setup/",
    "/registration/admin/",
    "/registration/certificate/",
    "/auth/enrol/",
    "/browser/pair/",
)

_SETUP_PREFIXES: tuple[str, ...] = ("/registration/admin/",)
_AUTH_PREFIX = "/auth/"
_INTERNAL_PREFIX = "/internal/"


def matches_path_prefix(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(
        path == prefix.rstrip("/") or path.startswith(prefix.rstrip("/") + "/")
        for prefix in prefixes
    )


def is_csrf_exempt(path: str, method: str) -> bool:
    if method.upper() not in ("POST", "PUT", "DELETE", "PATCH"):
        return True
    if path in EXCLUDED_EXACT_PATHS:
        return True
    if matches_path_prefix(path, EXCLUDED_PREFIXES):
        return True
    if path in ORIGIN_ONLY_PATHS:
        return True
    if matches_path_prefix(path, ORIGIN_ONLY_PREFIXES):
        return True
    if path.startswith(_AUTH_PREFIX):
        return True
    if path.startswith(_INTERNAL_PREFIX):
        return True
    if any(path.startswith(p) for p in _SETUP_PREFIXES):
        return True
    return False
