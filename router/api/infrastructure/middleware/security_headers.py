#!/usr/bin/env python3

import os
import re
import secrets

from fastapi import Request, Response
from starlette.datastructures import MutableHeaders

from api.core.config import (
    IS_PRODUCTION,
    IS_WINDOWS,
    _get_system_value,
    router_host_names,
)

from ..logging.logger_factory import get_module_logger

CAPTIVE_PORTAL_DOMAINS = frozenset(
    {
        *(h for h in router_host_names() if h.startswith("setup.")),
        "setup.gadnet.local",
        "captive.apple.com",
        "www.apple.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "www.msftconnecttest.com",
        "www.msftncsi.com",
        "detectportal.firefox.com",
    }
)

CAPTIVE_PORTAL_PATHS = frozenset(
    {
        "/hotspot-detect.html",
        "/generate_204",
        "/gen_204",
        "/ncsi.txt",
        "/connecttest.txt",
        "/success.txt",
        "/redirect",
        "/canonical.html",
        "/captive-portal/",
        "/registration/admin/",
        "/.well-known/captive-portal",
        "/check_network_status.txt",
    }
)

NO_HSTS_ROUTER_HOSTS = frozenset(
    h for h in router_host_names() if not h.startswith("admin.")
)

CROSS_ORIGIN_READABLE_PATHS = frozenset(
    {
        "/admin/manifest.json",
    }
)

_FRAME_SOURCE_RE = re.compile(r"https:|https://[A-Za-z0-9.-]+(?::\d{1,5})?")
_SENSITIVE_RESPONSE_HEADERS = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-Runtime",
    "X-Generator",
)


def _admin_device_recognize_origin() -> str:
    try:
        from api.auth.services.admin_wifi_device import recognize_origin

        return recognize_origin()
    except Exception:  # noqa: BLE001
        return ""


def merge_vary(existing: str | None, tokens: tuple[str, ...]) -> str:
    current = [t.strip() for t in (existing or "").split(",") if t.strip()]
    if "*" in current:
        return "*"
    seen = {t.lower() for t in current}
    for token in tokens:
        if token.lower() not in seen:
            current.append(token)
            seen.add(token.lower())
    return ", ".join(current)


class SecurityHeadersMiddleware:

    def __init__(self):
        self.enabled = os.getenv("ZT_SECURITY_HEADERS", "true").lower() == "true"
        self.report_uri = os.getenv("ZT_CSP_REPORT_URI")
        self.nonce_enabled = os.getenv("ZT_CSP_NONCE", "true").lower() == "true"

        self.csp_directives = self._build_csp_directives()

        self.hsts_max_age = int(os.getenv("ZT_HSTS_MAX_AGE", "31536000"))
        self.hsts_include_subdomains = (
            os.getenv("ZT_HSTS_SUBDOMAINS", "false").lower() == "true"
        )
        self.hsts_preload = os.getenv("ZT_HSTS_PRELOAD", "false").lower() == "true"

        get_module_logger(__name__).info(
            f"Security headers middleware initialized (enabled: {self.enabled})"
        )

    async def __call__(self, request: Request, call_next):
        if not self.enabled:
            return await call_next(request)

        if self.nonce_enabled:
            nonce = secrets.token_urlsafe(16)
            request.state.csp_nonce = nonce
        else:
            nonce = None

        host = request.headers.get("host", "").lower().split(":")[0]
        path = request.url.path.lower()
        is_captive_portal = host in CAPTIVE_PORTAL_DOMAINS or any(
            path.startswith(p) for p in CAPTIVE_PORTAL_PATHS
        )
        request.state.is_captive_portal = is_captive_portal

        response = await call_next(request)

        self._add_security_headers(response, nonce, request)

        return response

    def _build_csp_directives(self) -> dict[str, str]:
        directives = {
            "default-src": "'self'",
            "script-src": (
                "'self' 'unsafe-inline' 'unsafe-eval'"
                if (IS_WINDOWS and not IS_PRODUCTION)
                else "'self'"
            ),
            "style-src": "'self' 'unsafe-inline'",
            "img-src": f"'self' data: {_admin_device_recognize_origin()}".rstrip(),
            "font-src": "'self' data:",
            "connect-src": "'self'",
            "frame-ancestors": "'none'",
            "base-uri": "'self'",
            "form-action": "'self'",
            "frame-src": "'self'",
            "object-src": "'none'",
            "media-src": "'none'",
            "worker-src": "'self'",
            "manifest-src": "'self'",
        }

        if os.getenv("ZT_WEBSOCKET_ENABLED", "false").lower() == "true":
            directives["connect-src"] += " wss: ws:"

        trusted_domains = os.getenv("ZT_CSP_TRUSTED_DOMAINS", "").split(",")
        for domain in trusted_domains:
            domain = domain.strip()
            if domain:
                directives["script-src"] += f" {domain}"
                directives["connect-src"] += f" {domain}"

        if self.report_uri:
            directives["report-uri"] = self.report_uri

        if IS_PRODUCTION:
            directives["upgrade-insecure-requests"] = ""
            directives["block-all-mixed-content"] = ""

        return directives

    def _add_security_headers(
        self,
        response: Response,
        nonce: str | None = None,
        request: Request | None = None,
    ) -> None:
        try:
            headers = response.headers
            csp_state = request.state if request else None
            is_captive = getattr(csp_state, "is_captive_portal", False)
            csp = self._build_csp_header(
                nonce,
                is_captive,
                getattr(csp_state, "csp_connect_extra", None),
                getattr(csp_state, "csp_frame_extra", None),
            )
            headers["Content-Security-Policy"] = csp
            if not IS_PRODUCTION:
                headers["Content-Security-Policy-Report-Only"] = csp

            self._apply_hsts(headers, request, is_captive)
            if is_captive:
                self._apply_captive_portal_hint(headers)

            req_path = request.url.path if request is not None else ""
            self._apply_common_headers(
                headers, req_path, request is not None, is_captive
            )
            permissions_state = request.state if request is not None else None
            headers["Permissions-Policy"] = self._build_permissions_policy(
                allow_camera=bool(
                    getattr(permissions_state, "allow_camera_self", False)
                ),
                allow_microphone=bool(
                    getattr(permissions_state, "allow_microphone_self", False)
                ),
            )
            self._apply_cross_origin_headers(headers, req_path, is_captive)
        except Exception as exc:
            get_module_logger(__name__).error(f"Error adding security headers: {exc}")

    def _apply_hsts(
        self, headers: MutableHeaders, request: Request | None, is_captive: bool
    ) -> None:
        is_https = request is not None and request.url.scheme == "https"
        if is_https and request is not None:
            forwarded = request.headers.get("X-Forwarded-Proto")
            if forwarded and forwarded.lower() != "https":
                is_https = False
                get_module_logger(__name__).warning(
                    "RFC-A-08: scheme=https but X-Forwarded-Proto=%s — "
                    "HSTS suppressed; pin uvicorn --forwarded-allow-ips to "
                    "the trusted proxy address only.",
                    forwarded,
                )

        if is_captive or not is_https or request is None:
            if "Strict-Transport-Security" in headers:
                del headers["Strict-Transport-Security"]
            return

        host = request.headers.get("host", "").lower().split(":", 1)[0]
        if host in NO_HSTS_ROUTER_HOSTS:
            headers["Strict-Transport-Security"] = "max-age=0"
            return

        value = f"max-age={self.hsts_max_age}"
        if self.hsts_include_subdomains:
            value += "; includeSubDomains"
        if self.hsts_preload:
            value += "; preload"
        headers["Strict-Transport-Security"] = value

    @staticmethod
    def _apply_captive_portal_hint(headers: MutableHeaders) -> None:
        hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        hostname = hostname.split(":", 1)[0] or "gadnet"
        port = _get_system_value("GADNET_PORT", "8443")
        headers["Captive-Portal"] = (
            f"https://setup.{hostname}:{port}/.well-known/captive-portal"
        )

    @staticmethod
    def _apply_common_headers(
        headers: MutableHeaders, req_path: str, has_request: bool, is_captive: bool
    ) -> None:
        headers["X-Frame-Options"] = "DENY"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-XSS-Protection"] = "0"
        if headers.get("Referrer-Policy") != "no-referrer":
            headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        if not is_captive:
            headers["Accept-CH"] = "Sec-CH-UA-Platform-Version"

        headers["Vary"] = merge_vary(
            headers.get("Vary"), ("Accept", "Accept-Encoding", "Origin")
        )
        if (
            not is_captive
            and has_request
            and not req_path.startswith("/static/")
            and headers.get("content-type", "").startswith("application/json")
        ):
            headers.setdefault("Cache-Control", "no-store")

    @staticmethod
    def _apply_cross_origin_headers(
        headers: MutableHeaders, req_path: str, is_captive: bool
    ) -> None:
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Embedder-Policy"] = "credentialless"
        if is_captive or req_path in CROSS_ORIGIN_READABLE_PATHS:
            headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        else:
            headers["Cross-Origin-Resource-Policy"] = "same-origin"

        headers["X-DNS-Prefetch-Control"] = "off"
        headers["X-Download-Options"] = "noopen"
        headers["X-Permitted-Cross-Domain-Policies"] = "none"
        for header in _SENSITIVE_RESPONSE_HEADERS:
            if header in headers:
                del headers[header]
        headers["X-Security-Policy"] = "gadnet.pl-zero-trust"

    def _build_csp_header(
        self,
        nonce: str | None = None,
        is_captive_portal: bool = False,
        connect_extra: str | None = None,
        frame_extra: str | None = None,
    ) -> str:
        directives = self.csp_directives.copy()

        if is_captive_portal:
            directives.pop("upgrade-insecure-requests", None)
            directives.pop("block-all-mixed-content", None)
            directives["connect-src"] = "'self' http: https:"

        if connect_extra and not is_captive_portal:
            existing = directives.get("connect-src", "'self'")
            if connect_extra not in existing.split():
                directives["connect-src"] = f"{existing} {connect_extra}"

        if frame_extra:
            existing = directives.get("frame-src", "'self'").split()
            for source in str(frame_extra).split():
                if source in existing or not _FRAME_SOURCE_RE.fullmatch(source):
                    continue
                existing.append(source)
            directives["frame-src"] = " ".join(existing)

        if nonce and self.nonce_enabled:
            if "script-src" in directives:
                directives["script-src"] += f" 'nonce-{nonce}'"

        csp_parts = []
        for directive, value in directives.items():
            if value:
                csp_parts.append(f"{directive} {value}")
            else:
                csp_parts.append(directive)

        return "; ".join(csp_parts)

    def _build_permissions_policy(
        self, allow_camera: bool = False, *, allow_microphone: bool = False
    ) -> str:
        policies = {
            "accelerometer": "()",
            "autoplay": "(self)",
            "camera": "(self)" if allow_camera else "()",
            "display-capture": "()",
            "encrypted-media": "()",
            "fullscreen": "(self)",
            "geolocation": "()",
            "gyroscope": "()",
            "magnetometer": "()",
            "microphone": "(self)" if allow_microphone else "()",
            "midi": "()",
            "payment": "()",
            "picture-in-picture": "()",
            "publickey-credentials-create": "(self)",
            "publickey-credentials-get": "(self)",
            "screen-wake-lock": "()",
            "sync-xhr": "()",
            "usb": "()",
            "web-share": "()",
            "xr-spatial-tracking": "()",
        }

        return ", ".join([f"{key}={value}" for key, value in policies.items()])


security_headers_middleware = SecurityHeadersMiddleware()
