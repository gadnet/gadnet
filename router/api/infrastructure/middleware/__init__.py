#!/usr/bin/env python3

from .access_log import AccessLogMiddleware
from .admin_cert import AdminCertificateMiddleware
from .body_size import BodySizeLimitMiddleware, check_body_size, get_body_size_limit
from .correlation import CorrelationIdMiddleware, get_correlation_id
from .domain_routing import DomainRoutingMiddleware
from .error import ErrorHandlingMiddleware
from .integrity_prefetch import IntegrityPrefetchMiddleware
from .metrics_timing import MetricsTimingMiddleware
from .replay_protection import ReplayProtectionMiddleware
from .security import SecurityMiddleware
from .security_headers import SecurityHeadersMiddleware
from .tls_handshake_telemetry import TLSHandshakeTelemetryMiddleware

_lazy_imports = {
    "CSRFProtectionMiddleware": "csrf",
    "CSRFProtector": "csrf",
    "CSRFTokenManager": "csrf",
    "require_csrf": "csrf",
    "optional_csrf": "csrf",
    "RateLimitStatus": "rate_limiting",
    "UnifiedRateLimiter": "rate_limiting",
    "unified_rate_limiter": "rate_limiting",
    "check_ip_rate_limit": "rate_limiting",
    "check_auth_rate_limit": "rate_limiting",
}


def __getattr__(name):
    if name in _lazy_imports:
        module_name = _lazy_imports[name]
        if module_name == "csrf":
            from .csrf import (
                CSRFProtectionMiddleware,
                CSRFProtector,
                CSRFTokenManager,
                optional_csrf,
                require_csrf,
            )

            attrs = {
                "CSRFProtectionMiddleware": CSRFProtectionMiddleware,
                "CSRFProtector": CSRFProtector,
                "CSRFTokenManager": CSRFTokenManager,
                "require_csrf": require_csrf,
                "optional_csrf": optional_csrf,
            }
            return attrs.get(name)
        if module_name == "rate_limiting":
            from .rate_limiting import (
                RateLimitStatus,
                UnifiedRateLimiter,
                check_auth_rate_limit,
                check_ip_rate_limit,
                unified_rate_limiter,
            )

            attrs = {
                "RateLimitStatus": RateLimitStatus,
                "UnifiedRateLimiter": UnifiedRateLimiter,
                "unified_rate_limiter": unified_rate_limiter,
                "check_ip_rate_limit": check_ip_rate_limit,
                "check_auth_rate_limit": check_auth_rate_limit,
            }
            return attrs.get(name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


MIDDLEWARE_ORDER = [
    ("01_body_size", "BodySizeLimitMiddleware"),
    ("02_security_headers", "SecurityHeadersMiddleware"),
    ("03_security", "SecurityMiddleware"),
    ("04_correlation", "CorrelationIdMiddleware"),
    ("05_csrf", "CSRFProtectionMiddleware"),
    ("06_replay_protection", "ReplayProtectionMiddleware"),
    ("07_domain_routing", "DomainRoutingMiddleware"),
    ("09_admin_cert", "AdminCertificateMiddleware"),
    ("10_access_log", "AccessLogMiddleware"),
    ("11_tls_handshake_telemetry", "TLSHandshakeTelemetryMiddleware"),
    ("99_error", "ErrorHandlingMiddleware"),
]

__all__ = [
    "AccessLogMiddleware",
    "AdminCertificateMiddleware",
    "BodySizeLimitMiddleware",
    "CorrelationIdMiddleware",
    "DomainRoutingMiddleware",
    "ErrorHandlingMiddleware",
    "IntegrityPrefetchMiddleware",
    "MetricsTimingMiddleware",
    "ReplayProtectionMiddleware",
    "SecurityHeadersMiddleware",
    "SecurityMiddleware",
    "TLSHandshakeTelemetryMiddleware",
    "CSRFProtectionMiddleware",
    "CSRFProtector",
    "CSRFTokenManager",
    "require_csrf",
    "optional_csrf",
    "RateLimitStatus",
    "UnifiedRateLimiter",
    "unified_rate_limiter",
    "check_ip_rate_limit",
    "check_auth_rate_limit",
    "check_body_size",
    "get_body_size_limit",
    "get_correlation_id",
    "MIDDLEWARE_ORDER",
]
