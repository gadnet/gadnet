#!/usr/bin/env python3

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from starlette.middleware.gzip import GZipMiddleware

from api.core.config import _get_system_value, get_config
from api.infrastructure.logging.logger_factory import get_module_logger


def configure_middleware(app: FastAPI) -> None:
    limiter = _import_middleware_components(app)

    # Configure each middleware layer; in FastAPI middleware registered LATER
    _configure_asset_caching(app)
    _configure_brotli_compression(app)
    _configure_gzip_compression(app)
    _configure_metrics_timing(app)
    _configure_error_handling(app)
    _configure_security_headers(app)
    _configure_cors(app)
    _configure_authentication(app)
    _configure_admin_certificate(app)
    _configure_csrf_protection(app)
    _configure_rate_limiting(app, limiter)
    _configure_audit_logging(app)
    _configure_replay_protection(app)
    _configure_integrity_prefetch(app)
    _configure_security_monitoring(app)
    _configure_domain_routing(app)
    _configure_trusted_hosts(
        app
    )
    _configure_http_conformance(app)
    _configure_plugin_host(app)
    _configure_body_size_limit(app)
    _configure_access_logging(app)
    _configure_tls_handshake_telemetry(app)
    _configure_correlation(
        app
    )
    _configure_server_timing(
        app
    )


def _import_middleware_components(app: FastAPI):
    try:
        from api.auth import limiter

        return limiter
    except ImportError as e:
        get_module_logger(__name__).warning(f"Failed to import middleware: {e}")
        from slowapi.util import get_remote_address

        return Limiter(key_func=get_remote_address)


def _configure_asset_caching(app: FastAPI) -> None:
    try:
        from api.cache.asset_cache import AssetCacheMiddleware

        cache_middleware = AssetCacheMiddleware()

        @app.middleware("http")
        async def asset_cache_handler(request, call_next):
            return await cache_middleware(request, call_next)

        get_module_logger(__name__).info("Asset cache middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Asset cache middleware not available: {e}"
        )


def _configure_brotli_compression(app: FastAPI) -> None:
    try:
        from brotli_asgi import BrotliMiddleware

        app.add_middleware(BrotliMiddleware, minimum_size=500)
        get_module_logger(__name__).info("Brotli compression middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Brotli middleware not available: {e}")


def _configure_gzip_compression(app: FastAPI) -> None:
    try:
        app.add_middleware(GZipMiddleware, minimum_size=500)
        get_module_logger(__name__).info("GZip compression middleware registered")
    except Exception as e:
        get_module_logger(__name__).warning(f"GZip middleware not available: {e}")


def _configure_body_size_limit(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware import BodySizeLimitMiddleware
        from api.infrastructure.middleware.body_size import OCSP_BODY_LIMIT

        app.add_middleware(
            BodySizeLimitMiddleware,
            exempt_paths=set(),
            exclusive_paths={"/admin/api/geoblock/database/upload"},
            json_paths={
                "/admin/api/admin/generate-recovery-seed",
                "/admin/api/admin/escrow/generate",
                "/auth/unlock",
                "/captive-portal/validate-pin",
            },
            path_limits={
                "/pki/ocsp": OCSP_BODY_LIMIT,
                "/pki/pq-ocsp": OCSP_BODY_LIMIT,
                "/browser/posture": 4096,
                "/captive-portal/validate-pin": 4096,
                "/admin/api/geoblock/database/upload": _get_system_value(
                    "GEOBLOCK_CSV_MAX_UPLOAD_SIZE_MB", 80, int
                )
                * 1024
                * 1024,
            },
        )
        get_module_logger(__name__).info("Body size limit middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Body size limit middleware not available: {e}"
        )


def _configure_access_logging(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware import AccessLogMiddleware

        access_log_middleware = AccessLogMiddleware()
        app.middleware("http")(access_log_middleware)
        get_module_logger(__name__).info("Access log middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Access log middleware not available: {e}")


def _configure_metrics_timing(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware import MetricsTimingMiddleware

        metrics_middleware = MetricsTimingMiddleware()
        app.middleware("http")(metrics_middleware)
        get_module_logger(__name__).info("Metrics timing middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Metrics timing middleware not available: {e}"
        )


def _configure_tls_handshake_telemetry(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware import TLSHandshakeTelemetryMiddleware
        from api.infrastructure.middleware.tls_handshake_telemetry import (
            install_uvicorn_transport_scope,
        )

        install_uvicorn_transport_scope()

        tls_telemetry = TLSHandshakeTelemetryMiddleware()
        app.middleware("http")(tls_telemetry)
        get_module_logger(__name__).info(
            "TLS handshake telemetry middleware registered (PQC-A-01)"
        )
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"TLS handshake telemetry middleware not available: {e}"
        )


def _configure_error_handling(app: FastAPI) -> None:
    from api.infrastructure.middleware import ErrorHandlingMiddleware

    error_middleware = ErrorHandlingMiddleware()
    app.middleware("http")(error_middleware)


def _configure_security_headers(app: FastAPI) -> None:
    try:
        from api.auth import security_headers_middleware

        if security_headers_middleware is not None:
            app.middleware("http")(security_headers_middleware)
        else:
            get_module_logger(__name__).warning("Security headers middleware is None")
    except (ImportError, NameError, TypeError) as e:
        get_module_logger(__name__).warning(f"Security headers middleware error: {e}")


def _configure_cors(app: FastAPI) -> None:
    origins = get_config().security.CORS_ORIGINS
    if isinstance(origins, str):
        origins_list = [origins]
    else:
        origins_list = list(origins or [])

    if "*" in origins_list:
        raise RuntimeError(
            "CORS misconfiguration (audit 03 F5.11): CORS_ORIGINS=['*'] is "
            "incompatible with allow_credentials=True. Per Fetch spec §3.2.3 "
            "a wildcard is ignored when credentials are in play — either "
            "enumerate exact origins or disable credentialed cross-origin."
        )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins_list,
        allow_credentials=True,
        allow_methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
            "X-Request-Nonce",
            "X-Request-Timestamp",
        ],
    )


def _configure_http_conformance(app: FastAPI) -> None:
    from api.infrastructure.middleware.http_conformance import (
        HttpConformanceMiddleware,
    )

    app.add_middleware(HttpConformanceMiddleware)


def _configure_plugin_host(app: FastAPI) -> None:
    from api.wp_agent.plugin_host import PluginHostMiddleware

    app.add_middleware(PluginHostMiddleware)


def _configure_trusted_hosts(app: FastAPI) -> None:
    cfg = get_config()
    allowed_hosts = (
        ["*"] if cfg.security.ALLOW_ALL_HOSTS else cfg.security.TRUSTED_HOSTS
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)


def _configure_authentication(app: FastAPI) -> None:
    from api.auth.middleware import AuthenticationMiddleware

    auth_middleware_instance = AuthenticationMiddleware()
    app.middleware("http")(auth_middleware_instance)


def _configure_admin_certificate(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware import AdminCertificateMiddleware

        app.add_middleware(AdminCertificateMiddleware)
        get_module_logger(__name__).info("Admin certificate middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Admin certificate middleware not available: {e}"
        )


def _configure_csrf_protection(app: FastAPI) -> None:
    from api.infrastructure.middleware import CSRFProtectionMiddleware

    csrf_timeout = get_config().security.CSRF_TOKEN_TIMEOUT
    app.add_middleware(
        CSRFProtectionMiddleware,
        secure_cookie=True,
        same_site="strict",
        token_lifetime=csrf_timeout,
    )


def _configure_rate_limiting(app: FastAPI, limiter: Limiter) -> None:
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


def _configure_audit_logging(app: FastAPI) -> None:
    try:
        from api.auth import audit_log_middleware

        app.middleware("http")(audit_log_middleware)
    except ImportError:
        from api.auth.middleware import AuditLogMiddleware

        audit_log_middleware = AuditLogMiddleware()
        app.middleware("http")(audit_log_middleware)


def _configure_replay_protection(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware import ReplayProtectionMiddleware

        replay_max_age = get_config().security.REPLAY_PROTECTION_MAX_AGE_SECONDS
        app.add_middleware(ReplayProtectionMiddleware, max_age_seconds=replay_max_age)
        get_module_logger(__name__).info("Replay protection middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Replay protection middleware not available: {e}"
        )


def _configure_integrity_prefetch(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware.integrity_prefetch import (
            IntegrityPrefetchMiddleware,
        )

        app.add_middleware(IntegrityPrefetchMiddleware)
        get_module_logger(__name__).info(
            "Integrity prefetch middleware registered (AGP-BE-03)"
        )
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Integrity prefetch middleware not available: {e}"
        )


def _configure_security_monitoring(app: FastAPI) -> None:
    from api.infrastructure.middleware import SecurityMiddleware

    security_middleware = SecurityMiddleware()
    app.middleware("http")(security_middleware)


def _configure_domain_routing(app: FastAPI) -> None:
    from api.infrastructure.middleware import DomainRoutingMiddleware

    domain_middleware = DomainRoutingMiddleware()
    app.middleware("http")(domain_middleware)


def _configure_server_timing(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware.server_timing import ServerTimingMiddleware

        server_timing = ServerTimingMiddleware()
        app.middleware("http")(server_timing)
        get_module_logger(__name__).info("Server-Timing middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Server-Timing middleware not available: {e}"
        )


def _configure_correlation(app: FastAPI) -> None:
    try:
        from api.infrastructure.middleware.correlation import CorrelationIdMiddleware

        app.add_middleware(CorrelationIdMiddleware)
        get_module_logger(__name__).info("Correlation ID middleware registered")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Correlation ID middleware not available: {e}"
        )


__all__ = ["configure_middleware"]
