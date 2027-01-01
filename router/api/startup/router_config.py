#!/usr/bin/env python3

from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.templating import Jinja2Templates
from starlette.responses import JSONResponse

from api.infrastructure.logging.http_diagnostics import (
    request_diagnostic_headers,
    request_diagnostic_route,
)
from api.infrastructure.logging.logger_factory import get_module_logger

from ..infrastructure.http.client_ip import get_client_ip

_error_templates: Jinja2Templates | None = None


def _get_error_templates() -> Jinja2Templates:
    global _error_templates
    if _error_templates is None:
        _error_templates = Jinja2Templates(
            directory=str(Path(__file__).parent.parent / "templates")
        )
        from api.i18n import register_asset_version, register_jinja_globals

        register_jinja_globals(_error_templates)
        register_asset_version(_error_templates)
    return _error_templates


def _wants_html(request: Request) -> bool:
    accept = request.headers.get("accept", "")
    if "text/html" not in accept:
        return False
    path = request.url.path
    api_prefixes = ("/api/", "/auth/", "/admin/api/", "/internal/", "/ws/")
    return not any(path.startswith(p) for p in api_prefixes)


def include_routers(app: FastAPI) -> None:
    from api.core.startup_state import assert_config_ready, get_phase

    try:
        assert_config_ready()
        get_module_logger(__name__).info(
            f"Config ready, importing routers (phase: {get_phase().name})"
        )
    except RuntimeError as e:
        get_module_logger(__name__).critical(
            f"Cannot import routers - config not ready: {e}"
        )
        raise

    _include_admin_routers(app)
    _include_auth_routers(app)
    _include_dashboard_routers(app)
    _include_user_dashboard_routers(app)
    _include_faq_router(app)
    _include_health_router(app)
    _include_i18n_router(app)
    _include_captive_portal_routers(app)
    _include_registration_routers(app)
    _include_pki_routers(app)
    _include_provisioning_routers(app)
    _include_dhcp_router(app)
    _include_docs_router(app)
    _include_webpush_router(app)
    _assert_required_routes(app)


def _assert_required_routes(app: FastAPI) -> None:
    from api.core.route_inventory import iter_routes

    required = {
        ("GET", "/admin/"),
        ("GET", "/admin/api/devices"),
        ("GET", "/api/me"),
        ("GET", "/auth/csrf-token"),
        ("POST", "/auth/webauthn/authenticate/begin"),
        ("POST", "/auth/webauthn/authenticate/complete"),
        ("GET", "/livez"),
        ("GET", "/readyz"),
        ("GET", "/health"),
    }
    available = {
        (method, entry.path) for entry in iter_routes(app) for method in entry.methods
    }
    missing = required - available
    if missing:
        detail = ", ".join(f"{method} {path}" for method, path in sorted(missing))
        raise RuntimeError(f"Required application routes unavailable: {detail}")


def _include_admin_routers(app: FastAPI) -> None:
    try:
        from api.admin import admin_api_router, admin_router

        if admin_router:
            app.include_router(admin_router)
        else:
            get_module_logger(__name__).warning("Admin router not available")

        if admin_api_router:
            app.include_router(admin_api_router)
        else:
            get_module_logger(__name__).warning("Admin API router not available")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Admin routers not available: {e}")

    try:
        from api.admin.routes import recovery_public_router

        if recovery_public_router:
            app.include_router(recovery_public_router)
        else:
            get_module_logger(__name__).warning("Recovery public router not available")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Recovery public router not available: {e}"
        )

    try:
        from api.admin.routes.websocket import websocket_router
        from api.admin.voice.streaming import stream_router

        app.include_router(stream_router)

        if websocket_router:
            app.include_router(websocket_router)
        else:
            get_module_logger(__name__).warning("WebSocket router not available")
    except ImportError as e:
        get_module_logger(__name__).warning(f"WebSocket router not available: {e}")

    try:
        from api.admin.dashboards.security import security_router

        if security_router:
            app.include_router(security_router)
    except ImportError as e:
        get_module_logger(__name__).warning(f"Security router not available: {e}")

    try:
        from api.admin import network_map_router

        if network_map_router:
            app.include_router(network_map_router)
    except ImportError as e:
        get_module_logger(__name__).warning(f"Network map router not available: {e}")

    try:
        from api.admin.dashboards.anomaly import anomaly_router

        if anomaly_router:
            app.include_router(anomaly_router)
    except ImportError as e:
        get_module_logger(__name__).warning(f"Anomaly router not available: {e}")

    try:
        from api.admin import network_access_router

        if network_access_router:
            app.include_router(network_access_router)
    except ImportError as e:
        get_module_logger(__name__).warning(f"Network access router not available: {e}")

    try:
        from api.admin import backup_router

        if backup_router:
            app.include_router(backup_router)
    except ImportError as e:
        get_module_logger(__name__).warning(f"Backup router not available: {e}")

    try:
        from api.admin.dashboards.wifi_security import wifi_security_router

        if wifi_security_router:
            app.include_router(wifi_security_router)
    except ImportError as e:
        get_module_logger(__name__).warning(f"WiFi security router not available: {e}")

    try:
        from api.admin.dashboards.compliance import (
            router as compliance_dashboard_router,
        )

        if compliance_dashboard_router:
            app.include_router(compliance_dashboard_router)
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Compliance dashboard router not available: {e}"
        )


def _include_auth_routers(app: FastAPI) -> None:
    try:
        from api.auth.endpoints import auth_router, me_router

        if auth_router:
            app.include_router(auth_router)
        else:
            get_module_logger(__name__).warning("Auth router not available")

        if me_router:
            app.include_router(me_router)
        else:
            get_module_logger(__name__).warning(
                "Identity (/api/me) router not available"
            )
    except ImportError as e:
        get_module_logger(__name__).warning(f"Auth router not available: {e}")

    try:
        from api.auth.user_context import policy_router

        if policy_router:
            app.include_router(policy_router)
        else:
            get_module_logger(__name__).warning("Policy router not available")
    except ImportError as e:
        get_module_logger(__name__).error(
            f"Failed to import user_context_endpoints: {e}"
        )

    try:
        from api.auth.enrol import enrol_router

        app.include_router(enrol_router)
    except ImportError as e:
        get_module_logger(__name__).error(f"Failed to import member enrolment: {e}")

    try:
        from api.browser.routes import browser_internal_router, browser_router

        app.include_router(browser_router)
        app.include_router(browser_internal_router)
    except ImportError as e:
        get_module_logger(__name__).error(f"Failed to import browser routes: {e}")

    try:
        from api.onboarding.routes import onboarding_router

        app.include_router(onboarding_router)
    except ImportError as e:
        get_module_logger(__name__).error(f"Failed to import onboarding routes: {e}")

    try:
        from api.auth.member import member_router

        app.include_router(member_router)
    except ImportError as e:
        get_module_logger(__name__).error(f"Failed to import member pages: {e}")

    try:
        from api.auth.emergency import emergency_router

        app.include_router(emergency_router)
        get_module_logger(__name__).info("Emergency access endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).error(
            f"Emergency access endpoints not available: {e}"
        )
        get_module_logger(__name__).critical(
            "SECURITY WARNING: Admin lockout prevention not available"
        )

    from api.auth.webauthn.related_origins import related_origins_router

    app.include_router(related_origins_router)


def _include_dashboard_routers(app: FastAPI) -> None:
    try:
        from api.routes import dashboard_router, static_router

        if dashboard_router:
            app.include_router(dashboard_router)
        else:
            get_module_logger(__name__).warning("Dashboard router not available")

        if static_router:
            app.include_router(static_router)
        else:
            get_module_logger(__name__).warning("Static router not available")
    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Dashboard/static routers not available: {e}"
        )


def _include_user_dashboard_routers(app: FastAPI) -> None:
    try:
        from api.routes.user_dashboard import user_dashboard_router

        if user_dashboard_router:
            app.include_router(user_dashboard_router)
            _warn_on_webpush_path_collision(app)
        else:
            get_module_logger(__name__).warning("User dashboard router not available")
    except ImportError as e:
        get_module_logger(__name__).warning(f"User dashboard router not available: {e}")


def _warn_on_page_path_collision(app: FastAPI, setting: str, path: str) -> None:
    try:
        from ..core.route_inventory import iter_routes

        matches = [e for e in iter_routes(app) if e.path == path]
        if len(matches) > 1:
            names = ", ".join(sorted(e.name or "?" for e in matches))
            get_module_logger(__name__).warning(
                "%s %s is registered by %d routes (%s) - the page may be "
                "shadowed; pick a different path in config/system.conf",
                setting,
                path,
                len(matches),
                names,
            )
    except Exception as exc:
        get_module_logger(__name__).debug(
            "%s collision check skipped", setting, exc_info=exc
        )


def _warn_on_webpush_path_collision(app: FastAPI) -> None:
    try:
        from api.routes.user_dashboard import WEBPUSH_PAGE_PATH

        _warn_on_page_path_collision(app, "WEBPUSH_PAGE_PATH", WEBPUSH_PAGE_PATH)
    except Exception as exc:
        get_module_logger(__name__).debug(
            "WEBPUSH_PAGE_PATH collision check skipped", exc_info=exc
        )


def _include_faq_router(app: FastAPI) -> None:
    try:
        from api.routes.faq import FAQ_PAGE_PATH, faq_router

        app.include_router(faq_router)
        _warn_on_page_path_collision(app, "FAQ_PAGE_PATH", FAQ_PAGE_PATH)
    except ImportError as e:
        get_module_logger(__name__).warning(f"FAQ router not available: {e}")


def _include_health_router(app: FastAPI) -> None:
    try:
        from api.monitoring import health_router

        if health_router:
            app.include_router(health_router)
        else:
            get_module_logger(__name__).warning("Health router not available")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Health router not available: {e}")


def _include_i18n_router(app: FastAPI) -> None:
    try:
        from api.routes.i18n_routes import router as i18n_router

        app.include_router(i18n_router)
        get_module_logger(__name__).info("I18n endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"I18n router not available: {e}")


def _include_captive_portal_routers(app: FastAPI) -> None:
    try:
        from api.network.captive_portal import (
            captive_portal_root_router,
            captive_portal_router,
        )

        app.include_router(captive_portal_router)
        app.include_router(captive_portal_root_router)
        get_module_logger(__name__).info("Captive portal endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Captive portal router not available: {e}")


def _include_webpush_router(app: FastAPI) -> None:
    try:
        from api.routes.webpush import webpush_router

        app.include_router(webpush_router)
        get_module_logger(__name__).info("Web Push endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Web Push router not available: {e}")


def _include_registration_routers(app: FastAPI) -> None:
    try:
        from api.registration import (
            admin_registration_router,
            device_registration_router,
        )

        app.include_router(admin_registration_router)
        app.include_router(device_registration_router)

        from api.registration.certificate import certificate_setup_router

        app.include_router(certificate_setup_router)
        get_module_logger(__name__).info("Registration endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Registration routers not available: {e}")


def _include_pki_routers(app: FastAPI) -> None:
    try:
        from api.routes.pki import pki_router

        app.include_router(pki_router, prefix="/pki", tags=["PKI"])
        get_module_logger(__name__).info("PKI endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"PKI router not available: {e}")

    try:
        from pathlib import Path

        from api.core.config import IS_DEVELOPMENT, IS_WINDOWS, get_config
        from api.network.captive_portal.ca_downloads import (
            register_ca_download_routes,
            register_pq_ca_download_routes,
        )

        ca_path = (
            Path("./config/ca/root_ca.crt")
            if (IS_WINDOWS or IS_DEVELOPMENT)
            else Path(get_config().security.CA_CERT_PATH)
        )
        register_ca_download_routes(app, ca_path)
        get_module_logger(__name__).info("Root-level CA download aliases registered")

        pq_ca_path = (
            Path("./config/ca/pq/root_ca_pq.crt")
            if (IS_WINDOWS or IS_DEVELOPMENT)
            else Path(get_config().security.CA_PQ_ROOT_CERT_PATH)
        )
        register_pq_ca_download_routes(app, pq_ca_path)
        get_module_logger(__name__).info("PQ Root CA download aliases registered")
    except ImportError as e:
        get_module_logger(__name__).warning(f"CA download aliases not available: {e}")

    try:
        from api.routes.scep import scep_router

        app.include_router(scep_router, tags=["SCEP"])
        get_module_logger(__name__).info("SCEP endpoint loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"SCEP router not available: {e}")


def _include_dhcp_router(app: FastAPI) -> None:
    try:
        from api.network.infrastructure.dhcp_events import dhcp_events_router

        app.include_router(dhcp_events_router, tags=["internal"])
        get_module_logger(__name__).info("DHCP events endpoint loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"DHCP events router not available: {e}")


def _include_provisioning_routers(app: FastAPI) -> None:
    try:
        from api.routes.provisioning import router as provisioning_router

        app.include_router(provisioning_router)
        get_module_logger(__name__).info("Provisioning endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Provisioning router not available: {e}")


def _include_docs_router(app: FastAPI) -> None:
    try:
        from api.routes.docs import docs_router

        app.include_router(docs_router)
        get_module_logger(__name__).info("Admin-only docs endpoints loaded")
    except ImportError as e:
        get_module_logger(__name__).warning(f"Docs router not available: {e}")


def configure_exception_handlers(app: FastAPI) -> None:
    try:
        from api.core.exceptions import (
            AuthenticationError,
            AuthorizationError,
            DeviceError,
            NetworkError,
            SessionCreationError,
            StorageError,
            ValidationError,
            ZeroTrustException,
        )
        from api.infrastructure.error_handling import (
            handle_authentication_error,
            handle_authorization_error,
            handle_device_error,
            handle_internal_error,
            handle_network_error,
            handle_session_creation_error,
            handle_storage_error,
            handle_validation_error,
        )

        typed_handlers = (
            (AuthenticationError, handle_authentication_error),
            (AuthorizationError, handle_authorization_error),
            (ValidationError, handle_validation_error),
            (DeviceError, handle_device_error),
            (NetworkError, handle_network_error),
            (StorageError, handle_storage_error),
            (SessionCreationError, handle_session_creation_error),
        )

        @app.exception_handler(ZeroTrustException)
        async def zero_trust_exception_handler(request, exc: ZeroTrustException):
            get_module_logger(__name__).warning(
                "ZeroTrust exception (%s)", type(exc).__name__
            )
            for exc_type, handler in typed_handlers:
                if isinstance(exc, exc_type):
                    return handler(exc, request)
            return handle_internal_error(exc, request)

        @app.exception_handler(500)
        async def internal_server_error_handler(request, exc):
            if _wants_html(request):
                return _get_error_templates().TemplateResponse(
                    request=request,
                    name="500.html",
                    context={
                        "request": request,
                        "error_id": getattr(exc, "error_id", None),
                        "csp_nonce": getattr(request.state, "csp_nonce", None),
                    },
                    status_code=500,
                )
            return handle_internal_error(exc, request)

        @app.exception_handler(404)
        async def not_found_handler(request, exc):
            client_ip = get_client_ip(request)
            route = request_diagnostic_route(request)

            get_module_logger(__name__).warning(
                "404 Not Found: %s %s from %s",
                request.method,
                route or "(unmatched route)",
                client_ip,
            )

            try:
                from api.infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="endpoint_not_found",
                    ip_address=client_ip,
                    details={
                        "method": request.method,
                        "path": route,
                        "user_agent": request_diagnostic_headers(request.headers).get(
                            "user-agent", "unknown"
                        ),
                        "timestamp": datetime.now(UTC).isoformat(),
                    },
                    severity="low",
                )
            except Exception as log_error:
                get_module_logger(__name__).debug(
                    "Failed to log 404 security event (%s)", type(log_error).__name__
                )

            headers = {"Cache-Control": "no-store"}
            if _wants_html(request):
                return _get_error_templates().TemplateResponse(
                    request=request,
                    name="404.html",
                    context={
                        "request": request,
                        "csp_nonce": getattr(request.state, "csp_nonce", None),
                    },
                    status_code=404,
                    headers=headers,
                )

            return JSONResponse(
                status_code=404,
                headers=headers,
                content={
                    "error": "NOT_FOUND",
                    "message": "The requested resource was not found",
                },
            )

    except ImportError as e:
        get_module_logger(__name__).warning(
            f"Exception handlers not fully configured: {e}"
        )


__all__ = ["configure_exception_handlers", "include_routers"]
