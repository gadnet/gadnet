import os

from fastapi import FastAPI
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles

from api.cache.cache_headers import FastJSONResponse
from api.core.config import get_config
from api.infrastructure.errors.request_validation import (
    register_request_validation_errors,
)

from api.infrastructure.logging.logger_factory import get_module_logger

from api.startup.lifespan import create_lifespan
from api.startup.middleware_config import configure_middleware
from api.startup.openapi_metadata import build_openapi_tags
from api.startup.router_config import configure_exception_handlers, include_routers
from api.version import BACKEND_VERSION

DEFAULT_RESPONSE_CLASS = FastJSONResponse


def _assert_configuration_ready() -> None:
    from api.core.startup_state import assert_config_ready

    try:
        assert_config_ready()
    except RuntimeError as e:
        get_module_logger(__name__).critical(
            f"Cannot create FastAPI app - config not ready: {e}"
        )
        raise RuntimeError(
            "Config not initialized before create_app(). "
            "Ensure main.py initializes config and sets CONFIG_READY phase first."
        ) from e


def create_app() -> FastAPI:
    _assert_configuration_ready()
    config = get_config()
    openapi_tags = build_openapi_tags()

    app = FastAPI(
        title=config.pwa.APP_NAME,
        description=config.pwa.APP_DESCRIPTION,
        version=BACKEND_VERSION,
        contact={
            "name": "GADNET maintainers",
            "url": "https://gadnet.pl",
            "email": "support@gadnet.pl",
        },
        license_info={
            "name": "AGPL-3.0-only",
            "identifier": "AGPL-3.0-only",
        },
        openapi_tags=openapi_tags,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=create_lifespan,
        default_response_class=DEFAULT_RESPONSE_CLASS,
        generate_unique_id_function=lambda route: (
            f"{route.tags[0]}-{route.name}" if route.tags else route.name
        ),
        separate_input_output_schemas=True,
    )

    configure_middleware(app)
    _mount_static_files(app)

    _add_sw_route(app)

    _add_metrics_route(app)

    include_routers(app)
    configure_exception_handlers(app)
    register_request_validation_errors(app)

    return app


_DEV_SW_KILLSWITCH = """\
// DEV-MODE service worker — self-unregistering kill switch.
// In dev (ZT_ENVIRONMENT=development or Windows) we never want a live
// SW: it caches stale JS/CSS across `--reload` worker restarts and turns
// every frontend edit into a "hard reload required" frustration. This
// stub replaces the real worker so any sticky registration from a prior
// session deletes itself + every Cache Storage entry on next fetch of
// /sw.js, then quietly disappears. Production path is unchanged.
self.addEventListener('install', function(event) {
    self.skipWaiting();
});
self.addEventListener('activate', function(event) {
    event.waitUntil((async function() {
        try {
            const keys = await caches.keys();
            await Promise.all(keys.map(function(k) { return caches.delete(k); }));
        } catch (e) { /* ignore — caches API may be unavailable */ }
        try { await self.registration.unregister(); } catch (e) {}
        try {
            const clients = await self.clients.matchAll();
            clients.forEach(function(c) { c.navigate(c.url); });
        } catch (e) {}
    })());
});
"""


def _add_sw_route(app: FastAPI) -> None:
    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

    sw_path = os.path.join(os.path.dirname(__file__), "static", "sw.js")
    dev_mode = IS_DEVELOPMENT or IS_WINDOWS

    @app.get("/sw.js", include_in_schema=False)
    async def serve_service_worker() -> Response:
        if dev_mode:
            return Response(
                content=_DEV_SW_KILLSWITCH,
                media_type="application/javascript",
                headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-store"},
            )
        try:
            with open(sw_path, encoding="utf-8") as f:
                content = f.read()

            from api.core.config import _get_system_value

            hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
            content = content.replace("{{ GADNET_HOSTNAME }}", hostname)

            from api.core.config import get_webpush_page_path

            content = content.replace(
                "{{ WEBPUSH_PAGE_PATH }}", get_webpush_page_path()
            )

            from api.i18n import _ASSET_VERSION, get_current_language

            content = content.replace(
                "{{ SW_CACHE_VERSION }}",
                f"{_ASSET_VERSION}-{get_current_language()}",
            )
        except OSError:
            return Response(
                content="// sw.js not found",
                media_type="application/javascript",
                status_code=404,
            )
        return Response(
            content=content,
            media_type="application/javascript",
            headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
        )


def _add_metrics_route(app: FastAPI) -> None:
    import ipaddress

    from fastapi import Request

    from api.monitoring.metrics import metrics_endpoint

    @app.get("/metrics", include_in_schema=False)
    async def serve_metrics(request: Request) -> Response:
        peer = request.client.host if request.client else ""
        try:
            on_loopback = ipaddress.ip_address(peer.split("%", 1)[0]).is_loopback
        except ValueError:
            on_loopback = False
        if not on_loopback:
            return Response(status_code=404)
        return await metrics_endpoint(request)


def _mount_static_files(app: FastAPI) -> None:
    static_dir = os.path.join(os.path.dirname(__file__), "static")
    if not os.path.exists(static_dir):
        raise RuntimeError(f"Static directory '{static_dir}' does not exist")
    app.mount("/static", StaticFiles(directory=static_dir), name="static")


__all__ = ["create_app"]
