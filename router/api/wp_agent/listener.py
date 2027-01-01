from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import ssl
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response

from ..certificates.client_ca_names import advertise_client_ca_names
from ..certificates.ssl_manager import (
    STRICT_CIPHER_SUITES,
    STRICT_TLS_GROUPS,
)
from ..core.config import (
    IS_DEVELOPMENT,
    IS_WINDOWS,
    WPAgentConfig,
    get_config,
    router_host_names,
    router_hostname,
    wp_agent_port_error,
)
from ..core.listener_socket import bind_listener_socket
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.body_size import BodySizeLimitMiddleware
from ..infrastructure.middleware.tls_handshake_telemetry import (
    TLSHandshakeTelemetryMiddleware,
    install_uvicorn_transport_scope,
)
from .firewall import sync_wp_agent_firewall_rules
from .host_settings import direct_zones
from .stream import wp_agent_stream_router

_logger = get_module_logger(__name__)

_server: Any = None
_task: asyncio.Task[Any] | None = None
_last_error: str | None = None
_active_port: int | None = None
_firewall_error: str | None = None


def _server_tls_files() -> tuple[str, str]:
    sec = get_config().security
    if IS_WINDOWS or IS_DEVELOPMENT:
        return "./config/certs/server.pem", "./config/certs/server.key"
    return str(sec.SERVER_CERT_PATH), str(sec.SERVER_KEY_PATH)


def _ca_bundle_path() -> str:
    return str(get_config().security.CA_BUNDLE_PATH)


def _is_allowed_wp_agent_host(host_header: str) -> bool:
    raw = (host_header or "").strip()
    if not raw:
        return False
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        hostname = raw[1:end].strip().lower()
    else:
        hostname = raw.split(":", 1)[0].strip().lower()
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    allowed = {h.lower() for h in router_host_names()}
    allowed.add(router_hostname().lower())
    allowed.update({"localhost", "testserver"})
    return hostname in allowed


def _quiet_server_class():
    import uvicorn

    class _QuietWPAgentServer(uvicorn.Server):

        def capture_signals(self):
            return contextlib.nullcontext()

    return _QuietWPAgentServer


def build_wp_agent_direct_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.wp_agent_direct = True
    telemetry = TLSHandshakeTelemetryMiddleware()

    @app.middleware("http")
    async def _wp_agent_direct_middleware(request: Request, call_next) -> Response:
        if not _is_allowed_wp_agent_host(request.headers.get("host", "")):
            return Response(
                content="Misdirected host",
                media_type="text/plain",
                status_code=421,
                headers={"Cache-Control": "no-store"},
            )
        response = await telemetry(request, lambda req: call_next(req))
        if "Strict-Transport-Security" in response.headers:
            del response.headers["Strict-Transport-Security"]
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    app.add_middleware(
        BodySizeLimitMiddleware,
        max_body_size=16384,
        max_json_size=16384,
        exempt_paths=set(),
        validate_json=True,
        json_paths={"/agent/v1/enroll", "/agent/v1/reenroll"},
        path_limits={"/agent/v1/enroll": 16384, "/agent/v1/reenroll": 16384},
    )
    app.include_router(wp_agent_stream_router)
    return app


def get_wp_agent_listener_state() -> dict[str, Any]:
    cfg = WPAgentConfig()
    return {
        "enabled": bool(cfg.WP_AGENT_ENABLED and cfg.WP_AGENT_DIRECT_ENABLED),
        "running": _task is not None and not _task.done(),
        "port": _active_port or cfg.WP_AGENT_DIRECT_PORT,
        "last_error": _last_error or _firewall_error,
    }


async def _sync_firewall(cfg: WPAgentConfig, *, enabled: bool) -> None:
    global _firewall_error
    try:
        zones = await direct_zones() if enabled else []
    except Exception as exc:  # noqa: BLE001
        _logger.warning("zones of the WordPress hosts not read: %s", exc)
        applied = False
    else:
        applied = await sync_wp_agent_firewall_rules(
            enabled=enabled,
            listen_port=_active_port or cfg.WP_AGENT_DIRECT_PORT,
            allowed_zones=zones,
        )
    _firewall_error = (
        None
        if applied
        else "Firewall rules were not applied: the zones allowed before still are"
    )


async def refresh_wp_agent_zones() -> None:
    if _task is not None and not _task.done():
        await _sync_firewall(WPAgentConfig(), enabled=True)


def _refuse(reason: str) -> bool:
    global _last_error
    _last_error = reason
    _logger.warning("WP agent direct listener not started: %s", reason)
    return False


async def start_wp_agent_listener() -> bool:
    global _server, _task, _last_error, _active_port
    cfg = WPAgentConfig()
    if not (cfg.WP_AGENT_ENABLED and cfg.WP_AGENT_DIRECT_ENABLED):
        await stop_wp_agent_listener()
        _last_error = None
        return False

    if IS_WINDOWS or IS_DEVELOPMENT:
        _last_error = None
        return False

    if (
        _task is not None
        and not _task.done()
        and _active_port == cfg.WP_AGENT_DIRECT_PORT
    ):
        await _sync_firewall(cfg, enabled=True)
        return True

    from ..core.admin_state import is_admin_configured

    if not await is_admin_configured():
        _logger.info("WP agent direct listener not started: Stage 1 (no admin)")
        return False

    await stop_wp_agent_listener()
    _last_error = None

    port_problem = wp_agent_port_error(cfg.WP_AGENT_DIRECT_PORT)
    if port_problem:
        return _refuse(port_problem)
    cert_file, key_file = _server_tls_files()
    ca_bundle = _ca_bundle_path()
    if not Path(cert_file).exists() or not Path(key_file).exists():
        return _refuse(f"Server TLS cert/key missing ({cert_file})")
    if not Path(ca_bundle).exists():
        return _refuse(f"CA bundle missing ({ca_bundle})")

    try:
        import uvicorn

        from ..infrastructure.middleware.http_protocol import BoundedHTTPProtocol

        install_uvicorn_transport_scope()
        config = uvicorn.Config(
            app=build_wp_agent_direct_app(),
            host=str(get_config().network.API_HOST),
            port=cfg.WP_AGENT_DIRECT_PORT,
            lifespan="off",
            access_log=False,
            proxy_headers=False,
            http=BoundedHTTPProtocol,
            ws_max_size=cfg.WP_AGENT_MAX_FRAME_BYTES,
            ws_per_message_deflate=False,
            limit_concurrency=max(
                16, cfg.WP_AGENT_MAX_STREAMS + cfg.WP_AGENT_MAX_HANDSHAKES
            ),
            ssl_certfile=cert_file,
            ssl_keyfile=key_file,
            ssl_ca_certs=ca_bundle,
            ssl_cert_reqs=int(ssl.CERT_OPTIONAL),
            ssl_ciphers=STRICT_CIPHER_SUITES,
        )
        config.load()
        if config.ssl is None:
            raise RuntimeError("WP agent listener failed to build SSLContext")
        config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
        config.ssl.options |= ssl.OP_NO_COMPRESSION
        config.ssl.load_verify_locations(cafile=ca_bundle)
        with contextlib.suppress(Exception):
            config.ssl.set_groups(STRICT_TLS_GROUPS)
        advertise_client_ca_names(config.ssl, ca_bundle)

        _server = _quiet_server_class()(config)
        sock = bind_listener_socket(config.host, config.port)
        _active_port = cfg.WP_AGENT_DIRECT_PORT
        _task = asyncio.create_task(
            _server.serve(sockets=[sock]), name="wp_agent_direct_listener"
        )
        await _sync_firewall(cfg, enabled=True)
        _logger.info(
            "WP agent direct mTLS listener started on %s:%d (CERT_OPTIONAL)",
            get_config().network.API_HOST,
            _active_port,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        _server = None
        _task = None
        _active_port = None
        return _refuse(str(exc))


async def stop_wp_agent_listener() -> None:
    global _server, _task, _active_port
    if _server is not None:
        _server.should_exit = True
    if _task is not None:
        try:
            await asyncio.wait_for(_task, timeout=5)
        except TimeoutError:
            _task.cancel()
            await asyncio.gather(_task, return_exceptions=True)
    _server = None
    _task = None
    _active_port = None
    await _sync_firewall(WPAgentConfig(), enabled=False)


__all__ = [
    "build_wp_agent_direct_app",
    "get_wp_agent_listener_state",
    "refresh_wp_agent_zones",
    "start_wp_agent_listener",
    "stop_wp_agent_listener",
]
