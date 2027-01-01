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
    STRICT_PQC_ONLY_GROUPS,
    STRICT_TLS_GROUPS,
    apply_est_tls_options,
)
from ..core.config import (
    IS_DEVELOPMENT,
    IS_WINDOWS,
    _resolve_pki_fqdn,
    get_config,
    resolve_effective_est_config,
    router_host_names,
    router_hostname,
)
from ..core.listener_socket import bind_listener_socket
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.middleware.tls_handshake_telemetry import (
    TLSHandshakeTelemetryMiddleware,
    install_uvicorn_transport_scope,
)
from .firewall import sync_est_firewall_rules
from .routes import est_router

_logger = get_module_logger(__name__)

_server: Any = None
_task: asyncio.Task[Any] | None = None
_last_error: str | None = None
_active_port: int | None = None
_active_pqc_mode: str | None = None


def est_port() -> int:
    cfg, _ = resolve_effective_est_config()
    return int(cfg.EST_PORT)


def _server_tls_files() -> tuple[str, str]:
    sec = get_config().security
    if IS_WINDOWS or IS_DEVELOPMENT:
        return "./config/certs/server.pem", "./config/certs/server.key"
    return str(sec.SERVER_CERT_PATH), str(sec.SERVER_KEY_PATH)


def _is_allowed_est_host(host_header: str) -> bool:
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
    allowed.add(f"pki.{router_hostname()}".lower())
    allowed.add(_resolve_pki_fqdn().lower())
    allowed.update({"localhost", "testserver"})
    return hostname in allowed


def create_est_app() -> FastAPI:
    app = FastAPI(
        title="GADNET EST Server",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    telemetry = TLSHandshakeTelemetryMiddleware()

    @app.middleware("http")
    async def _est_middleware(request: Request, call_next) -> Response:
        if not _is_allowed_est_host(request.headers.get("host", "")):
            return Response(
                content="Misdirected host",
                media_type="text/plain",
                status_code=421,
                headers={"Cache-Control": "no-store"},
            )
        response = await telemetry(request, lambda req: call_next(req))
        if "Strict-Transport-Security" in response.headers:
            del response.headers["Strict-Transport-Security"]
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    app.include_router(est_router)
    return app


def _quiet_server_class():
    import uvicorn

    class _QuietESTServer(uvicorn.Server):

        def capture_signals(self):
            return contextlib.nullcontext()

    return _QuietESTServer


async def start_est_listener() -> bool:
    global _server, _task, _last_error, _active_port, _active_pqc_mode

    cfg, _ = resolve_effective_est_config()
    if not cfg.EST_ENABLED:
        _last_error = None
        await _sync_fw(cfg, enabled=False)
        return False

    if IS_WINDOWS or IS_DEVELOPMENT:
        _last_error = None
        return False

    if _task is not None and not _task.done():
        return True

    from ..core.admin_state import is_admin_configured

    if not await is_admin_configured():
        _logger.info("EST listener not started: Stage 1 (no admin configured)")
        return False

    import uvicorn

    if not hasattr(uvicorn.Server, "capture_signals"):
        _last_error = "uvicorn.Server lacks capture_signals hook"
        _logger.error("EST listener not started: %s", _last_error)
        return False

    cert_file, key_file = _server_tls_files()
    ca_bundle = str(get_config().security.CA_BUNDLE_PATH)
    if not Path(cert_file).exists() or not Path(key_file).exists():
        _last_error = f"Server TLS cert/key missing ({cert_file})"
        _logger.warning("EST listener not started: %s", _last_error)
        return False
    if not Path(ca_bundle).exists():
        _last_error = f"CA bundle missing ({ca_bundle})"
        _logger.warning("EST listener not started: %s", _last_error)
        return False

    try:
        from ..infrastructure.middleware.access_log import (
            install_uvicorn_access_redaction,
        )
        from ..infrastructure.middleware.http_protocol import BoundedHTTPProtocol

        install_uvicorn_access_redaction()
        install_uvicorn_transport_scope()
        u_cfg = uvicorn.Config(
            app=create_est_app(),
            host=str(get_config().network.API_HOST),
            port=int(cfg.EST_PORT),
            log_level="info",
            access_log=True,
            lifespan="off",
            http=BoundedHTTPProtocol,
            limit_concurrency=int(cfg.UVICORN_EST_CONCURRENCY),
            ssl_keyfile=key_file,
            ssl_certfile=cert_file,
            ssl_cert_reqs=int(ssl.CERT_OPTIONAL),
            ssl_ca_certs=ca_bundle,
            ssl_ciphers=STRICT_CIPHER_SUITES,
        )
        u_cfg.load()
        if u_cfg.ssl is None:
            raise RuntimeError("EST listener failed to build SSLContext")

        apply_est_tls_options(u_cfg.ssl, cfg.EST_PQC_TRANSPORT_MODE)
        advertise_client_ca_names(u_cfg.ssl, ca_bundle)

        _server = _quiet_server_class()(u_cfg)
        sock = bind_listener_socket(u_cfg.host, u_cfg.port)
        _task = asyncio.get_running_loop().create_task(_server.serve(sockets=[sock]))
        _active_port = int(cfg.EST_PORT)
        _active_pqc_mode = cfg.EST_PQC_TRANSPORT_MODE
        _last_error = None

        await _sync_fw(cfg, enabled=True)
        _logger.info(
            "EST listener started on :%s (CERT_OPTIONAL, pqc_mode=%s)",
            cfg.EST_PORT,
            cfg.EST_PQC_TRANSPORT_MODE,
        )
        return True
    except Exception as exc:
        _last_error = str(exc)
        _server = None
        _task = None
        _active_port = None
        _active_pqc_mode = None
        _logger.warning("EST listener failed to start: %s", exc)
        return False


async def _sync_fw(cfg, *, enabled: bool) -> None:
    try:
        await sync_est_firewall_rules(
            enabled=enabled,
            est_port=int(cfg.EST_PORT),
            allowed_zones=list(cfg.EST_ALLOWED_ZONES),
        )
    except Exception as exc:
        _logger.warning("EST firewall sync failed: %s", exc)


async def stop_est_listener(timeout: float = 5.0) -> None:
    global _server, _task, _active_port, _active_pqc_mode
    if _server is not None and _task is not None:
        _server.should_exit = True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(_task, timeout=timeout)
    _server = None
    _task = None
    _active_port = None
    _active_pqc_mode = None
    cfg, _ = resolve_effective_est_config()
    await _sync_fw(cfg, enabled=False)


async def reload_est_listener() -> bool:
    await stop_est_listener()
    return await start_est_listener()


def get_est_runtime_state() -> dict[str, Any]:
    cfg, source = resolve_effective_est_config()
    running = bool(_task is not None and not _task.done())
    groups = (
        STRICT_PQC_ONLY_GROUPS.split(":")
        if cfg.EST_PQC_TRANSPORT_MODE == "strict"
        else STRICT_TLS_GROUPS.split(":")
    )
    return {
        "running": running,
        "port": _active_port or int(cfg.EST_PORT),
        "pqc_transport_mode": _active_pqc_mode or cfg.EST_PQC_TRANSPORT_MODE,
        "advertised_groups": groups,
        "config_source": source,
        "last_error": _last_error,
    }


__all__ = [
    "create_est_app",
    "est_port",
    "get_est_runtime_state",
    "reload_est_listener",
    "start_est_listener",
    "stop_est_listener",
]
