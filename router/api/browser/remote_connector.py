from __future__ import annotations

import asyncio
import contextlib
import json
import re
import socket
import ssl
import time
from datetime import UTC, datetime

import aiohttp

from ..infrastructure.logging.logger_factory import get_module_logger
from .remote_config import LOOPBACK_HOST, _int_setting

_logger = get_module_logger(__name__)
_task = None
_server = None
_listener_task = None
_socket = None
_wake_event: asyncio.Event | None = None
_digest_sync_version = 0
_digest_sync_event: asyncio.Event | None = None
_DIGEST_RECONCILE_INTERVAL = 60.0


def max_bridges() -> int:
    return _int_setting("BROWSER_REMOTE_RELAY_MAX_STREAMS", 32, 1, 256)


def _listener_concurrency() -> int:
    from .remote_config import max_streams

    fed_streams = _int_setting("FEDERATION_MAX_STREAMS", 32, 1, 256)
    fed_handshakes = _int_setting("FEDERATION_MAX_HANDSHAKES", 8, 1, 64)
    return min(
        1024, max(96, max_streams() + fed_streams + fed_handshakes + max_bridges())
    )


def wake_remote_connector() -> None:
    if _wake_event is not None:
        _wake_event.set()


def notify_relay_secrets_changed() -> None:
    global _digest_sync_version
    _digest_sync_version += 1
    if _digest_sync_event is not None:
        _digest_sync_event.set()
    wake_remote_connector()


def notify_wp_agent_relay_secrets_changed() -> None:
    notify_relay_secrets_changed()


STATE: dict = {
    "connected": False,
    "configured": False,
    "stage": "disabled",
    "last_error": None,
    "last_error_at": None,
    "bridge_failures": 0,
    "last_bridge_error": None,
    "last_bridge_error_at": None,
}
_SKIP_LOG_INTERVAL = 60.0


def remote_app():
    from fastapi import FastAPI

    from ..infrastructure.errors.request_validation import (
        register_request_validation_errors,
    )
    from ..infrastructure.middleware.body_size import BodySizeLimitMiddleware
    from .remote_profile import remote_profile_router
    from .remote_routes import remote_router, remote_token_router

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    register_request_validation_errors(app)
    app.state.remote_browser = True
    app.router.routes.extend(
        r for r in remote_router.routes if r.path != "/browser/remote/bootstrap"
    )
    app.include_router(remote_token_router)
    app.include_router(remote_profile_router)
    from ..federation.serve import federation_stream_router

    app.include_router(federation_stream_router)
    from ..wp_agent.stream import wp_agent_stream_router

    app.include_router(wp_agent_stream_router)

    @app.middleware("http")
    async def bounds(request, call_next):
        from fastapi.responses import JSONResponse

        try:
            length = int(request.headers.get("content-length", "0"))
        except ValueError:
            return JSONResponse({"error": "request_too_large"}, status_code=413)
        if request.headers.get("transfer-encoding") or length > 16384:
            return JSONResponse({"error": "request_too_large"}, status_code=413)
        response = await call_next(request)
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
        json_paths={
            "/browser/remote/call-hit",
            "/browser/remote/call-state",
            "/browser/remote/posture",
            "/agent/v1/enroll",
            "/agent/v1/reenroll",
        },
        path_limits={
            "/browser/remote/posture": 4096,
            "/agent/v1/enroll": 16384,
            "/agent/v1/reenroll": 16384,
        },
    )
    return app


def _note_error(code: str) -> None:
    STATE["last_error"] = code
    STATE["last_error_at"] = datetime.now(UTC).isoformat(timespec="seconds")


def _note_bridge_failure(exc: BaseException) -> None:
    STATE["bridge_failures"] = STATE.get("bridge_failures", 0) + 1
    STATE["last_bridge_error"] = _error_code(exc)
    STATE["last_bridge_error_at"] = datetime.now(UTC).isoformat(timespec="seconds")


def _needs_registration(code: str) -> bool:
    return code.startswith("registration_refused") or code == "relay_refused_401"


def _error_code(exc: BaseException) -> str:
    from .remote_transport import RegistrationRefused

    if isinstance(exc, RegistrationRefused):
        return exc.code
    if isinstance(exc, aiohttp.WSServerHandshakeError):
        return f"relay_refused_{exc.status}"
    if isinstance(exc, aiohttp.ClientSSLError | ssl.SSLError):
        return "tls_failed"
    if isinstance(exc, asyncio.TimeoutError | TimeoutError):
        return "relay_timeout"
    if isinstance(exc, aiohttp.ClientConnectorError | OSError):
        return "relay_unreachable"
    return type(exc).__name__


async def _channel_wanted(settings) -> bool:
    if settings.requested_enabled:
        return True
    try:
        from ..federation.relays import uses_router_relay

        if await asyncio.to_thread(uses_router_relay):
            return True
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..core.config import WPAgentConfig

        if WPAgentConfig().WP_AGENT_ENABLED:
            from ..wp_agent.store import has_active_relay_agents

            return await has_active_relay_agents()
    except Exception:  # noqa: BLE001
        return False
    return False


async def bridge(session, base, config, connection_id, port):
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", connection_id):
        return
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(LOOPBACK_HOST, port), 5
    )
    try:
        async with session.ws_connect(
            f"{base}/attach/{config['channel']}/{connection_id}",
            headers={"Authorization": "Bearer " + config["connector_secret"]},
            max_msg_size=65537,
            compress=0,
            heartbeat=25,
            timeout=aiohttp.ClientWSTimeout(ws_close=2),
        ) as ws:

            async def upload():
                async for message in ws:
                    if (
                        message.type != aiohttp.WSMsgType.BINARY
                        or len(message.data) > 65536
                    ):
                        break
                    writer.write(message.data)
                    await asyncio.wait_for(writer.drain(), 10)

            async def download():
                while data := await reader.read(32768):
                    await asyncio.wait_for(ws.send_bytes(data), 10)

            tasks = [asyncio.create_task(f()) for f in (upload, download)]
            try:
                await asyncio.wait(
                    tasks, timeout=3600, return_when=asyncio.FIRST_COMPLETED
                )
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        writer.close()
        await writer.wait_closed()


def _effective_relay_url(settings) -> str:
    if settings.requested_enabled:
        return settings.relay_url
    try:
        from ..federation.relays import uses_router_relay

        if uses_router_relay():
            return settings.relay_url
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..core.config import WPAgentConfig, resolve_wp_agent_relay_url

        if WPAgentConfig().WP_AGENT_ENABLED:
            wp_relay = resolve_wp_agent_relay_url()
            if wp_relay.startswith("wss://"):
                return wp_relay
    except Exception:  # noqa: BLE001
        pass
    return settings.relay_url


async def _extra_client_digests() -> tuple[str, ...]:
    digests: set[str] = set()
    try:
        from ..core.config import WPAgentConfig

        if WPAgentConfig().WP_AGENT_ENABLED:
            from ..wp_agent.store import active_relay_secret_digests

            digests.update(await active_relay_secret_digests())
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..federation import relays as federation_relays

        digests.update(await federation_relays.active_router_relay_digests())
    except Exception:  # noqa: BLE001
        pass
    return tuple(sorted(digests))


async def _register_for_connector(
    config, settings, effective_relay: str, extra_clients: tuple[str, ...]
) -> None:
    from .remote_transport import register_transport

    kwargs: dict = {}
    if effective_relay != settings.relay_url:
        kwargs["relay"] = effective_relay
    if extra_clients:
        kwargs["extra_client_digests"] = extra_clients
    await register_transport(config, **kwargs)


async def _serve_channel(
    session,
    settings,
    config,
    port,
    active: set,
    effective_relay: str | None = None,
) -> None:
    global _digest_sync_event
    from ..core.database import db
    from .remote_config import TRANSPORT_KEY, get_settings

    relay_base = effective_relay or settings.relay_url
    known_extra = list(await _extra_client_digests())
    seen_version = _digest_sync_version
    loop = asyncio.get_running_loop()
    last_reconcile = loop.time()
    sync_event = asyncio.Event()
    _digest_sync_event = sync_event
    skipped_at = 0.0
    try:
        async with session.ws_connect(
            f"{relay_base}/connector/{config['channel']}",
            headers={"Authorization": "Bearer " + config["connector_secret"]},
            max_msg_size=4096,
            compress=0,
            heartbeat=25,
        ) as ws:
            STATE["connected"] = True
            STATE["stage"] = "connected"
            STATE["last_error"] = None
            _logger.info("remote connector attached to the relay")
            while True:
                current = await get_settings()
                if (
                    not await _channel_wanted(current)
                    or _effective_relay_url(current) != relay_base
                    or await db.get(TRANSPORT_KEY) != config
                ):
                    _logger.info("remote connector detaching: transport changed")
                    return
                now_mono = loop.time()
                if (
                    _digest_sync_version != seen_version
                    or now_mono - last_reconcile >= _DIGEST_RECONCILE_INTERVAL
                ):
                    seen_version = _digest_sync_version
                    last_reconcile = now_mono
                    sync_event.clear()
                    current_extra = list(await _extra_client_digests())
                    if current_extra != known_extra:
                        try:
                            await _register_for_connector(
                                config, current, relay_base, tuple(current_extra)
                            )
                        except Exception as exc:  # noqa: BLE001
                            _logger.warning(
                                "remote connector client digest sync failed: %s",
                                _error_code(exc),
                            )
                        else:
                            known_extra = current_extra
                recv_task = asyncio.create_task(ws.receive())
                sync_task = asyncio.create_task(sync_event.wait())
                try:
                    done, pending = await asyncio.wait(
                        {recv_task, sync_task},
                        timeout=5,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    if not done:
                        continue
                    if recv_task not in done:
                        continue
                    message = recv_task.result()
                except TimeoutError:
                    continue
                if message.type != aiohttp.WSMsgType.TEXT:
                    _note_error("relay_closed")
                    return
                try:
                    announcement = json.loads(message.data)
                except ValueError:
                    announcement = None
                if not isinstance(announcement, dict) or set(announcement) != {
                    "connection"
                }:
                    _note_error("relay_protocol")
                    continue
                limit = max_bridges()
                if len(active) >= limit:
                    now = time.monotonic()
                    if now - skipped_at > _SKIP_LOG_INTERVAL:
                        skipped_at = now
                        _logger.warning(
                            "remote connector at %d bridges: announcement skipped",
                            limit,
                        )
                    continue
                task = asyncio.create_task(
                    bridge(
                        session,
                        relay_base,
                        config,
                        announcement["connection"],
                        port,
                    )
                )
                active.add(task)

                def finished(t):
                    active.discard(t)
                    if t.cancelled():
                        return
                    if (exc := t.exception()) is not None:
                        _note_bridge_failure(exc)

                task.add_done_callback(finished)
    finally:
        if _digest_sync_event is sync_event:
            _digest_sync_event = None


async def _reject_relay_redirect(_session, _context, _params):
    raise aiohttp.ClientConnectionError("Relay upgrade redirected")


async def run_connector(port):
    global _wake_event
    from ..core.database import db
    from .remote_config import TRANSPORT_KEY, get_settings
    from .remote_transport import (
        ensure_transport,
        relay_tls_context,
    )

    _wake_event = asyncio.Event()
    backoff = 2
    relay_tls = relay_tls_context()
    trace = aiohttp.TraceConfig()
    trace.on_request_redirect.append(_reject_relay_redirect)
    registered: dict | None = None
    while True:
        active: set = set()
        stage = "disabled"
        try:
            settings = await get_settings()
            wanted = await _channel_wanted(settings)
            if wanted:
                await ensure_transport()
            config = await db.get(TRANSPORT_KEY)
            STATE["configured"] = bool(config)
            if not wanted or not config:
                STATE["stage"] = "disabled"
                registered = None
                try:
                    await asyncio.wait_for(_wake_event.wait(), timeout=5)
                except TimeoutError:
                    pass
                _wake_event.clear()
                continue
            effective_relay = _effective_relay_url(settings)
            extra_clients = await _extra_client_digests()
            enrolment = {
                **config,
                "relay_url": effective_relay,
                "extra_clients": extra_clients,
            }
            if registered != enrolment:
                stage = "registering"
                STATE["stage"] = stage
                await _register_for_connector(
                    config, settings, effective_relay, extra_clients
                )
                registered = enrolment
            stage = "connecting"
            STATE["stage"] = stage
            connect_timeout = _int_setting(
                "BROWSER_REMOTE_CONNECT_TIMEOUT_SECONDS", 10, 3, 120
            )
            async with aiohttp.ClientSession(
                connector=aiohttp.TCPConnector(ssl=relay_tls),
                trace_configs=[trace],
                timeout=aiohttp.ClientTimeout(
                    total=None,
                    connect=connect_timeout,
                    sock_connect=connect_timeout,
                    sock_read=connect_timeout,
                ),
            ) as session:
                if effective_relay != settings.relay_url:
                    await _serve_channel(
                        session, settings, config, port, active, effective_relay
                    )
                else:
                    await _serve_channel(session, settings, config, port, active)
                backoff = 2
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            code = _error_code(exc)
            _note_error(code)
            STATE["stage"] = "retrying"
            if _needs_registration(code):
                registered = None
            _logger.warning("remote connector %s failed: %s", stage, code)
        finally:
            if STATE["connected"]:
                backoff = 2
            STATE["connected"] = False
            for task in active:
                task.cancel()
            await asyncio.gather(*active, return_exceptions=True)
        await asyncio.sleep(backoff)
        backoff = min(60, backoff * 2)


async def start_remote_connector():
    global _task, _server, _listener_task, _socket
    from ..core.admin_state import is_admin_configured
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT or not await is_admin_configured():
        return False
    if _task and not _task.done():
        return True
    import uvicorn

    from ..certificates.household_cert import household_tls_files
    from ..certificates.ssl_manager import STRICT_CIPHER_SUITES, STRICT_TLS_GROUPS
    from .listener import _server_class, _signals_can_be_left_alone

    if not _signals_can_be_left_alone():
        return False
    _socket = socket.socket()
    _socket.bind((LOOPBACK_HOST, 0))
    _socket.listen(64)
    _socket.setblocking(False)
    cert_file, key_file = household_tls_files()
    from ..infrastructure.middleware.http_protocol import BoundedHTTPProtocol

    config = uvicorn.Config(
        remote_app(),
        lifespan="off",
        access_log=False,
        proxy_headers=False,
        http=BoundedHTTPProtocol,
        ssl_certfile=cert_file,
        ssl_keyfile=key_file,
        ssl_ciphers=STRICT_CIPHER_SUITES,
        ws_max_size=65536,
        ws_per_message_deflate=False,
        timeout_keep_alive=5,
        limit_concurrency=_listener_concurrency(),
    )
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    config.ssl.options |= ssl.OP_NO_COMPRESSION
    with contextlib.suppress(Exception):
        config.ssl.set_groups(STRICT_TLS_GROUPS)
    from ..certificates.household_cert import register_household_context
    from ..certificates.ssl_manager import apply_http_alpn

    apply_http_alpn(config.ssl)
    register_household_context(config.ssl)
    _server = _server_class()(config)
    _listener_task = asyncio.create_task(_server.serve(sockets=[_socket]))
    for _ in range(100):
        if _server.started:
            port = _socket.getsockname()[1]
            _task = asyncio.create_task(run_connector(port))
            _start_federation(port)
            return True
        if _listener_task.done():
            await _listener_task
            return False
        await asyncio.sleep(0.05)
    await stop_remote_connector()
    return False


def _start_federation(port: int) -> None:
    try:
        from ..federation import gateway, relays

        relays.start(port)
        gateway.start()
    except Exception as exc:  # noqa: BLE001
        _logger.warning("router federation did not start: %s", type(exc).__name__)


async def stop_remote_connector():
    global _task, _server, _listener_task, _socket
    with contextlib.suppress(Exception):
        from ..federation import gateway, relays

        await gateway.stop()
        await relays.stop()
    if _task:
        _task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _task
    if _server:
        _server.should_exit = True
    if _listener_task:
        try:
            await asyncio.wait_for(_listener_task, 5)
        except TimeoutError:
            _listener_task.cancel()
            await asyncio.gather(_listener_task, return_exceptions=True)
    if _socket:
        _socket.close()
    _task = _server = _listener_task = _socket = None
