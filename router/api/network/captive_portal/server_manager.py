#!/usr/bin/env python3

import asyncio
import contextlib
import traceback
from enum import Enum
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger


class HTTPServerStatus(Enum):

    STOPPED = "stopped"
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    ERROR = "error"


class HTTPServerManager:

    _READY_WAIT_SECONDS = 15.0
    _READY_GIVE_UP_SECONDS = 120.0

    def __init__(self):
        self._server = None
        self._task: asyncio.Task | None = None
        self._watch_task: asyncio.Task | None = None
        self._status = HTTPServerStatus.STOPPED
        self._port = (
            80
        )
        self._host = "0.0.0.0"
        self._app: Any | None = None
        self._bind_failed = False

    @property
    def status(self) -> HTTPServerStatus:
        return self._status

    @property
    def is_running(self) -> bool:
        return self._status == HTTPServerStatus.RUNNING

    async def start(
        self, host: str = "0.0.0.0", port: int = 80, app: Any | None = None
    ) -> bool:
        if self._status == HTTPServerStatus.RUNNING:
            get_module_logger(__name__).warning("HTTP server already running")
            return True

        if self._status in (HTTPServerStatus.STARTING, HTTPServerStatus.STOPPING):
            get_module_logger(__name__).warning("HTTP server is changing state")
            return False

        self._status = HTTPServerStatus.STARTING
        self._host = host
        self._port = port
        self._app = app

        get_module_logger(__name__).info(
            f"🌐 Starting HTTP server on {host}:{port} for captive portal..."
        )
        if app:
            get_module_logger(__name__).info(
                f"   Using app instance: {type(app).__name__}"
            )
        else:
            get_module_logger(__name__).info("   Using dedicated portal app")

        try:
            retries, delay = self._bind_retry_policy()
            for attempt in range(retries + 1):
                self._bind_failed = False
                self._task = asyncio.create_task(
                    self._run_server(), name="http-server-80"
                )

                server_ready = await self._verify_server_listening(port)
                if server_ready or not self._bind_failed or attempt == retries:
                    break
                get_module_logger(__name__).warning(
                    "HTTP server could not bind port %s (attempt %d of %d) - "
                    "retrying in %.0f s",
                    port,
                    attempt + 1,
                    retries + 1,
                    delay,
                )
                self._server = None
                self._status = HTTPServerStatus.STARTING
                await asyncio.sleep(delay)

            if not server_ready and self._task is not None and not self._task.done():
                get_module_logger(__name__).warning(
                    "HTTP server on port %s is still starting - leaving it to "
                    "finish in the background",
                    port,
                )
                self._watch_task = asyncio.create_task(
                    self._await_started(port), name=f"http-server-{port}-ready"
                )
                return False

            if not server_ready:
                get_module_logger(__name__).error(
                    f"❌ HTTP server failed to bind to port {port}"
                )
                self._status = HTTPServerStatus.ERROR
                await self.stop()
                self._status = HTTPServerStatus.ERROR
                return False

            if self._status == HTTPServerStatus.ERROR:
                get_module_logger(__name__).error(
                    "HTTP server failed to start (error status)"
                )
                return False

            self._status = HTTPServerStatus.RUNNING
            get_module_logger(__name__).info(
                f"✅ HTTP server started and verified on {host}:{port}"
            )
            return True

        except Exception as e:
            self._status = HTTPServerStatus.ERROR
            get_module_logger(__name__).error(f"Failed to start HTTP server: {e}")
            get_module_logger(__name__).error(f"   Traceback: {traceback.format_exc()}")
            return False

    @staticmethod
    def _bind_retry_policy() -> tuple[int, float]:
        from ...core.config import _get_system_value

        retries = _get_system_value("CAPTIVE_HTTP_BIND_RETRIES", 6, value_type=int)
        delay = _get_system_value(
            "CAPTIVE_HTTP_BIND_RETRY_SECONDS", 5.0, value_type=float
        )
        return max(0, int(retries)), max(0.0, float(delay))

    async def _verify_server_listening(
        self, port: int, timeout: float | None = None
    ) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + (
            self._READY_WAIT_SECONDS if timeout is None else timeout
        )
        while True:
            await asyncio.sleep(0.5)
            if self._task is None or self._task.done():
                return False
            if self._server is not None and self._server.started:
                return True
            if loop.time() >= deadline:
                break
        get_module_logger(__name__).warning(
            "HTTP server on port %s did not become ready", port
        )
        return False

    async def _await_started(self, port: int) -> None:
        loop = asyncio.get_running_loop()
        give_up_at = loop.time() + self._READY_GIVE_UP_SECONDS
        while self._status == HTTPServerStatus.STARTING:
            if loop.time() >= give_up_at:
                get_module_logger(__name__).error(
                    "HTTP server on port %s never became ready - stopping it", port
                )
                await self.stop()
                self._status = HTTPServerStatus.ERROR
                return
            task = self._task
            if task is None or task.done():
                if self._status == HTTPServerStatus.STARTING:
                    self._status = HTTPServerStatus.ERROR
                get_module_logger(__name__).error(
                    "HTTP server on port %s ended before it became ready", port
                )
                return
            if self._server is not None and self._server.started:
                self._status = HTTPServerStatus.RUNNING
                get_module_logger(__name__).info(
                    "✅ HTTP server on port %s became ready late", port
                )
                return
            await asyncio.sleep(0.5)

    def _build_config(self) -> Any:
        import uvicorn

        from api.infrastructure.middleware.http_protocol import BoundedHTTPProtocol

        from api.network.captive_portal.http_app import http_captive_app

        get_module_logger(__name__).info(
            "   Using http_captive_app (lightweight, no lifespan)"
        )

        return uvicorn.Config(
            app=http_captive_app,
            host=self._host,
            port=self._port,
            log_level="info",
            access_log=True,
            lifespan="off",
            http=BoundedHTTPProtocol,
            limit_concurrency=64,
            proxy_headers=False,
        )

    async def _run_server(self):
        try:
            import uvicorn

            config = self._build_config()

            class PortalServer(uvicorn.Server):
                def capture_signals(self):
                    return contextlib.nullcontext()

                def install_signal_handlers(self):
                    pass

            self._server = PortalServer(config)
            get_module_logger(__name__).info(
                f"   Uvicorn config: host={self._host}, port={self._port}, log_level=info"
            )

            get_module_logger(__name__).info("   Starting uvicorn serve()...")
            await self._server.serve()
            get_module_logger(__name__).info("   Uvicorn serve() completed")

        except asyncio.CancelledError:
            server = self._server
            if server is not None:
                server.should_exit = True
                server.force_exit = True
                with contextlib.suppress(Exception):
                    await server.shutdown()
            self._status = HTTPServerStatus.STOPPED
            get_module_logger(__name__).warning(
                "HTTP server task cancelled on port %s - listener sockets closed",
                self._port,
            )
            raise
        except SystemExit as e:
            get_module_logger(__name__).error("HTTP server startup failed: %s", e)
            self._bind_failed = True
            self._status = HTTPServerStatus.ERROR
        except OSError as e:
            get_module_logger(__name__).error(f"HTTP server OSError: {e}")
            if "Address already in use" in str(e) or e.errno == 98:
                get_module_logger(__name__).error(
                    f"   Port {self._port} is already in use!"
                )
                get_module_logger(__name__).error("   Check: ss -tlnp | grep :80")
                self._bind_failed = True
            self._status = HTTPServerStatus.ERROR
        except Exception as e:
            get_module_logger(__name__).error(f"HTTP server error: {e}")
            get_module_logger(__name__).error(f"   Exception type: {type(e).__name__}")
            get_module_logger(__name__).error(
                f"   Traceback:\n{traceback.format_exc()}"
            )
            self._status = HTTPServerStatus.ERROR
        finally:
            get_module_logger(__name__).info("HTTP server task exiting")
            if self._status not in (HTTPServerStatus.ERROR, HTTPServerStatus.STOPPING):
                self._status = HTTPServerStatus.STOPPED

    async def stop(self, timeout: float = 5.0) -> bool:
        if self._status == HTTPServerStatus.STOPPED:
            get_module_logger(__name__).debug("HTTP server already stopped")
            return True

        if self._status == HTTPServerStatus.STOPPING:
            get_module_logger(__name__).warning("HTTP server is already stopping")
            return False

        self._status = HTTPServerStatus.STOPPING
        get_module_logger(__name__).info("Stopping HTTP server...")

        try:
            if self._server:
                self._server.should_exit = True

            if self._task and not self._task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(self._task), timeout=timeout)
                except TimeoutError:
                    self._server.force_exit = True
                    for request_task in self._server.server_state.tasks:
                        request_task.cancel()
                    self._task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await self._task
                    await self._server.shutdown()
            elif self._task:
                self._task.result()

            self._status = HTTPServerStatus.STOPPED
            self._server = None
            self._task = None

            get_module_logger(__name__).info("HTTP server stopped")
            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Error stopping HTTP server: {e}")
            self._status = HTTPServerStatus.ERROR
            return False

    async def restart(self) -> bool:
        await self.stop()
        await asyncio.sleep(0.5)
        return await self.start(self._host, self._port)


http_server_manager = HTTPServerManager()


async def start_http_server_for_setup(app: Any | None = None) -> bool:
    return await http_server_manager.start(app=app)


async def stop_http_server_after_ca_install() -> bool:
    get_module_logger(__name__).info("Stopping HTTP server - CA certificate installed")
    return await http_server_manager.stop()


async def ensure_captive_http_listener() -> bool:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return False

    try:
        from .. import zone_manager

        needs_portal = any(
            not getattr(z, "internet_access", True) for z in zone_manager.zones.values()
        )
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Captive listener check failed to read zones: {e}"
        )
        return False

    if not needs_portal:
        return False

    if http_server_manager.is_running:
        return True

    if await http_server_manager.start():
        get_module_logger(__name__).info(
            "HTTP captive listener started on port 80 "
            "(isolated zone present — portal reachable for quarantined devices)"
        )
        return True

    if http_server_manager.status == HTTPServerStatus.STARTING:
        get_module_logger(__name__).info(
            "HTTP captive listener still starting on port 80 - readiness is "
            "awaited in the background"
        )
        return False

    get_module_logger(__name__).warning(
        "HTTP captive listener failed to start — quarantined devices will get "
        "connection-refused on their captive-portal probe"
    )
    return False
