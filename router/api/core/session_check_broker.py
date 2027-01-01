from __future__ import annotations

import asyncio
import importlib
import logging
import os
import stat
import time
from pathlib import Path

from aiohttp import web

from api.project_paths import PROJECT_ROOT

_logger = logging.getLogger(__name__)


class SessionCheckBroker:
    def __init__(
        self, run_dir: Path | None = None, watch_paths: tuple[Path, ...] | None = None
    ):
        self.run_dir = run_dir or Path(os.environ.get("GADNET_RUN_DIR", "/run/gadnet"))
        self.socket = self.run_dir / "session-checker.sock"
        self.execution_lock = self.run_dir / "session-checker-execution.lock"
        checker_path = (
            PROJECT_ROOT / "router/scripts/maintenance/runtime/check_active_sessions.py"
        )
        if not checker_path.is_file():
            checker_path = PROJECT_ROOT / "scripts/maintenance/check_active_sessions.py"
        self._checker_module = ".".join(
            checker_path.relative_to(PROJECT_ROOT).with_suffix("").parts
        )
        self.watch_paths = (
            watch_paths
            if watch_paths is not None
            else (
                Path("/etc/gadnet/config.env"),
                Path("/etc/gadnet/system.conf"),
                Path(__file__),
                checker_path,
            )
        )
        self.basis = self._signature()
        self.runner: web.AppRunner | None = None
        self.socket_identity: tuple[int, int] | None = None
        self.measurements = {
            "completed": 0.0,
            "failed": 0.0,
            "wall_seconds": 0.0,
            "process_cpu_seconds": 0.0,
        }

    def _signature(self) -> tuple:
        rows = []
        for path in self.watch_paths:
            try:
                info = path.stat()
                rows.append(
                    (
                        info.st_dev,
                        info.st_ino,
                        info.st_size,
                        info.st_mtime_ns,
                        info.st_ctime_ns,
                    )
                )
            except OSError:
                rows.append(None)
        return tuple(rows)

    async def _checks(self) -> None:
        checker = importlib.import_module(self._checker_module)
        await checker.init_db()
        if await checker.check_session_schedule_compliance() is False:
            raise RuntimeError("Session compliance check was incomplete")
        if await checker.cleanup_stale_data() is False:
            raise RuntimeError("Stale session cleanup was incomplete")

    async def _handle(self, request: web.Request) -> web.Response:
        import fcntl

        if request.content_length not in (None, 0) or self._signature() != self.basis:
            return web.Response(status=503)
        try:
            descriptor = os.open(
                self.execution_lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
            )
        except OSError:
            return web.Response(status=503)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                return web.Response(status=503)
            os.fchmod(descriptor, 0o600)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return web.Response(status=503)
            started, cpu = time.perf_counter(), time.process_time()
            completed = False
            try:
                await self._checks()
                if self._signature() != self.basis:
                    return web.Response(status=503)
                completed = True
                return web.Response(text="checked")
            except Exception:
                _logger.exception(
                    "Session check failed; cron will run its CLI fallback"
                )
                return web.Response(status=503)
            finally:
                self.measurements["completed" if completed else "failed"] += 1
                self.measurements["wall_seconds"] += time.perf_counter() - started
                self.measurements["process_cpu_seconds"] += time.process_time() - cpu
        finally:
            os.close(descriptor)

    async def start(self) -> None:
        directory = self.run_dir.lstat()
        if (
            not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != os.geteuid()
            or directory.st_mode & 0o022
        ):
            raise RuntimeError("Unsafe session-check runtime directory")
        if self.socket.exists() or self.socket.is_symlink():
            previous = self.socket.lstat()
            if not stat.S_ISSOCK(previous.st_mode) or previous.st_uid != os.geteuid():
                raise RuntimeError("Unsafe existing session-check socket")
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_unix_connection(self.socket), 0.5
                )
            except (ConnectionRefusedError, FileNotFoundError):
                self.socket.unlink(missing_ok=True)
            else:
                writer.close()
                await writer.wait_closed()
                raise RuntimeError("Session-check socket already serves requests")
        app = web.Application(client_max_size=32)
        app.router.add_post("/check", self._handle)
        runner = web.AppRunner(app, access_log=None, shutdown_timeout=10)
        try:
            await runner.setup()
            await web.UnixSite(runner, str(self.socket)).start()
            self.socket.chmod(0o600)
            info = self.socket.stat()
            self.socket_identity = (info.st_dev, info.st_ino)
        except BaseException:
            await runner.cleanup()
            raise
        self.runner = runner

    async def stop(self) -> None:
        if self.runner is not None:
            await self.runner.cleanup()
            self.runner = None
        try:
            info = self.socket.lstat()
        except FileNotFoundError:
            return
        if (info.st_dev, info.st_ino) == self.socket_identity:
            self.socket.unlink()
