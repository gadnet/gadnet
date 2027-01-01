import asyncio
import os
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import cast

from ...infrastructure.logging.logger_factory import get_module_logger

IS_UNIX = sys.platform != "win32"

_PID_DIR_DEFAULT = "/var/run/gadnet"
_TERMINATION_GRACE_SECONDS = 5.0
_RC_SERVICE_GUARD_DENIED = False


def _resolve_pid_tracking_dir() -> Path:
    try:
        from ...core.config import _get_system_value

        run_dir = _get_system_value("GADNET_RUN_DIR", _PID_DIR_DEFAULT)
    except Exception:
        run_dir = _PID_DIR_DEFAULT
    candidates = [Path.cwd() / ".gadnet"]
    if IS_UNIX:
        candidates = [Path(run_dir), Path("/var/run"), *candidates]
    for candidate in candidates:
        try:
            if not candidate.exists():
                candidate.mkdir(parents=True, exist_ok=True)
            if os.access(candidate, os.W_OK):
                return candidate
        except OSError:
            continue
    return candidates[-1]


PID_TRACKING_DIR = _resolve_pid_tracking_dir()

CHILDREN_PID_FILE = (
    PID_TRACKING_DIR / f"{os.environ.get('RC_SVCNAME') or 'gadnet'}-children.pids"
)


class SubprocessManager:

    def __init__(self):
        self._processes: dict[int, dict] = {}
        self._lock = threading.Lock()
        self._pending_starts: set[asyncio.Future[None]] = set()
        self._shutdown_task: asyncio.Task[None] | None = None

    # pylint: disable=no-member
    def register_process(
        self, process: asyncio.subprocess.Process, cmd: list[str]
    ) -> None:
        if process.pid is None:
            get_module_logger(__name__).warning(
                "Attempted to register process with no PID"
            )
            return

        with self._lock:
            self._processes[process.pid] = {
                "pid": process.pid,
                "process": process,
                "started_at": datetime.now(),
                "reaped": False,
            }

        get_module_logger(__name__).debug("Registered subprocess: PID=%s", process.pid)
        self._save_pids_to_file()

    def unregister_process(self, pid: int) -> None:
        with self._lock:
            if pid in self._processes:
                del self._processes[pid]
                get_module_logger(__name__).debug(f"Unregistered subprocess: PID={pid}")
                self._save_pids_to_file()

    async def run_with_timeout(
        self,
        cmd: list[str],
        timeout: float = 30.0,
        input_data: bytes | None = None,
        **kwargs,
    ) -> tuple[int, bytes, bytes]:
        global _RC_SERVICE_GUARD_DENIED
        from .privileged import guard_privileged_argv

        guarded, guarded_input, guard = guard_privileged_argv(cmd, input_data)
        if guard is None or _RC_SERVICE_GUARD_DENIED:
            return await self._run_once(cmd, timeout, input_data, **kwargs)
        code, stdout, stderr = await self._run_once(
            guarded, timeout, guarded_input, **kwargs
        )
        if code == 1 and b"doas: Operation not permitted" in stderr:
            _RC_SERVICE_GUARD_DENIED = True
            get_module_logger(__name__).warning(
                "SA-20: doas refused %s; running %s directly until the "
                "doas policy is updated",
                os.path.basename(guard),
                os.path.basename(cmd[1]),
            )
            return await self._run_once(cmd, timeout, input_data, **kwargs)
        return code, stdout, stderr

    async def _run_once(
        self,
        cmd: list[str],
        timeout: float = 30.0,
        input_data: bytes | None = None,
        **kwargs,
    ) -> tuple[int, bytes, bytes]:
        quiet_timeout: bool = bool(kwargs.pop("quiet_timeout", False))

        get_module_logger(__name__).debug(
            "Executing subprocess with timeout=%ss", timeout
        )

        if "stdout" not in kwargs:
            kwargs["stdout"] = asyncio.subprocess.PIPE
        if "stderr" not in kwargs:
            kwargs["stderr"] = asyncio.subprocess.PIPE

        if input_data is not None and "stdin" not in kwargs:
            kwargs["stdin"] = asyncio.subprocess.PIPE

        if self._shutdown_task is not None:
            raise RuntimeError("Cannot start a subprocess during shutdown")
        starting = asyncio.get_running_loop().create_future()
        self._pending_starts.add(starting)
        try:
            process = await asyncio.create_subprocess_exec(*cmd, **kwargs)
            self.register_process(process, cmd)
        finally:
            self._pending_starts.remove(starting)
            if not starting.done():
                starting.set_result(None)
        communication = asyncio.create_task(process.communicate(input=input_data))
        try:
            async with asyncio.timeout(timeout):
                stdout, stderr = await asyncio.shield(communication)
            get_module_logger(__name__).debug(
                "Command completed: PID=%s, return_code=%s",
                process.pid,
                process.returncode,
            )
            return cast("int", process.returncode), stdout, stderr
        except (TimeoutError, asyncio.CancelledError) as error:
            if isinstance(error, TimeoutError):
                logger = get_module_logger(__name__)
                log = logger.debug if quiet_timeout else logger.error
                log("Subprocess PID=%s timed out after %ss", process.pid, timeout)
            await self._finish_process_cleanup(process, communication)
            raise
        finally:
            self.unregister_process(process.pid)

    @classmethod
    async def _finish_process_cleanup(
        cls,
        process: asyncio.subprocess.Process,
        communication: asyncio.Task[tuple[bytes, bytes]],
    ) -> None:
        cleanup = asyncio.create_task(cls._stop_and_reap(process, communication))
        await cls._wait_for_cleanup(cleanup)

    @staticmethod
    async def _wait_for_cleanup(cleanup: asyncio.Task[None]) -> None:
        cancellation = None
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError as error:
                cancellation = error
        cleanup.result()
        if cancellation is not None:
            raise cancellation

    @staticmethod
    async def _stop_and_reap(
        process: asyncio.subprocess.Process,
        communication: asyncio.Task[tuple[bytes, bytes]],
    ) -> None:
        await SubprocessManager._signal_process(process, force=False)
        try:
            await asyncio.wait_for(
                asyncio.shield(communication), timeout=_TERMINATION_GRACE_SECONDS
            )
        except TimeoutError:
            get_module_logger(__name__).warning(
                "PID=%s exceeded the termination grace period, requesting forced exit",
                process.pid,
            )
            await SubprocessManager._signal_process(process, force=True)
            await communication

    @staticmethod
    async def _signal_process(
        process: asyncio.subprocess.Process, *, force: bool
    ) -> None:
        if process.returncode is not None:
            return
        try:
            if force:
                process.kill()
            else:
                process.terminate()
        except ProcessLookupError:
            return
        except PermissionError:
            from .privileged import priv_kill_async

            try:
                await priv_kill_async(
                    process.pid, force=force, timeout=_TERMINATION_GRACE_SECONDS
                )
            except Exception as error:
                get_module_logger(__name__).warning(
                    "gadnet-priv could not signal PID=%s (force=%s): %s",
                    process.pid,
                    force,
                    error,
                )

    def _save_pids_to_file(self) -> None:
        try:
            with open(CHILDREN_PID_FILE, "w") as f:
                f.write(f"# Gadnet child process PIDs - {datetime.now().isoformat()}\n")
                f.writelines(f"{pid}\n" for pid in self._processes)
        except Exception as e:
            get_module_logger(__name__).debug(f"Could not save PIDs to file: {e}")

    async def cleanup_all(self) -> None:
        if self._shutdown_task is None:
            self._shutdown_task = asyncio.create_task(
                self._shutdown_tracked_processes()
            )
        await self._wait_for_cleanup(self._shutdown_task)

    async def _shutdown_tracked_processes(self) -> None:
        try:
            if self._pending_starts:
                await asyncio.gather(*self._pending_starts)
            with self._lock:
                processes = [info["process"] for info in self._processes.values()]
            if not processes:
                return
            remaining = await self._shutdown_phase(processes, force=False)
            remaining = await self._shutdown_phase(remaining, force=True)
            if remaining:
                get_module_logger(__name__).error(
                    "Subprocesses still active after shutdown: %s",
                    [process.pid for process in remaining],
                )
            self._retire_exited_processes(processes)
        finally:
            self._shutdown_task = None

    @classmethod
    async def _shutdown_phase(
        cls, processes: list[asyncio.subprocess.Process], *, force: bool
    ) -> list[asyncio.subprocess.Process]:
        active = [process for process in processes if process.returncode is None]
        if not active:
            return []
        await asyncio.gather(
            *(cls._signal_process(process, force=force) for process in active)
        )
        try:
            async with asyncio.timeout(_TERMINATION_GRACE_SECONDS):
                await asyncio.gather(*(process.wait() for process in active))
        except TimeoutError:
            pass
        return [process for process in active if process.returncode is None]

    def _retire_exited_processes(
        self, processes: list[asyncio.subprocess.Process]
    ) -> None:
        with self._lock:
            for process in processes:
                entry = self._processes.get(process.pid)
                if (
                    entry
                    and entry["process"] is process
                    and process.returncode is not None
                ):
                    del self._processes[process.pid]
            if self._processes:
                self._save_pids_to_file()
                return
            try:
                CHILDREN_PID_FILE.unlink(missing_ok=True)
            except OSError as error:
                get_module_logger(__name__).debug(
                    "Cannot remove child PID file: %s", error
                )


_subprocess_manager: SubprocessManager | None = None
_manager_lock = threading.Lock()


def get_subprocess_manager() -> SubprocessManager:
    global _subprocess_manager

    if _subprocess_manager is None:
        with _manager_lock:
            if _subprocess_manager is None:
                _subprocess_manager = SubprocessManager()

    return _subprocess_manager


async def run_command_with_timeout(
    cmd: list[str], timeout: float = 30.0, input_data: bytes | None = None, **kwargs
) -> tuple[int, bytes, bytes]:
    return await get_subprocess_manager().run_with_timeout(
        cmd, timeout, input_data=input_data, **kwargs
    )


async def cleanup_subprocesses() -> None:
    await get_subprocess_manager().cleanup_all()
