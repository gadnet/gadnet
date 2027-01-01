from __future__ import annotations

import asyncio
import logging
import signal
import sys
from unittest.mock import AsyncMock

import pytest

from api.core.exceptions import NetworkError, ValidationError
from api.infrastructure.system import subprocess_manager
from api.infrastructure.system.command_executor import CommandExecutor
from api.infrastructure.system.privileged import priv_command_argv

_ARPING = ["arping", "-D", "-c", "1", "-w", "1", "-I", "br-lan", "192.168.1.9"]


@pytest.mark.asyncio
@pytest.mark.parametrize("prefix", [[], ["doas"]])
async def test_executor_uses_configured_wrapper(monkeypatch, prefix):
    run = AsyncMock(return_value=(0, b"listing", b""))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)

    result = await CommandExecutor.execute_validated_command(
        [*prefix, "/sbin/ip", "link", "show"], command_type="network"
    )

    run.assert_awaited_once_with(
        priv_command_argv("ip", "link", "show"), timeout=30, quiet_timeout=False
    )
    assert result.safe_command == "ip"
    assert result.stdout == "listing"


@pytest.mark.asyncio
async def test_invalid_argv_is_rejected_even_when_execution_errors_are_ignored(
    monkeypatch,
):
    run = AsyncMock()
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)

    with pytest.raises(ValidationError, match="validation failed"):
        await CommandExecutor.execute_validated_command([], ignore_errors=True)
    run.assert_not_awaited()


@pytest.mark.asyncio
async def test_command_diagnostics_keep_arguments_and_stderr_out_of_logs(
    monkeypatch, caplog
):
    argument = "br-example"
    diagnostic = "Permission denied: internal-example-detail"
    run = AsyncMock(return_value=(1, b"", diagnostic.encode()))
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)
    argv = ["ip", "link", "show", argument]
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(NetworkError, match=r"exit 1.*permission denied") as error:
            await CommandExecutor.execute_validated_command(
                argv, command_type="network"
            )
        tolerated = await CommandExecutor.execute_validated_command(
            argv, command_type="network", ignore_errors=True
        )

    assert argument not in str(error.value)
    assert "internal-example-detail" not in str(error.value)
    assert argument not in caplog.text
    assert "internal-example-detail" not in caplog.text
    assert tolerated.stderr == diagnostic
    assert tolerated.safe_command == "ip"


@pytest.mark.asyncio
async def test_timeout_with_ignore_errors_is_quiet(monkeypatch, caplog):
    async def _raise_timeout(*_args, **_kwargs):
        raise TimeoutError()

    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", _raise_timeout)

    with caplog.at_level(logging.DEBUG):
        result = await CommandExecutor.execute_validated_command(
            cmd=_ARPING,
            command_type="network",
            ignore_errors=True,
            timeout_seconds=2,
        )

    assert result.return_code == 124
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert (
        not errors
    ), f"best-effort timeout logged at ERROR: {[r.message for r in errors]}"


@pytest.mark.asyncio
async def test_run_command_accepts_quiet_timeout_kwarg():
    rc, _stdout, _stderr = await subprocess_manager.run_command_with_timeout(
        [sys.executable, "-c", "pass"], timeout=10.0, quiet_timeout=True
    )
    assert rc == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True], ids=["timeout", "cancellation"])
async def test_interrupted_command_is_reaped_before_unregister(monkeypatch, cancel):
    manager = subprocess_manager.SubprocessManager()
    monkeypatch.setattr(manager, "_save_pids_to_file", lambda: None)
    started = asyncio.Event()
    cleanup_started = asyncio.Event()
    allow_cleanup = asyncio.Event()
    children = []
    register = manager.register_process
    stop = manager._stop_and_reap

    def register_child(process, cmd):
        register(process, cmd)
        children.append(process)
        started.set()

    async def stop_child(process, communication):
        cleanup_started.set()
        await allow_cleanup.wait()
        await stop(process, communication)

    monkeypatch.setattr(manager, "register_process", register_child)
    monkeypatch.setattr(
        subprocess_manager.SubprocessManager, "_stop_and_reap", staticmethod(stop_child)
    )
    task = asyncio.create_task(
        manager.run_with_timeout(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=10 if cancel else 0.05,
            quiet_timeout=True,
        )
    )
    try:
        await asyncio.wait_for(started.wait(), 2)
        child = children[0]
        if cancel:
            task.cancel()
        await asyncio.wait_for(cleanup_started.wait(), 2)
        if cancel:
            task.cancel()
            await asyncio.sleep(0)
        assert not task.done()
        assert child.pid in manager._processes

        allow_cleanup.set()
        expected_error = asyncio.CancelledError if cancel else TimeoutError
        with pytest.raises(expected_error):
            await task
        assert child.returncode is not None
        assert child.pid not in manager._processes
    finally:
        allow_cleanup.set()
        for child in children:
            if child.returncode is None:
                try:
                    child.kill()
                except ProcessLookupError:
                    pass
        await asyncio.gather(task, return_exceptions=True)
        for child in children:
            await child.wait()


@pytest.mark.asyncio
@pytest.mark.parametrize("signal_allowed", [True, False])
async def test_shutdown_shares_cleanup_and_keeps_unreaped_processes(
    monkeypatch, tmp_path, signal_allowed
):
    manager = subprocess_manager.SubprocessManager()
    pid_file = tmp_path / "children.pids"
    monkeypatch.setattr(subprocess_manager, "CHILDREN_PID_FILE", pid_file)
    monkeypatch.setattr(subprocess_manager, "_TERMINATION_GRACE_SECONDS", 0.05)
    start_requested = asyncio.Event()
    release_start = asyncio.Event()
    signal_started = asyncio.Event()
    release_signal = asyncio.Event()
    register = manager.register_process
    signal_process = manager._signal_process
    spawn = asyncio.create_subprocess_exec
    signals = []
    children = []

    def register_child(process, cmd):
        register(process, cmd)
        children.append(process)

    async def spawn_child(*cmd, **kwargs):
        start_requested.set()
        await release_start.wait()
        return await spawn(*cmd, **kwargs)

    async def signal_child(process, *, force):
        signals.append(force)
        signal_started.set()
        await release_signal.wait()
        if signal_allowed:
            await signal_process(process, force=force)

    monkeypatch.setattr(manager, "register_process", register_child)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn_child)
    monkeypatch.setattr(
        subprocess_manager.SubprocessManager,
        "_signal_process",
        staticmethod(signal_child),
    )
    command = [sys.executable, "-c", "import time; time.sleep(30)", "example-argument"]
    running = asyncio.create_task(manager.run_with_timeout(command))
    shutdowns = []
    try:
        await asyncio.wait_for(start_requested.wait(), 5)
        shutdowns.append(asyncio.create_task(manager.cleanup_all()))
        await asyncio.sleep(0)
        assert not shutdowns[0].done()
        release_start.set()
        await asyncio.wait_for(signal_started.wait(), 5)
        assert "example-argument" not in pid_file.read_text()
        shutdowns.append(asyncio.create_task(manager.cleanup_all()))
        shutdowns[0].cancel()
        await asyncio.sleep(0)
        assert signals == [False]
        assert all(not task.done() for task in shutdowns)
        with pytest.raises(RuntimeError, match="during shutdown"):
            await manager.run_with_timeout(command)

        release_signal.set()
        await shutdowns[1]
        with pytest.raises(asyncio.CancelledError):
            await shutdowns[0]
        child = children[0]
        if signal_allowed:
            await running
            assert child.returncode is not None
            assert not pid_file.exists()
        else:
            assert signals == [False, True]
            assert child.returncode is None
            assert child.pid in manager._processes
            assert str(child.pid) in pid_file.read_text()
    finally:
        release_start.set()
        release_signal.set()
        for child in children:
            if child.returncode is None:
                try:
                    child.kill()
                except ProcessLookupError:
                    pass
        await asyncio.gather(running, *shutdowns, return_exceptions=True)
        for child in children:
            await child.wait()


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform == "win32", reason="Requires POSIX signal behavior")
async def test_cancelled_command_escalates_when_child_ignores_sigterm(
    monkeypatch, tmp_path
):
    manager = subprocess_manager.SubprocessManager()
    monkeypatch.setattr(manager, "_save_pids_to_file", lambda: None)
    monkeypatch.setattr(subprocess_manager, "_TERMINATION_GRACE_SECONDS", 0.05)
    ready = tmp_path / "child-ready"
    command = [
        sys.executable,
        "-c",
        "import signal, sys, time; from pathlib import Path; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "Path(sys.argv[1]).touch(); time.sleep(30)",
        str(ready),
    ]
    task = asyncio.create_task(manager.run_with_timeout(command))
    try:
        async with asyncio.timeout(5):
            while not ready.exists():
                await asyncio.sleep(0.02)
        assert len(manager._processes) == 1
        entry = next(iter(manager._processes.values()))

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert entry["process"].returncode == -signal.SIGKILL
        assert not manager._processes
    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def test_station_dump_needs_no_privilege():
    from api.infrastructure.system.command_executor import CommandExecutor as Executor

    dump = ["iw", "dev", "wlan0", "station", "dump"]
    assert Executor._resolve_command(dump, "network")[0] == [
        "/usr/sbin/iw",
        *dump[1:],
    ]
    assert Executor._resolve_command(["iw", "dev"], "network")[0][0] == "doas"
