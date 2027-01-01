from __future__ import annotations

import asyncio
import sys
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.system import privileged


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kill_error",
    [None, PermissionError(1, "Operation not permitted"), ProcessLookupError()],
)
async def test_timeout_reports_original_cause_and_drains_process(
    monkeypatch, kill_error
):
    released = asyncio.Event()
    drained = asyncio.Event()

    class Process:
        returncode = None

        async def communicate(self, input=None):
            await released.wait()
            self.returncode = 0
            drained.set()
            return b"", b""

        def kill(self):
            if isinstance(kill_error, ProcessLookupError):
                released.set()
            if kill_error is not None:
                raise kill_error
            released.set()

    proc = Process()
    monkeypatch.setattr(
        privileged.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    )
    try:
        with pytest.raises(privileged.PrivilegedOperationError) as exc:
            await asyncio.wait_for(
                privileged._run_async("lbu_commit", [], None, 0.01), 1
            )
        assert exc.value.op == "lbu_commit"
        assert exc.value.returncode == -1
        assert exc.value.stderr == "timeout after 0.01s"
        if isinstance(kill_error, PermissionError):
            assert not drained.is_set()
            assert privileged._BACKGROUND_TASKS
        released.set()
        await asyncio.wait_for(drained.wait(), 1)
        if privileged._BACKGROUND_TASKS:
            await asyncio.gather(*privileged._BACKGROUND_TASKS)
        await asyncio.sleep(0)
        assert not privileged._BACKGROUND_TASKS
    finally:
        released.set()
        tasks = getattr(privileged, "_BACKGROUND_TASKS", set()).copy()
        if tasks:
            await asyncio.gather(*tasks)


@pytest.mark.asyncio
@pytest.mark.parametrize("returncode", [0, 7])
async def test_completed_helper_preserves_result_and_error(monkeypatch, returncode):
    proc = AsyncMock()
    proc.returncode = returncode
    proc.communicate.return_value = (b"result", b"denied")
    monkeypatch.setattr(
        privileged.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    )
    if returncode:
        with pytest.raises(privileged.PrivilegedOperationError) as exc:
            await privileged._run_async("write", ["/allowed"], b"input", 1)
        assert (exc.value.returncode, exc.value.stderr) == (7, "denied")
    else:
        assert (
            await privileged._run_async("write", ["/allowed"], b"input", 1) == b"result"
        )
    proc.communicate.assert_awaited_once_with(input=b"input")
    proc.kill.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("returncode", [0, 7])
async def test_serialized_write_waits_after_timeout_without_losing_stdin(
    monkeypatch, returncode
):
    deadline_elapsed = asyncio.Event()
    finish_write = asyncio.Event()
    proc = AsyncMock()
    proc.returncode = None

    async def write(input=None):
        assert input == b"full document"
        await finish_write.wait()
        proc.returncode = returncode
        return b"result", b"write refused"

    proc.communicate.side_effect = write
    monkeypatch.setattr(
        privileged.get_module_logger(privileged.__name__),
        "warning",
        lambda *_args: deadline_elapsed.set(),
    )
    monkeypatch.setattr(
        privileged.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    )
    task = asyncio.create_task(
        privileged._run_async(
            "write", ["/allowed"], b"full document", 0.01, wait_for_exit_on_timeout=True
        )
    )
    try:
        await asyncio.wait_for(deadline_elapsed.wait(), 2)
        assert not task.done()
        proc.kill.assert_not_called()
        finish_write.set()
        if returncode:
            with pytest.raises(privileged.PrivilegedOperationError) as error:
                await task
            assert (error.value.returncode, error.value.stderr) == (7, "write refused")
        else:
            assert await task == b"result"
        proc.communicate.assert_awaited_once_with(input=b"full document")
    finally:
        finish_write.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_denied_signal_drains_real_child_pipes(monkeypatch):
    real_create = asyncio.create_subprocess_exec
    processes = []

    async def create(*args, **kwargs):
        proc = await real_create(*args, **kwargs)
        processes.append(proc)

        def denied():
            raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(proc, "kill", denied)
        return proc

    monkeypatch.setattr(privileged.asyncio, "create_subprocess_exec", create)
    monkeypatch.setattr(
        privileged,
        "_doas_argv",
        lambda *args: [
            sys.executable,
            "-c",
            "import time,sys; time.sleep(0.2); sys.stdout.write('x'*262144); sys.stderr.write('y'*262144)",
        ],
    )
    with pytest.raises(privileged.PrivilegedOperationError, match="timeout after"):
        await asyncio.wait_for(privileged._run_async("test", [], None, 0.02), 1)
    assert privileged._BACKGROUND_TASKS
    await asyncio.wait_for(asyncio.gather(*privileged._BACKGROUND_TASKS), 3)
    await asyncio.sleep(0)
    assert not privileged._BACKGROUND_TASKS
    assert processes[0].returncode == 0
