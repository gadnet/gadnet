import asyncio
import fcntl
import importlib.util
import logging
import os
import socket
import stat
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import aiohttp
import pytest
import pytest_asyncio

from api.core.session_check_broker import SessionCheckBroker

pytestmark = pytest.mark.asyncio
WRAPPER = (
    Path(__file__).resolve().parents[3]
    / "router/scripts/maintenance/runtime/check-active-sessions.sh"
)


@pytest.mark.parametrize(
    "relative",
    [
        "router/scripts/maintenance/runtime/check_active_sessions.py",
        "scripts/maintenance/check_active_sessions.py",
    ],
)
async def test_broker_imports_the_checker_file_it_watches(
    monkeypatch, tmp_path, relative
):
    checker = tmp_path / relative
    checker.parent.mkdir(parents=True)
    checker.touch()
    monkeypatch.setattr("api.core.session_check_broker.PROJECT_ROOT", tmp_path)
    module = SimpleNamespace(
        init_db=AsyncMock(),
        check_session_schedule_compliance=AsyncMock(return_value=True),
        cleanup_stale_data=AsyncMock(return_value=True),
    )

    def import_checker(name):
        assert name == relative.removesuffix(".py").replace("/", ".")
        return module

    monkeypatch.setattr(
        "api.core.session_check_broker.importlib.import_module", import_checker
    )
    broker = SessionCheckBroker(tmp_path)
    assert checker in broker.watch_paths
    await broker._checks()
    module.init_db.assert_awaited_once()


@pytest_asyncio.fixture
async def broker(tmp_path_factory, monkeypatch):
    tmp_path = tmp_path_factory.mktemp("broker")
    config = tmp_path / "config"
    config.write_text("initial")
    obj = SessionCheckBroker(tmp_path, (config,))
    monkeypatch.setattr(obj, "_checks", AsyncMock())
    await obj.start()
    try:
        yield obj
    finally:
        await obj.stop()


async def request(broker):
    async with aiohttp.ClientSession(
        connector=aiohttp.UnixConnector(path=str(broker.socket))
    ) as client:
        async with client.post("http://localhost/check") as response:
            return response.status, await response.text()


async def test_each_request_checks_again_and_socket_is_private(broker):
    assert stat.S_IMODE(broker.socket.stat().st_mode) == 0o600
    assert await request(broker) == (200, "checked")
    assert await request(broker) == (200, "checked")
    assert broker._checks.await_count == 2
    assert broker.measurements["completed"] == 2


async def test_no_success_before_completion_and_execution_is_locked(
    broker, monkeypatch
):
    started, release = asyncio.Event(), asyncio.Event()

    async def check():
        started.set()
        await release.wait()

    monkeypatch.setattr(broker, "_checks", check)
    task = asyncio.create_task(request(broker))
    await asyncio.wait_for(started.wait(), 2)
    assert not task.done()
    with broker.execution_lock.open("r+") as lock:
        with pytest.raises(BlockingIOError):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    assert (await request(broker))[0] == 503
    release.set()
    assert await task == (200, "checked")


async def test_exception_never_acknowledges_success(broker):
    broker._checks.side_effect = RuntimeError("private failure")
    assert await request(broker) == (503, "")


@pytest.mark.parametrize("during", [False, True])
async def test_configuration_change_refuses_warm_result(broker, monkeypatch, during):
    def change():
        broker.watch_paths[0].write_text("changed configuration")

    if during:

        async def check():
            change()

        monkeypatch.setattr(broker, "_checks", check)
    else:
        change()
    assert (await request(broker))[0] == 503


async def test_existing_cli_lock_refuses_parallel_worker_check(broker):
    with broker.execution_lock.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert (await request(broker))[0] == 503
    broker._checks.assert_not_awaited()


async def test_lock_symlink_is_rejected(broker, tmp_path):
    target = tmp_path / "private"
    target.write_text("unchanged")
    broker.execution_lock.symlink_to(target)
    assert (await request(broker))[0] == 503
    broker._checks.assert_not_awaited()
    assert target.read_text() == "unchanged"


async def test_existing_regular_file_socket_is_not_deleted(tmp_path):
    obj = SessionCheckBroker(tmp_path, ())
    obj.socket.write_text("keep")
    with pytest.raises(RuntimeError, match="Unsafe"):
        await obj.start()
    assert obj.socket.read_text() == "keep"


async def test_second_worker_does_not_replace_live_socket(broker):
    obj = SessionCheckBroker(broker.run_dir, ())
    with pytest.raises(RuntimeError, match="already serves"):
        await obj.start()
    assert await request(broker) == (200, "checked")


@pytest.mark.parametrize(
    "compliance,cleanup", [(False, True), (True, False), (True, True)]
)
async def test_incomplete_checker_result_is_not_a_success(
    monkeypatch, tmp_path, compliance, cleanup
):
    obj = SessionCheckBroker(tmp_path, ())
    module = SimpleNamespace(
        init_db=AsyncMock(),
        check_session_schedule_compliance=AsyncMock(return_value=compliance),
        cleanup_stale_data=AsyncMock(return_value=cleanup),
    )
    monkeypatch.setattr(
        "api.core.session_check_broker.importlib.import_module", lambda _: module
    )
    if compliance and cleanup:
        await obj._checks()
    else:
        with pytest.raises(RuntimeError, match="incomplete"):
            await obj._checks()


async def wrapper(broker, tmp_path, cli_rc=0):
    home = tmp_path / "home"
    (home / "venv/bin").mkdir(parents=True, exist_ok=True)
    (home / "scripts/maintenance").mkdir(parents=True, exist_ok=True)
    (home / "scripts/maintenance/check_active_sessions.py").touch()
    python = home / "venv/bin/python3"
    python.write_text(
        f'#!/bin/sh\necho fallback >> "$GADNET_HOME/fallback"\nexit {cli_rc}\n'
    )
    python.chmod(0o755)
    env = dict(
        os.environ,
        GADNET_HOME=str(home),
        GADNET_RUN_DIR=str(broker.run_dir),
        SESSION_CHECKER_LOG_FILE=str(tmp_path / "checker.log"),
        SESSION_CHECKER_RPC_TIMEOUT_SECONDS="1",
        XDG_CACHE_HOME=str(tmp_path / "cache"),
    )
    process = await asyncio.create_subprocess_exec(
        "sh",
        str(WRAPPER),
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    return process, home / "fallback"


@pytest.mark.parametrize("healthy", [False, True])
async def test_real_wrapper_uses_current_result_or_cli(broker, tmp_path, healthy):
    if not healthy:
        broker._checks.side_effect = RuntimeError("failed")
    process, fallback = await wrapper(broker, tmp_path)
    await asyncio.wait_for(process.communicate(), 5)
    assert process.returncode == 0
    assert fallback.exists() is not healthy
    broker._checks.assert_awaited_once()
    status = broker.run_dir / "session-checker.status"
    version, finished, outcome, method, last = status.read_text().split()
    assert (version, outcome) == ("1", "completed")
    assert method == ("broker" if healthy else "cli")
    assert int(finished) > 0 and last == finished
    assert stat.S_IMODE(status.stat().st_mode) == 0o600


async def test_failed_fallback_records_failure_and_retains_previous_success(
    broker, tmp_path
):
    status = broker.run_dir / "session-checker.status"
    previous = "1764000000"
    status.write_text(f"1 {previous} completed broker {previous}\n")
    broker._checks.side_effect = RuntimeError("private failure")
    process, fallback = await wrapper(broker, tmp_path, cli_rc=23)
    await asyncio.wait_for(process.communicate(), 5)
    assert process.returncode == 23 and fallback.exists()
    version, finished, outcome, method, last = status.read_text().split()
    assert (version, outcome, method, last) == ("1", "failed", "cli", previous)
    assert int(finished) > int(previous)


async def test_timeout_fallback_waits_until_worker_releases_execution_lock(
    broker, tmp_path, monkeypatch
):
    started, release = asyncio.Event(), asyncio.Event()

    async def check():
        started.set()
        await release.wait()

    monkeypatch.setattr(broker, "_checks", check)
    process, fallback = await wrapper(broker, tmp_path)
    await asyncio.wait_for(started.wait(), 2)
    await asyncio.sleep(1.3)
    assert process.returncode is None and not fallback.exists()
    assert not (broker.run_dir / "session-checker.status").exists()
    release.set()
    await asyncio.wait_for(process.communicate(), 5)
    assert process.returncode == 0 and fallback.exists()


async def test_import_in_initialized_worker_does_not_reset_phase_or_logging():
    from api.core.startup_state import get_phase

    source = WRAPPER.with_name("check_active_sessions.py")
    before = get_phase(), logging.getLogger("api").level
    spec = importlib.util.spec_from_file_location(
        "session_checker_worker_import_test", source
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (get_phase(), logging.getLogger("api").level) == before


@pytest.mark.parametrize("stale_socket", [False, True])
async def test_unavailable_worker_always_uses_cold_cli(broker, tmp_path, stale_socket):
    await broker.stop()
    if stale_socket:
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(broker.socket))
    process, fallback = await wrapper(broker, tmp_path)
    await asyncio.wait_for(process.communicate(), 5)
    assert process.returncode == 0 and fallback.exists()
    broker._checks.assert_not_awaited()
    broker.socket.unlink(missing_ok=True)
