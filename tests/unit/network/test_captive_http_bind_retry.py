from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from api.network.captive_portal.server_manager import (
    HTTPServerManager,
    HTTPServerStatus,
)


def _manager(fail_binds: int, retries: int = 3) -> tuple[HTTPServerManager, list[int]]:
    mgr = HTTPServerManager()
    mgr._READY_WAIT_SECONDS = 2
    mgr._bind_retry_policy = lambda: (retries, 0.0)  # type: ignore[method-assign]
    calls: list[int] = []

    async def fake_run_server():
        calls.append(1)
        server = SimpleNamespace(started=False, should_exit=False, force_exit=False)
        mgr._server = server
        if len(calls) <= fail_binds:
            mgr._bind_failed = True
            mgr._status = HTTPServerStatus.ERROR
            return
        server.started = True
        while not server.should_exit:
            await asyncio.sleep(0.05)

    mgr._run_server = fake_run_server  # type: ignore[method-assign]
    return mgr, calls


@pytest.mark.asyncio
async def test_bind_that_succeeds_on_a_later_attempt_runs():
    mgr, calls = _manager(fail_binds=2)

    assert await mgr.start() is True
    assert mgr.status == HTTPServerStatus.RUNNING
    assert len(calls) == 3
    assert await mgr.stop() is True


@pytest.mark.asyncio
async def test_bind_that_never_succeeds_gives_up_after_the_retries():
    mgr, calls = _manager(fail_binds=99, retries=2)

    assert await mgr.start() is False
    assert mgr.status == HTTPServerStatus.ERROR
    assert len(calls) == 3


@pytest.mark.asyncio
async def test_no_retry_when_the_failure_is_not_a_bind():
    mgr, calls = _manager(fail_binds=0)

    async def ends_without_binding():
        calls.append(1)
        mgr._server = SimpleNamespace(started=False)

    mgr._run_server = ends_without_binding  # type: ignore[method-assign]
    assert await mgr.start() is False
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_uvicorn_exit_is_recorded_as_a_bind_failure():
    import uvicorn

    mgr = HTTPServerManager()
    mgr._build_config = lambda: uvicorn.Config(app=lambda *a: None)  # type: ignore[method-assign]

    async def exits(self, sockets=None):
        raise SystemExit(1)

    with patch.object(uvicorn.Server, "serve", exits):
        await mgr._run_server()

    assert mgr._bind_failed is True
    assert mgr.status == HTTPServerStatus.ERROR


def test_retry_policy_reads_system_conf():
    with patch(
        "api.core.config._get_system_value",
        side_effect=lambda key, default=None, value_type=str: {
            "CAPTIVE_HTTP_BIND_RETRIES": 4,
            "CAPTIVE_HTTP_BIND_RETRY_SECONDS": 2.5,
        }[key],
    ):
        assert HTTPServerManager._bind_retry_policy() == (4, 2.5)
