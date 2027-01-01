import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core.lifespan_context import LifespanContext
from api.startup import lifespan


def _replace_initializers(monkeypatch, phase):
    functions = (
        (
            "_initialize_startup_i18n",
            "_initialize_advanced_cache",
            "_initialize_cache_invalidation",
            "_preload_startup_assets",
        )
        if phase == "core"
        else (
            "_start_security_monitor",
            "_start_owned_anomaly_detector",
            "_start_certificate_rotation",
            "_start_hostapd_monitor",
        )
    )
    for name in functions:
        monkeypatch.setattr(lifespan, name, AsyncMock())
    return functions


async def _run_phase(phase):
    ctx = LifespanContext()
    if phase == "core":
        return await lifespan._init_core_services(ctx, SimpleNamespace())
    return await lifespan._init_security_services(ctx)


async def test_security_startup_allows_slow_initializers_with_a_finite_deadline(
    monkeypatch,
):
    functions = _replace_initializers(monkeypatch, "security")
    observed_deadlines = []

    async def record_deadline(awaitable, timeout):
        observed_deadlines.append(timeout)
        return await asyncio.wait_for(awaitable, timeout)

    monkeypatch.setattr(
        lifespan,
        "asyncio",
        SimpleNamespace(
            create_task=asyncio.create_task,
            gather=asyncio.gather,
            wait_for=record_deadline,
        ),
    )

    await _run_phase("security")

    assert observed_deadlines == [30.0]
    for name in functions:
        getattr(lifespan, name).assert_awaited_once()


@pytest.mark.parametrize("phase", ["core", "security"])
async def test_failed_initializer_drains_its_peers_before_returning(monkeypatch, phase):
    functions = _replace_initializers(monkeypatch, phase)
    started = asyncio.Event()
    stopped = asyncio.Event()
    pending = []
    failure = RuntimeError("initialization failed")

    async def blocked(*args):
        pending.append(asyncio.current_task())
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            stopped.set()

    async def fail(*args):
        await started.wait()
        raise failure

    monkeypatch.setattr(lifespan, functions[0], blocked)
    monkeypatch.setattr(lifespan, functions[1], fail)
    try:
        with pytest.raises(RuntimeError) as caught:
            await _run_phase(phase)
        assert caught.value is failure
        assert stopped.is_set(), "A peer is still initializing when cleanup would begin"
    finally:
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)


@pytest.mark.parametrize("phase", ["core", "security"])
async def test_cancelled_phase_drains_its_initializers(monkeypatch, phase):
    functions = _replace_initializers(monkeypatch, phase)
    started = asyncio.Event()
    stopped = asyncio.Event()

    async def blocked(*args):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    monkeypatch.setattr(lifespan, functions[0], blocked)
    task = asyncio.create_task(_run_phase(phase))
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert stopped.is_set()


async def test_task_creation_failure_closes_unscheduled_coroutines(monkeypatch):
    async def initialize():
        await asyncio.Event().wait()

    initializers = [initialize(), initialize(), initialize()]
    tasks = []

    def create_task(coro):
        if tasks:
            raise RuntimeError("cannot start task")
        task = asyncio.create_task(coro)
        tasks.append(task)
        return task

    monkeypatch.setattr(
        lifespan,
        "asyncio",
        SimpleNamespace(
            create_task=create_task, gather=asyncio.gather, wait_for=asyncio.wait_for
        ),
    )
    with pytest.raises(RuntimeError, match="cannot start task"):
        await lifespan._run_required_startup_tasks(*initializers, timeout=5)
    assert all(task.done() for task in tasks)
    assert all(coro.cr_frame is None for coro in initializers)


def test_dashboard_prewarm_runs_after_security_services():
    import ast
    from pathlib import Path

    source = Path(lifespan.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    lifespan_fn = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "create_lifespan"
    )
    awaited_calls = [
        node.value.func.id
        for node in ast.walk(lifespan_fn)
        if isinstance(node, ast.Await)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
    ]
    call_lines = {}
    for node in ast.walk(lifespan_fn):
        if (
            isinstance(node, ast.Await)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id
            in {
                "_init_security_services",
                "_warm_dashboard_inputs",
                "_prewarm_initial_dashboard",
            }
        ):
            call_lines[node.value.func.id] = node.lineno

    assert set(call_lines) == {
        "_init_security_services",
        "_warm_dashboard_inputs",
        "_prewarm_initial_dashboard",
    }
    assert awaited_calls
    assert call_lines["_init_security_services"] < call_lines["_warm_dashboard_inputs"]
    assert (
        call_lines["_warm_dashboard_inputs"] < call_lines["_prewarm_initial_dashboard"]
    )
