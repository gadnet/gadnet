import asyncio
import inspect
from unittest.mock import Mock

import pytest

from api.infrastructure import tasks


@pytest.fixture
def logger(monkeypatch):
    logger = Mock()
    monkeypatch.setattr(tasks, "get_module_logger", lambda _: logger)
    monkeypatch.setattr(tasks, "_ALL_REGISTRIES", {})
    return logger


async def test_cancelled_before_start_closes_owned_coroutine(logger):
    async def work():
        await asyncio.Event().wait()

    coro = work()
    registry = set()
    task = tasks.spawn_bg(coro, "work", registry=registry, module_name=__name__)
    try:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert inspect.getcoroutinestate(coro) == inspect.CORO_CLOSED
        assert not registry
    finally:
        coro.close()


async def test_task_creation_failure_closes_both_coroutines(logger, monkeypatch):
    attempted = []

    def reject(coro, **kwargs):
        attempted.append(coro)
        raise RuntimeError("task factory unavailable")

    async def work():
        pass

    coro = work()
    registry = set()
    monkeypatch.setattr(asyncio, "create_task", reject)
    try:
        with pytest.raises(RuntimeError, match="task factory unavailable"):
            tasks.spawn_bg(coro, "work", registry=registry, module_name=__name__)
        assert inspect.getcoroutinestate(coro) == inspect.CORO_CLOSED
        assert inspect.getcoroutinestate(attempted[0]) == inspect.CORO_CLOSED
        assert not registry
    finally:
        coro.close()
        for wrapped in attempted:
            wrapped.close()


async def test_started_task_cancellation_runs_cleanup(logger):
    started = asyncio.Event()
    cleaned = asyncio.Event()

    async def work():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaned.set()

    registry = set()
    task = tasks.spawn_bg(work(), "work", registry=registry, module_name=__name__)
    await started.wait()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert task.cancelled()
    assert cleaned.is_set()
    assert not registry
    logger.debug.assert_called_once()


@pytest.mark.parametrize("fail", [False, True])
async def test_task_completion_preserves_logging_and_registry_cleanup(logger, fail):
    async def work():
        if fail:
            raise ValueError("upstream failure")
        return 42

    registry = set()
    task = tasks.spawn_bg(work(), "work", registry=registry, module_name=__name__)
    assert dict(tasks.iter_bg_registries())[__name__] is registry
    assert await task is None
    assert not registry
    assert logger.exception.call_count == int(fail)
