from __future__ import annotations

import asyncio
import importlib

import pytest

inv = importlib.import_module("api.cache.invalidation")
from api.cache.invalidation import (  # noqa: E402
    CacheInvalidationManager,
    InvalidationStrategy,
)


class FakeCache:
    def __init__(self):
        self.calls: list[list[str]] = []
        self.fail = False

    async def invalidate_by_tags(self, tags):
        if self.fail:
            raise RuntimeError("redis down")
        self.calls.append(list(tags))
        return len(tags)


@pytest.fixture
def fake_cache(monkeypatch):
    fc = FakeCache()
    monkeypatch.setattr(inv, "advanced_cache", fc)
    return fc


@pytest.fixture
def mgr():
    return CacheInvalidationManager()


async def test_unknown_event_does_nothing(mgr, fake_cache):
    await mgr.invalidate_on_event("never_registered")
    assert fake_cache.calls == []


async def test_immediate_rule_invalidates_tags(mgr, fake_cache):
    mgr.register_invalidation_rule("e", ["a", "b"])
    await mgr.invalidate_on_event("e", {"who": "x"})
    assert fake_cache.calls == [["a", "b"]]


async def test_string_strategy_is_coerced(mgr, fake_cache):
    mgr.register_invalidation_rule("e", ["a"])
    mgr.invalidation_rules["e"]["strategy"] = "batch"
    await mgr.invalidate_on_event("e")
    assert mgr.pending_invalidations == {"a"}
    stats = await mgr.get_invalidation_stats()
    assert stats["rules"]["e"]["strategy"] == "batch"


async def test_invalid_strategy_value_is_logged_not_raised(mgr, fake_cache):
    mgr.register_invalidation_rule("e", ["a"])
    mgr.invalidation_rules["e"]["strategy"] = "bogus"
    await mgr.invalidate_on_event("e")
    assert fake_cache.calls == []


async def test_delayed_rule_fires_after_its_delay(mgr, fake_cache, monkeypatch):
    slept: list[float] = []

    async def fake_sleep(s):
        slept.append(s)

    spawned: list[tuple[asyncio.Task, str]] = []

    def local_spawn(coro, name):
        task = asyncio.ensure_future(coro)
        spawned.append((task, name))
        return task

    monkeypatch.setattr(inv.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(inv, "_spawn_bg", local_spawn)
    mgr.register_invalidation_rule(
        "e", ["u"], InvalidationStrategy.DELAYED, delay_seconds=7
    )
    await mgr.invalidate_on_event("e")
    assert fake_cache.calls == []
    assert [n for _, n in spawned] == ["cache_delayed_invalidation"]
    await asyncio.gather(*[t for t, _ in spawned])
    assert slept == [7]
    assert fake_cache.calls == [["u"]]


@pytest.mark.parametrize("stage", ["before_start", "sleeping", "writing"])
async def test_cancelled_delayed_invalidation_is_flushed_on_shutdown(
    mgr, fake_cache, monkeypatch, stage
):
    from api.core.lifespan_context import LifespanContext
    from api.infrastructure import tasks

    monkeypatch.setattr(inv, "_BACKGROUND_TASKS", set())
    monkeypatch.setattr(tasks, "_ALL_REGISTRIES", {})
    entered_write = asyncio.Event()
    attempts = 0

    async def invalidate(tags):
        nonlocal attempts
        attempts += 1
        if stage == "writing" and attempts == 1:
            entered_write.set()
            await asyncio.Event().wait()
        fake_cache.calls.append(list(tags))
        return len(tags)

    monkeypatch.setattr(fake_cache, "invalidate_by_tags", invalidate)
    mgr.register_invalidation_rule(
        "e",
        ["profile"],
        InvalidationStrategy.DELAYED,
        delay_seconds=0 if stage == "writing" else 60,
    )
    await mgr.invalidate_on_event("e")
    spawned = list(inv._BACKGROUND_TASKS)
    try:
        if stage == "writing":
            await asyncio.wait_for(entered_write.wait(), 1)
        elif stage == "sleeping":
            await asyncio.sleep(0)
        await LifespanContext()._cancel_route_background_tasks()
        assert all(task.done() for task in spawned)
        await mgr.stop()
        assert fake_cache.calls == [["profile"]]
        assert not mgr.pending_invalidations
    finally:
        for task in spawned:
            task.cancel()
        await asyncio.gather(*spawned, return_exceptions=True)


async def test_batch_rule_queues_until_processed(mgr, fake_cache):
    mgr.register_invalidation_rule(
        "m", ["stats", "monitoring"], InvalidationStrategy.BATCH
    )
    await mgr.invalidate_on_event("m")
    await mgr.invalidate_on_event("m")
    assert fake_cache.calls == []
    assert mgr.pending_invalidations == {"stats", "monitoring"}
    await mgr._process_pending_invalidations()
    assert sorted(fake_cache.calls[0]) == ["monitoring", "stats"]
    assert mgr.pending_invalidations == set()
    await mgr._process_pending_invalidations()
    assert len(fake_cache.calls) == 1


async def test_event_driven_runs_handlers_and_isolates_their_failures(mgr, fake_cache):
    seen = []

    async def good(tags, ctx):
        seen.append((tags, ctx))

    async def bad(tags, ctx):
        raise RuntimeError("handler bug")

    mgr.register_invalidation_rule("ev", ["t"], InvalidationStrategy.EVENT_DRIVEN)
    mgr.event_handlers["ev"] = [bad, good]
    await mgr.invalidate_on_event("ev", {"k": 1})
    assert seen == [(["t"], {"k": 1})]
    assert fake_cache.calls == [["t"]]


async def test_time_based_strategy_does_not_invalidate_immediately(mgr, fake_cache):
    mgr.register_invalidation_rule("tb", ["t"], InvalidationStrategy.TIME_BASED)
    await mgr.invalidate_on_event("tb")
    assert fake_cache.calls == []


async def test_backend_failure_is_contained(mgr, fake_cache):
    fake_cache.fail = True
    mgr.register_invalidation_rule("e", ["a"])
    await mgr.invalidate_on_event("e")
    await mgr.invalidate_user_cache("42")


async def test_invalidate_user_cache_targets_user_tags(mgr, fake_cache):
    await mgr.invalidate_user_cache("42")
    assert fake_cache.calls == [["user:42", "user_data", "sessions"]]


async def test_start_registers_defaults_and_stop_flushes_pending(
    mgr, fake_cache, monkeypatch
):
    await mgr.start()
    try:
        stats = await mgr.get_invalidation_stats()
        assert stats["total_rules"] == 11
        assert stats["rules"]["user_profile_updated"]["strategy"] == "delayed"
        assert stats["rules"]["monitoring_data_updated"]["strategy"] == "batch"
        await mgr.invalidate_on_event("device_connected")
        assert fake_cache.calls[-1] == ["devices", "network", "interfaces"]
        await mgr.invalidate_on_event("monitoring_data_updated")
    finally:
        await mgr.stop()
    assert mgr._running is False
    assert sorted(fake_cache.calls[-1]) == ["monitoring", "stats"]
    assert mgr._batch_task.cancelled() or mgr._batch_task.done()


async def test_stop_waits_for_batch_cleanup_before_final_flush(mgr, monkeypatch):
    started = asyncio.Event()
    order = []

    async def batch_loop():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            order.append("batch_stopped")

    async def flush():
        order.append("flushed")

    monkeypatch.setattr(mgr, "_batch_invalidation_loop", batch_loop)
    monkeypatch.setattr(mgr, "_process_pending_invalidations", flush)
    await mgr.start()
    try:
        await started.wait()
        await mgr.stop()
        assert order == ["batch_stopped", "flushed"]
        assert mgr._batch_task.done()
    finally:
        mgr._batch_task.cancel()
        await asyncio.gather(mgr._batch_task, return_exceptions=True)


async def test_stop_retries_batch_interrupted_during_invalidation(
    mgr, fake_cache, monkeypatch
):
    started = asyncio.Event()
    calls = []

    async def invalidate(tags):
        calls.append(sorted(tags))
        if len(calls) == 1:
            started.set()
            await asyncio.Event().wait()
        return 1

    monkeypatch.setattr(fake_cache, "invalidate_by_tags", invalidate)
    monkeypatch.setattr(
        mgr, "_batch_invalidation_loop", mgr._process_pending_invalidations
    )
    mgr.pending_invalidations.add("stats")
    await mgr.start()
    try:
        await started.wait()
        await mgr.stop()
        assert calls == [["stats"], ["stats"]]
        assert not mgr.pending_invalidations
        assert mgr._batch_task.done()
    finally:
        mgr._batch_task.cancel()
        await asyncio.gather(mgr._batch_task, return_exceptions=True)


async def test_batch_loop_processes_and_survives_errors(mgr, fake_cache, monkeypatch):
    ticks = {"n": 0}

    async def fake_sleep(_s):
        ticks["n"] += 1
        if ticks["n"] == 1:
            mgr.pending_invalidations.add("x")
        elif ticks["n"] == 2:
            fake_cache.fail = True
            mgr.pending_invalidations.add("y")
        else:
            raise asyncio.CancelledError

    monkeypatch.setattr(inv.asyncio, "sleep", fake_sleep)
    mgr._running = True
    await mgr._batch_invalidation_loop()
    assert fake_cache.calls == [["x"]]
    assert ticks["n"] == 3


async def test_stats_report_handlers(mgr):
    async def h(tags, ctx):
        return None

    mgr.event_handlers["a"] = [h, h]
    stats = await mgr.get_invalidation_stats()
    assert stats["event_handlers"] == {"a": 2}
    assert stats["pending_invalidations"] == 0


def test_global_manager_exists():
    assert isinstance(inv.cache_invalidation_manager, CacheInvalidationManager)
