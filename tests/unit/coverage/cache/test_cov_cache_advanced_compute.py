from __future__ import annotations

import asyncio
import importlib
from datetime import UTC, datetime, timedelta

import pytest
from _cov_cache_helpers import fake_db, fake_system_values, make_config  # noqa: F401

from api.cache.advanced_cache import AdvancedCache, CacheLevel, CacheStrategy

ac = importlib.import_module("api.cache.advanced_cache")


@pytest.fixture
def cache(fake_db, fake_system_values, monkeypatch):
    monkeypatch.setattr(ac, "get_config", lambda: make_config(False))
    monkeypatch.setattr(ac, "advanced_cache", AdvancedCache())
    return AdvancedCache()


def _age_entry(fake_db, key, seconds_past_expiry):
    meta = fake_db.store[f"cache_meta:{key}"]
    meta["expires_at"] = (
        datetime.now(UTC) - timedelta(seconds=seconds_past_expiry)
    ).isoformat()


def test_effective_grace_clamps(cache, fake_system_values):
    assert cache._effective_stale_grace(60, 0) == 0
    assert cache._effective_stale_grace(0, 30) == 0
    assert cache._effective_stale_grace(None, 30) == 0
    assert cache._effective_stale_grace(60, 30) == 30
    fake_system_values["CACHE_STALE_GRACE_MAX_SEC"] = 10
    assert cache._effective_stale_grace(60, 30) == 10
    assert cache._effective_stale_grace(3600, 30) == 0
    assert cache._effective_stale_grace(3590, 30) == 10
    fake_system_values["CACHE_STALE_GRACE_ENABLED"] = "off"
    assert cache._effective_stale_grace(60, 30) == 0


async def test_get_or_compute_computes_once_then_hits(cache, fake_db):
    calls = {"n": 0}

    async def compute():
        calls["n"] += 1
        return {"v": calls["n"]}

    assert await cache.get_or_compute("k", compute, ttl=60, tags=["t"]) == {"v": 1}
    assert await cache.get_or_compute("k", compute, ttl=60) == {"v": 1}
    assert calls["n"] == 1
    assert fake_db.sets["cache_tags:t"] == {"k"}
    assert cache._inflight_computes == {}


async def test_none_result_is_not_cached(cache, fake_db):
    assert await cache.get_or_compute("n", lambda: None, ttl=60) is None
    assert "cache:n" not in fake_db.store


async def test_memory_compute_does_not_write_to_redis_and_expires(cache, fake_db):
    kwargs = {"cache_level": CacheLevel.MEMORY, "ttl": 15, "tags": ["users"]}
    assert await cache.get_or_compute("directory", lambda: ["before"], **kwargs) == [
        "before"
    ]
    assert await cache.get_or_compute("directory", lambda: ["unused"], **kwargs) == [
        "before"
    ]
    assert not fake_db.store and not fake_db.sets
    cache.memory_cache["directory"].expires_at = datetime.now(UTC) - timedelta(
        seconds=1
    )
    assert await cache.get_or_compute("directory", lambda: ["after"], **kwargs) == [
        "after"
    ]
    assert await cache.invalidate_by_tags(["users"]) == 1
    assert await cache.get("directory", cache_level=CacheLevel.MEMORY) is None


async def test_sync_compute_fn_supported(cache):
    assert await cache.get_or_compute("s", lambda: 5, ttl=60) == 5


async def test_concurrent_cold_misses_share_one_compute(cache):
    gate = asyncio.Event()
    calls = {"n": 0}

    async def slow():
        calls["n"] += 1
        await gate.wait()
        return "value"

    t1 = asyncio.create_task(cache.get_or_compute("hot", slow, ttl=60))
    await asyncio.sleep(0)
    t2 = asyncio.create_task(cache.get_or_compute("hot", slow, ttl=60))
    await asyncio.sleep(0)
    gate.set()
    assert await asyncio.gather(t1, t2) == ["value", "value"]
    assert calls["n"] == 1


async def test_cancelled_waiter_does_not_cancel_shared_compute(cache):
    gate = asyncio.Event()
    calls = 0

    async def compute():
        nonlocal calls
        calls += 1
        await gate.wait()
        return "shared-value"

    leader = asyncio.create_task(cache.get_or_compute("shared", compute, ttl=60))
    await asyncio.sleep(0)
    cancelled_waiter = asyncio.create_task(
        cache.get_or_compute("shared", compute, ttl=60)
    )
    other_waiter = asyncio.create_task(cache.get_or_compute("shared", compute, ttl=60))
    try:
        await asyncio.sleep(0)
        cancelled_waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled_waiter
        gate.set()
        assert await asyncio.gather(leader, other_waiter) == [
            "shared-value",
            "shared-value",
        ]
        assert calls == 1
        assert cache._inflight_computes == {}
    finally:
        gate.set()
        await asyncio.gather(
            leader, cancelled_waiter, other_waiter, return_exceptions=True
        )


async def test_leader_failure_lets_waiter_retry_itself(cache):
    gate = asyncio.Event()
    calls = {"n": 0}

    async def flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            await gate.wait()
            raise RuntimeError("upstream down")
        return "second-try"

    leader = asyncio.create_task(cache.get_or_compute("f", flaky, ttl=60))
    await asyncio.sleep(0)
    waiter = asyncio.create_task(cache.get_or_compute("f", flaky, ttl=60))
    await asyncio.sleep(0)
    gate.set()
    with pytest.raises(RuntimeError):
        await leader
    assert await waiter == "second-try"
    assert cache._inflight_compute_tags == {}


async def test_set_failure_inside_compute_still_returns_value(cache, monkeypatch):
    async def broken_set(*a, **k):
        raise RuntimeError("redis gone")

    monkeypatch.setattr(cache, "set", broken_set)
    assert await cache.get_or_compute("x", lambda: 3, ttl=60) == 3


async def test_waiters_share_retry_after_leader_failure(cache):
    first_gate = asyncio.Event()
    retry_gate = asyncio.Event()
    retry_started = asyncio.Event()
    calls = 0

    async def compute():
        nonlocal calls
        calls += 1
        if calls == 1:
            await first_gate.wait()
            raise RuntimeError("upstream down")
        retry_started.set()
        await retry_gate.wait()
        return "recovered"

    leader = asyncio.create_task(cache.get_or_compute("retry", compute, ttl=60))
    await asyncio.sleep(0)
    waiters = [
        asyncio.create_task(cache.get_or_compute("retry", compute, ttl=60))
        for _ in range(3)
    ]
    try:
        await asyncio.sleep(0)
        first_gate.set()
        with pytest.raises(RuntimeError, match="upstream down"):
            await leader
        await retry_started.wait()
        await asyncio.sleep(0)
        retry_gate.set()
        assert await asyncio.gather(*waiters) == ["recovered"] * 3
        assert calls == 2
        assert cache._inflight_computes == {}
    finally:
        first_gate.set()
        retry_gate.set()
        await asyncio.gather(leader, *waiters, return_exceptions=True)


async def test_cancelled_leader_releases_waiters(cache):
    gate = asyncio.Event()

    async def never():
        await gate.wait()
        return 1

    leader = asyncio.create_task(cache.get_or_compute("c", never, ttl=60))
    await asyncio.sleep(0)
    fut = cache._inflight_computes["c"]
    leader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await leader
    assert fut.result() is cache._COMPUTE_FAILED
    assert "c" not in cache._inflight_computes
    assert cache._inflight_compute_tags == {}


async def test_stale_entry_served_immediately_and_refreshed_in_background(
    cache, fake_db
):
    await cache.set(
        "s", "old", ttl=60, stale_grace_sec=120, strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    assert fake_db.expires["cache:s"] == pytest.approx(180, abs=2)
    _age_entry(fake_db, "s", 5)

    assert await cache.get("s") is None
    assert "cache:s" in fake_db.store

    read = await cache.get_with_meta("s", allow_stale=True)
    assert read.stale and read.value == "old" and read.stale_grace_sec == 120

    got = await cache.get_or_compute("s", lambda: "new", ttl=60, stale_grace_sec=120)
    assert got == "old"
    assert cache.stats["stale_refreshes"] == 1
    await asyncio.gather(*list(cache._writeback_tasks))
    assert await cache.get("s") == "new"
    assert "s" not in cache.memory_cache or cache.memory_cache["s"]


async def test_stopping_before_refresh_starts_releases_shared_slot(cache, fake_db):
    await cache.set(
        "s",
        "old",
        ttl=60,
        stale_grace_sec=120,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    _age_entry(fake_db, "s", 5)
    compute = 0

    async def rebuild():
        nonlocal compute
        compute += 1
        return "new"

    assert (
        await cache.get_or_compute("s", rebuild, ttl=60, stale_grace_sec=120) == "old"
    )
    pending = cache._inflight_computes["s"]
    await cache.stop()

    assert compute == 0
    assert pending.done()
    assert pending.result() is cache._COMPUTE_FAILED
    assert cache._inflight_computes == {}
    assert cache._inflight_compute_tags == {}
    assert cache._writeback_tasks == set()
    await cache.delete("s")
    assert (
        await asyncio.wait_for(cache.get_or_compute("s", rebuild, ttl=60), 1) == "new"
    )


async def test_stale_past_grace_is_deleted(cache, fake_db):
    await cache.set(
        "g", 1, ttl=60, stale_grace_sec=10, strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    _age_entry(fake_db, "g", 30)
    read = await cache.get_with_meta("g", allow_stale=True)
    assert read.hit is False
    assert "cache:g" not in fake_db.store


async def test_failed_background_refresh_keeps_stale_copy(cache, fake_db):
    await cache.set(
        "b", "keep", ttl=60, stale_grace_sec=60, strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    _age_entry(fake_db, "b", 1)

    def broken():
        raise RuntimeError("source down")

    assert await cache.get_or_compute("b", broken, ttl=60, stale_grace_sec=60) == "keep"
    await asyncio.gather(*list(cache._writeback_tasks))
    read = await cache.get_with_meta("b", allow_stale=True)
    assert read.value == "keep"


async def test_background_refresh_propagates_cancel(cache):
    fut = asyncio.get_running_loop().create_future()

    async def cancelled():
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await cache._background_refresh(
            "x",
            cancelled,
            fut,
            ttl=60,
            tags=None,
            encrypt=False,
            cache_level=CacheLevel.REDIS,
        )


async def test_invalidation_mid_compute_is_not_resurrected(cache, fake_db):
    gate = asyncio.Event()

    async def slow():
        await gate.wait()
        return "pre-mutation"

    task = asyncio.create_task(cache.get_or_compute("z", slow, ttl=60, tags=["t"]))
    await asyncio.sleep(0)
    await cache.delete("z")
    gate.set()
    assert await task == "pre-mutation"
    assert "cache:z" not in fake_db.store


async def test_tag_invalidation_poisons_in_flight_compute(cache, fake_db):
    await cache.set("y", "v1", ttl=60, tags=["t"])
    gate = asyncio.Event()

    async def slow():
        await gate.wait()
        return "v2"

    fut = cache._claim_compute("y", ["t"])
    task = asyncio.create_task(
        cache._compute_and_store(
            "y",
            slow,
            fut,
            ttl=60,
            tags=["t"],
            encrypt=False,
            cache_level=CacheLevel.REDIS,
        )
    )
    await asyncio.sleep(0)
    assert await cache.invalidate_by_tags(["t"]) == 1
    gate.set()
    assert await task == "v2"
    assert "cache:y" not in fake_db.store


async def test_tag_invalidation_covers_queued_refresh_without_reverse_index(
    cache, fake_db
):
    await cache.set(
        "report",
        "old",
        ttl=60,
        stale_grace_sec=60,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    _age_entry(fake_db, "report", 1)

    assert (
        await cache.get_or_compute(
            "report", lambda: "queued", ttl=60, tags=["reports"], stale_grace_sec=60
        )
        == "old"
    )
    assert await cache.invalidate_by_tags(["reports"]) == 0
    await asyncio.gather(*cache._writeback_tasks)

    read = await cache.get_with_meta("report", allow_stale=True)
    assert read.stale and read.value == "old"


@pytest.mark.parametrize("invalidated_tag", ["reports", "unrelated"])
async def test_tag_invalidation_during_first_compute(cache, fake_db, invalidated_tag):
    gate = asyncio.Event()

    async def compute():
        await gate.wait()
        return "before-mutation"

    task = asyncio.create_task(
        cache.get_or_compute("new-report", compute, ttl=60, tags=["reports"])
    )
    try:
        await asyncio.sleep(0)
        assert await cache.invalidate_by_tags([invalidated_tag]) == 0
        gate.set()
        assert await task == "before-mutation"
        if invalidated_tag == "reports":
            assert "cache:new-report" not in fake_db.store
        else:
            assert await cache.get("new-report") == "before-mutation"
        assert cache._inflight_computes == {}
        assert cache._refresh_poisoned == set()
        assert cache._inflight_compute_tags == {}
    finally:
        gate.set()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("old_value", ["old account directory", None])
async def test_waiter_retries_invalidated_directory_read(cache, old_value):
    read_started = asyncio.Event()
    release_reader = asyncio.Event()

    async def read_before_change():
        read_started.set()
        await release_reader.wait()
        return old_value

    options = {"tags": ["users"], "cache_level": CacheLevel.MEMORY}
    first = asyncio.create_task(
        cache.get_or_compute("account-directory", read_before_change, **options)
    )
    await read_started.wait()
    await cache.invalidate_by_tags(["users"])
    later = asyncio.create_task(
        cache.get_or_compute("account-directory", lambda: "renamed account", **options)
    )
    await asyncio.sleep(0)
    release_reader.set()
    assert await first == old_value
    assert await later == "renamed account"
    assert (
        await cache.get("account-directory", cache_level=CacheLevel.MEMORY)
        == "renamed account"
    )


@pytest.mark.parametrize("invalidate", ["key", "tag"])
@pytest.mark.parametrize("store_outcome", ["success", "cancelled"])
async def test_invalidation_during_store_removes_obsolete_result(
    cache, fake_db, monkeypatch, invalidate, store_outcome
):
    storing = asyncio.Event()
    resume_store = asyncio.Event()
    original_set = cache.set

    async def delayed_set(*args, **kwargs):
        storing.set()
        await resume_store.wait()
        result = await original_set(*args, **kwargs)
        if store_outcome == "cancelled":
            raise asyncio.CancelledError
        return result

    monkeypatch.setattr(cache, "set", delayed_set)
    task = asyncio.create_task(
        cache.get_or_compute("report", lambda: "old", ttl=60, tags=["reports"])
    )
    try:
        await storing.wait()
        if invalidate == "key":
            assert await cache.delete("report") is True
        else:
            assert await cache.invalidate_by_tags(["reports"]) == 0
        resume_store.set()
        if store_outcome == "cancelled":
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            assert await task == "old"
        assert await cache.get("report") is None
        assert "cache:report" not in fake_db.store
        assert "report" not in fake_db.sets.get("cache_tags:reports", set())
        assert cache._inflight_computes == {}
        assert cache._refresh_poisoned == set()
    finally:
        resume_store.set()
        await asyncio.gather(task, return_exceptions=True)


async def test_cached_decorator_skips_anonymous_callers(cache, fake_db):
    calls = {"n": 0}

    @ac.cached(ttl=60)
    async def report(**kwargs):
        calls["n"] += 1
        return {"n": calls["n"]}

    assert await report() == {"n": 1}
    assert await report() == {"n": 2}
    assert not any(k.startswith("cache:") for k in fake_db.store)


async def test_cached_decorator_partitions_by_user_and_roles(cache, fake_db):
    calls = {"n": 0}

    @ac.cached(ttl=60, tags=["reports"])
    async def report(**kwargs):
        calls["n"] += 1
        return {"n": calls["n"]}

    a1 = await report(user_id="1", username="alice", roles=["admin"])
    a2 = await report(user_id="1", username="alice", roles=["admin"])
    b1 = await report(user_id="2", username="bob", roles=["user"])
    assert a1 == a2 == {"n": 1}
    assert b1 == {"n": 2}
    assert len(fake_db.sets["cache_tags:reports"]) == 2


async def test_cached_decorator_default_tag_is_function_name(cache, fake_db):
    @ac.cached(ttl=60)
    async def summary(**kwargs):
        return [1]

    await summary(user_id="1", username="u")
    assert "cache_tags:summary" in fake_db.sets
