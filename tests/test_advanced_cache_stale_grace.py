#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio


@pytest_asyncio.fixture(autouse=True)
async def _patch_db(monkeypatch, mock_db):
    import importlib

    advanced_cache_module = importlib.import_module("api.cache.advanced_cache")
    database_module = importlib.import_module("api.core.database")

    monkeypatch.setattr(database_module, "db", mock_db)
    monkeypatch.setattr(advanced_cache_module, "db", mock_db)
    yield mock_db


@pytest_asyncio.fixture
async def cache():
    from api.cache.advanced_cache import AdvancedCache

    instance = AdvancedCache(
        default_ttl=300, max_memory_size=1024 * 1024, compression_threshold=100
    )
    await instance.start()
    yield instance
    await instance.stop()


async def _expire_now(cache, key: str, *, grace: int) -> None:
    from api.core.database import db

    meta_key = f"cache_meta:{key}"
    meta = await db.get(meta_key)
    assert isinstance(meta, dict), "test assumes a plaintext meta blob"
    meta["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    meta["stale_grace_sec"] = grace
    await db.set(meta_key, meta)
    if key in cache.memory_cache:
        await cache._evict_from_memory(key)


class TestDefaultBehaviourUnchanged:

    @pytest.mark.asyncio
    async def test_expired_entry_without_grace_is_a_hard_miss(self, cache):
        await cache.set("plain:k", {"v": 1}, ttl=60)
        await _expire_now(cache, "plain:k", grace=0)
        assert await cache.get("plain:k") is None

    @pytest.mark.asyncio
    async def test_kill_switch_forces_grace_to_zero(self, cache, monkeypatch):
        import importlib

        mod = importlib.import_module("api.cache.advanced_cache")
        monkeypatch.setattr(mod, "_stale_grace_enabled", lambda: False)
        assert cache._effective_stale_grace(60, 300) == 0

    @pytest.mark.asyncio
    async def test_grace_requires_a_finite_ttl(self, cache):
        assert cache._effective_stale_grace(None, 300) == 0
        assert cache._effective_stale_grace(0, 300) == 0


class TestGraceClamp:
    @pytest.mark.asyncio
    async def test_clamped_by_global_max(self, cache, monkeypatch):
        import importlib

        mod = importlib.import_module("api.cache.advanced_cache")
        monkeypatch.setattr(mod, "_stale_grace_max_seconds", lambda: 100)
        assert cache._effective_stale_grace(60, 9999) == 100

    @pytest.mark.asyncio
    async def test_never_crosses_the_durable_write_threshold(self, cache, monkeypatch):
        import importlib

        from api.core.database import EPHEMERAL_TTL_THRESHOLD_SECONDS

        mod = importlib.import_module("api.cache.advanced_cache")
        monkeypatch.setattr(mod, "_stale_grace_max_seconds", lambda: 10**6)
        ttl = EPHEMERAL_TTL_THRESHOLD_SECONDS - 30
        grace = cache._effective_stale_grace(ttl, 10**6)
        assert ttl + grace <= EPHEMERAL_TTL_THRESHOLD_SECONDS
        assert (
            cache._effective_stale_grace(EPHEMERAL_TTL_THRESHOLD_SECONDS + 5, 300) == 0
        )


class TestPhysicalTtlIsWidened:

    @pytest.mark.asyncio
    async def test_payload_meta_and_tag_set_all_get_the_physical_ttl(
        self, cache, mock_db
    ):
        mock_db.set.reset_mock()
        await cache.set(
            "plain:phys", {"v": 1}, ttl=60, tags=["t_phys"], stale_grace_sec=120
        )

        expires = {}
        for call in mock_db.set.call_args_list:
            key = call.args[0] if call.args else call.kwargs.get("key")
            expires[key] = call.kwargs.get("expire")
        assert expires.get("cache:plain:phys") in (179, 180)
        assert expires.get("cache_meta:plain:phys") == expires.get("cache:plain:phys")

        tag_expire = [
            int(call.args[2][1])
            for call in mock_db.execute_lua.call_args_list
            if call.args[1] == ["cache_tags:t_phys"]
        ]
        assert tag_expire == [expires.get("cache:plain:phys")], (
            "the reverse tag index must outlive its stale members, or "
            "invalidate_by_tags enumerates an empty set and the stale copy "
            "survives the mutation"
        )

    @pytest.mark.asyncio
    async def test_grace_is_persisted_into_meta(self, cache):
        from api.core.database import db

        await cache.set("plain:meta", {"v": 1}, ttl=60, stale_grace_sec=90)
        meta = await db.get("cache_meta:plain:meta")
        assert meta["stale_grace_sec"] == 90

    @pytest.mark.asyncio
    async def test_missing_field_reads_back_as_hard_expiry(self, cache):
        from api.core.database import db

        await cache.set("plain:old", {"v": 1}, ttl=60)
        meta = await db.get("cache_meta:plain:old")
        del meta["stale_grace_sec"]
        meta["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        await db.set("cache_meta:plain:old", meta)
        if "plain:old" in cache.memory_cache:
            await cache._evict_from_memory("plain:old")

        read = await cache.get_with_meta("plain:old", allow_stale=True)
        assert not read.hit


class TestThreeStateRead:
    @pytest.mark.asyncio
    async def test_stale_entry_served_with_age_when_allowed(self, cache):
        await cache.set("plain:s", {"v": "old"}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "plain:s", grace=300)

        read = await cache.get_with_meta("plain:s", allow_stale=True)
        assert read.hit and read.stale and not read.fresh
        assert read.value == {"v": "old"}
        assert read.age_sec > 0
        assert read.stale_grace_sec == 300

    @pytest.mark.asyncio
    async def test_get_refuses_stale_but_leaves_the_entry_intact(self, cache):
        await cache.set("plain:keep", {"v": "old"}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "plain:keep", grace=300)

        assert await cache.get("plain:keep") is None
        read = await cache.get_with_meta("plain:keep", allow_stale=True)
        assert read.hit and read.stale, "get() must not have deleted the entry"

    @pytest.mark.asyncio
    async def test_past_the_grace_window_is_a_hard_miss(self, cache):
        from api.core.database import db

        await cache.set("plain:dead", {"v": 1}, ttl=60, stale_grace_sec=30)
        meta = await db.get("cache_meta:plain:dead")
        meta["expires_at"] = (datetime.now(UTC) - timedelta(seconds=120)).isoformat()
        meta["stale_grace_sec"] = 30
        await db.set("cache_meta:plain:dead", meta)
        if "plain:dead" in cache.memory_cache:
            await cache._evict_from_memory("plain:dead")

        read = await cache.get_with_meta("plain:dead", allow_stale=True)
        assert not read.hit

    @pytest.mark.asyncio
    async def test_fresh_read_reports_not_stale(self, cache):
        await cache.set("plain:f", {"v": 1}, ttl=60, stale_grace_sec=300)
        read = await cache.get_with_meta("plain:f")
        assert read.fresh and not read.stale


class TestMemoryTierStaysFreshOnly:
    @pytest.mark.asyncio
    async def test_stale_read_is_not_promoted(self, cache):
        await cache.set("cache:admin:stale", {"v": 1}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "cache:admin:stale", grace=300)

        read = await cache.get_with_meta("cache:admin:stale", allow_stale=True)
        assert read.stale
        assert "cache:admin:stale" not in cache.memory_cache

    @pytest.mark.asyncio
    async def test_promote_refuses_an_explicitly_stale_value(self, cache):
        await cache._promote_to_memory(
            "cache:admin:x", {"v": 1}, access_count=1, stale=True
        )
        assert "cache:admin:x" not in cache.memory_cache


class TestGetOrComputeStalePath:
    @pytest.mark.asyncio
    async def test_stale_hit_returns_immediately_and_refreshes_once(self, cache):
        calls: list[int] = []
        gate = asyncio.Event()

        async def compute():
            calls.append(1)
            await gate.wait()
            return {"v": "new"}

        await cache.set("plain:goc", {"v": "old"}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "plain:goc", grace=300)

        results = await asyncio.gather(
            *[
                cache.get_or_compute("plain:goc", compute, ttl=60, stale_grace_sec=300)
                for _ in range(4)
            ]
        )
        assert all(r == {"v": "old"} for r in results), "stale value must be immediate"
        assert len(calls) == 1, f"expected exactly one refresh, got {len(calls)}"

        gate.set()
        await asyncio.sleep(0)
        await asyncio.gather(*list(cache._writeback_tasks), return_exceptions=True)

    @pytest.mark.asyncio
    async def test_failed_refresh_leaves_the_stale_entry_in_place(self, cache):
        async def boom():
            raise RuntimeError("upstream down")

        await cache.set("plain:fail", {"v": "old"}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "plain:fail", grace=300)

        value = await cache.get_or_compute(
            "plain:fail", boom, ttl=60, stale_grace_sec=300
        )
        assert value == {"v": "old"}
        await asyncio.gather(*list(cache._writeback_tasks), return_exceptions=True)

        read = await cache.get_with_meta("plain:fail", allow_stale=True)
        assert read.hit and read.value == {"v": "old"}, (
            "a broken source must degrade to 'stale until grace expires', "
            "never wipe the last-known-good value"
        )

    @pytest.mark.asyncio
    async def test_none_from_refresh_does_not_overwrite(self, cache):
        async def returns_none():
            return None

        await cache.set("plain:none", {"v": "old"}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "plain:none", grace=300)

        await cache.get_or_compute(
            "plain:none", returns_none, ttl=60, stale_grace_sec=300
        )
        await asyncio.gather(*list(cache._writeback_tasks), return_exceptions=True)

        read = await cache.get_with_meta("plain:none", allow_stale=True)
        assert read.hit and read.value == {"v": "old"}

    @pytest.mark.asyncio
    async def test_cold_miss_still_computes_inline(self, cache):
        calls: list[int] = []

        async def compute():
            calls.append(1)
            return {"v": "fresh"}

        value = await cache.get_or_compute(
            "plain:cold", compute, ttl=60, stale_grace_sec=300
        )
        assert value == {"v": "fresh"}
        assert len(calls) == 1


class TestInvalidationBeatsStale:
    @pytest.mark.asyncio
    async def test_invalidate_by_tags_drops_a_stale_entry(self, cache):
        await cache.set(
            "plain:inv", {"v": "old"}, ttl=60, tags=["t_inv"], stale_grace_sec=300
        )
        await _expire_now(cache, "plain:inv", grace=300)
        assert (await cache.get_with_meta("plain:inv", allow_stale=True)).stale

        await cache.invalidate_by_tags(["t_inv"])
        read = await cache.get_with_meta("plain:inv", allow_stale=True)
        assert not read.hit, "an explicit invalidation must always beat grace"

    @pytest.mark.asyncio
    async def test_refresh_completing_after_invalidation_is_not_written_back(
        self, cache
    ):
        gate = asyncio.Event()

        async def slow_compute():
            await gate.wait()
            return {"v": "pre-mutation"}

        await cache.set(
            "plain:race", {"v": "old"}, ttl=60, tags=["t_race"], stale_grace_sec=300
        )
        await _expire_now(cache, "plain:race", grace=300)

        served = await cache.get_or_compute(
            "plain:race", slow_compute, ttl=60, tags=["t_race"], stale_grace_sec=300
        )
        assert served == {"v": "old"}
        assert "plain:race" in cache._inflight_computes

        await cache.invalidate_by_tags(["t_race"])
        gate.set()
        await asyncio.gather(*list(cache._writeback_tasks), return_exceptions=True)

        read = await cache.get_with_meta("plain:race", allow_stale=True)
        assert not read.hit, "invalidated entry was resurrected by an in-flight refresh"


class TestStatsCounters:
    @pytest.mark.asyncio
    async def test_stale_hit_counted_as_both_hit_and_stale_hit(self, cache):
        await cache.set("plain:stat", {"v": 1}, ttl=60, stale_grace_sec=300)
        await _expire_now(cache, "plain:stat", grace=300)

        before_hits = cache.stats.get("hits", 0)
        before_stale = cache.stats.get("stale_hits", 0)
        await cache.get_with_meta("plain:stat", allow_stale=True)

        assert cache.stats["hits"] == before_hits + 1
        assert cache.stats["stale_hits"] == before_stale + 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
