from __future__ import annotations

import asyncio
import gzip
import importlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from _cov_cache_helpers import (  # noqa: F401
    fake_crypto,
    fake_db,
    fake_system_values,
    make_config,
)

ac = importlib.import_module("api.cache.advanced_cache")
from api.cache.advanced_cache import (
    AdvancedCache,
    CacheEntry,
    CacheLevel,
    CacheStrategy,
    KeyExhaustionError,
    _validate_tag_name,
)


@pytest.fixture
def plain_config(monkeypatch):
    monkeypatch.setattr(ac, "get_config", lambda: make_config(False))


@pytest.fixture
def cache(fake_db, plain_config, fake_system_values):
    return AdvancedCache(default_ttl=60, compression_threshold=64)


@pytest.mark.parametrize(
    "tag", ["10.0.0.1", "alice@example.com", "a" * 32, "0123456789abcdef" * 2]
)
def test_tag_validator_refuses_pii_shaped_labels(tag):
    with pytest.raises(ValueError):
        _validate_tag_name(tag)


def test_tag_validator_refuses_non_strings_and_accepts_labels():
    with pytest.raises(ValueError):
        _validate_tag_name(42)  # type: ignore[arg-type]
    _validate_tag_name("dashboard")


@pytest.mark.parametrize(
    ("strategy", "level"),
    [
        (CacheStrategy.WRITE_THROUGH, CacheLevel.REDIS),
        (CacheStrategy.WRITE_BACK, CacheLevel.REDIS),
        (CacheStrategy.WRITE_TO_LEVEL, CacheLevel.REDIS),
        (CacheStrategy.WRITE_TO_LEVEL, CacheLevel.MEMORY),
    ],
)
@pytest.mark.parametrize("invalid_tag", ["192.168.1.5", "admin@example.com", 42])
async def test_invalid_tag_is_rejected_before_any_cache_mutation(
    cache, fake_db, strategy, level, invalid_tag
):
    assert await cache.set("k", {"revision": "old"}, tags=["reports"]) is True
    original_memory = cache.memory_cache["k"]
    original_store = dict(fake_db.store)
    original_sets = {key: set(value) for key, value in fake_db.sets.items()}
    try:
        assert (
            await cache.set(
                "k",
                {"revision": "new"},
                tags=["reports", invalid_tag],
                strategy=strategy,
                cache_level=level,
            )
            is False
        )
        assert cache.memory_cache["k"] is original_memory
        assert fake_db.store == original_store
        assert fake_db.sets == original_sets
        assert cache._writeback_tasks == set()
    finally:
        await cache.stop()


async def test_deferred_write_uses_validated_tag_snapshot(cache, fake_db):
    tags = ["reports"]
    assert (
        await cache.set("report", 1, tags=tags, strategy=CacheStrategy.WRITE_BACK)
        is True
    )
    tags.append("admin@example.com")
    await asyncio.gather(*list(cache._writeback_tasks))
    assert cache.memory_cache["report"].tags == ["reports"]
    assert fake_db.store["cache_meta:report"]["tags"] == ["reports"]
    assert fake_db.sets["cache_tags:reports"] == {"report"}
    assert "cache_tags:admin@example.com" not in fake_db.sets


async def test_set_then_get_round_trips_json_and_indexes_tags(cache, fake_db):
    assert await cache.set("k1", {"x": [1, 2]}, ttl=60, tags=["dash"]) is True
    assert fake_db.store["cache_meta:k1"]["tags"] == ["dash"]
    assert fake_db.sets["cache_tags:dash"] == {"k1"}
    assert fake_db.expires["cache_tags:dash"] == pytest.approx(60, abs=2)
    assert "k1" in cache.memory_cache
    assert await cache.get("k1") == {"x": [1, 2]}
    assert cache.stats["hits"] == 1


async def test_get_redis_only_path_reads_via_mget_and_bumps_access(cache, fake_db):
    await cache.set("k", "hello", ttl=60, cache_level=CacheLevel.REDIS)
    cache.memory_cache.clear()
    cache.access_order.clear()
    assert await cache.get("k") == "hello"
    meta = fake_db.store["cache_meta:k"]
    assert meta["access_count"] == 1
    assert fake_db.expires["cache_meta:k"] is not None
    assert fake_db.expires["cache_meta:k"] <= 60


async def test_large_payload_is_gzip_compressed_and_decompressed(cache, fake_db):
    big = {"blob": "z" * 5000}
    await cache.set("big", big, ttl=60, strategy=CacheStrategy.WRITE_TO_LEVEL)
    stored = fake_db.store["cache:big"]
    assert fake_db.store["cache_meta:big"]["compressed"] is True
    assert json.loads(gzip.decompress(stored)) == big
    assert cache.stats["compressions"] == 1
    assert await cache.get("big") == big


async def test_compression_offloads_to_thread_above_floor(cache, fake_system_values):
    fake_system_values["CACHE_GZIP_OFFLOAD_MIN_BYTES"] = 100
    data = b"q" * 500
    out, compressed = await cache._compress_if_needed(data)
    assert compressed is True
    assert await cache._decompress_if_needed(out, True) == data


async def test_incompressible_payload_is_stored_raw(cache):
    import os

    noise = os.urandom(200)
    out, compressed = await cache._compress_if_needed(noise)
    assert (out, compressed) == (noise, False)


async def test_compress_error_is_swallowed(cache, monkeypatch):
    def boom(_):
        raise RuntimeError("zlib")

    monkeypatch.setattr(ac.gzip, "compress", boom)
    assert await cache._compress_if_needed(b"a" * 200) == (b"a" * 200, False)


async def test_decompress_handles_str_from_decode_responses_and_garbage(cache):
    packed = gzip.compress(b"payload")
    assert await cache._decompress_if_needed(packed.decode("latin-1"), True) == (
        b"payload"
    )
    assert await cache._decompress_if_needed(b"not gzip", True) == b"not gzip"
    assert await cache._decompress_if_needed("plain", False) == b"plain"
    assert await cache._decompress_if_needed(123, True) == b""  # type: ignore[arg-type]


async def test_serialize_and_deserialize_edges(cache):
    assert await cache._serialize_data("s") == b"s"
    assert await cache._serialize_data(b"b") == b"b"
    assert await cache._serialize_data({"d": datetime(2026, 1, 1)}) == (
        b'{"d": "2026-01-01 00:00:00"}'
    )
    assert await cache._deserialize_data(b"not json") == "not json"
    assert await cache._deserialize_data('{"a": 1}') == {"a": 1}
    assert await cache._deserialize_data(5) is None  # type: ignore[arg-type]
    assert await cache._deserialize_data(b"\xff\xfe") is None


async def test_serialize_failure_returns_empty_bytes(cache, monkeypatch):
    def boom(*a, **k):
        raise TypeError("nope")

    monkeypatch.setattr(ac.json, "dumps", boom)
    assert await cache._serialize_data({"a": 1}) == b""


async def test_miss_counts_and_returns_none(cache):
    assert await cache.get("absent") is None
    read = await cache.get_with_meta("absent")
    assert read.hit is False and read.fresh is False
    assert cache.stats["misses"] == 2


async def test_get_errors_degrade_to_miss(cache, fake_db):
    fake_db.fail_get = True
    assert await cache.get("x") is None
    assert cache.stats["misses"] == 1


async def test_meta_without_payload_is_a_miss(cache, fake_db):
    fake_db.store["cache_meta:orphan"] = {"created_at": None, "expires_at": None}
    assert await cache.get("orphan") is None


async def test_corrupt_meta_is_reaped_on_read(cache, fake_db, monkeypatch):
    fake_db.store["cache:bad"] = b"1"
    fake_db.store["cache_meta:bad"] = 12345
    assert await cache.get("bad") is None
    assert "cache:bad" not in fake_db.store
    assert "cache_meta:bad" not in fake_db.store


async def test_no_expiry_entry_when_ttl_zero(cache, fake_db):
    assert await cache.set("forever", [1], ttl=0) is True
    assert fake_db.store["cache_meta:forever"]["expires_at"] is None
    assert fake_db.expires["cache:forever"] is None
    cache.memory_cache.clear()
    read = await cache.get_with_meta("forever")
    assert read.value == [1] and read.expires_at is None


async def test_set_uses_default_ttl(cache, fake_db):
    await cache.set("d", 1)
    assert fake_db.expires["cache:d"] == pytest.approx(60, abs=2)


async def test_set_failure_on_redis_reports_false(cache, fake_db):
    fake_db.fail_set = True
    assert await cache.set("k", 1) is False


async def test_set_unexpected_exception_reports_false(cache, monkeypatch):
    async def boom(_):
        raise RuntimeError("x")

    monkeypatch.setattr(cache, "_serialize_data", boom)
    assert await cache.set("k", 1) is False


async def test_write_to_redis_refuses_already_expired_entry(cache, fake_db):
    now = datetime.now(UTC)
    entry = CacheEntry(
        key="late", data=b"1", created_at=now, expires_at=now - timedelta(seconds=1)
    )
    assert await cache._write_to_redis(entry) is False
    assert "cache:late" not in fake_db.store


async def test_write_to_level_unknown_level_returns_false(cache):
    entry = CacheEntry(
        key="k", data=b"1", created_at=datetime.now(UTC), expires_at=None
    )
    assert await cache._write_to_level(entry, "nowhere") is False  # type: ignore[arg-type]


async def test_overwrite_moves_entry_between_tag_sets(cache, fake_db):
    await cache.set("k", 1, tags=["a", "b"])
    await cache.set("k", 2, tags=["b", "c"])
    assert "k" not in fake_db.sets["cache_tags:a"]
    assert fake_db.sets["cache_tags:b"] == {"k"}
    assert fake_db.sets["cache_tags:c"] == {"k"}


async def test_memory_level_read_and_expiry(cache):
    await cache.set(
        "m",
        {"v": 1},
        ttl=60,
        cache_level=CacheLevel.MEMORY,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    assert await cache.get("m", CacheLevel.MEMORY) == {"v": 1}
    cache.memory_cache["m"].expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert await cache.get("m", CacheLevel.MEMORY) is None
    assert "m" not in cache.memory_cache


async def test_lru_eviction_drops_oldest_first(
    fake_db, plain_config, fake_system_values
):
    c = AdvancedCache(max_memory_size=1500, compression_threshold=10_000)
    for i in range(4):
        await c.set(
            f"k{i}",
            "x" * 100,
            cache_level=CacheLevel.MEMORY,
            strategy=CacheStrategy.WRITE_TO_LEVEL,
        )
    assert await c.get("k0", CacheLevel.MEMORY) == "x" * 100
    await c.set(
        "k4",
        "x" * 100,
        cache_level=CacheLevel.MEMORY,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    assert c.stats["evictions"] >= 1
    assert "k1" not in c.memory_cache
    assert "k0" in c.memory_cache and "k4" in c.memory_cache
    assert c.current_memory_size <= 1500


async def test_large_memory_entry_evicts_enough_to_fit(cache):
    cache.max_memory_size = 1000
    for key, size in [("oldest", 300), ("recent", 300), ("large", 600)]:
        entry = CacheEntry(
            key=key,
            data=b"x" * size,
            created_at=datetime.now(UTC),
            expires_at=None,
            size_bytes=size,
        )
        assert await cache._write_to_memory(entry) is True
        assert cache.current_memory_size <= cache.max_memory_size
    assert set(cache.memory_cache) == {"recent", "large"}
    assert cache.current_memory_size == 900
    assert cache.stats["evictions"] == 1


async def test_oversized_memory_entry_preserves_existing_cache(cache):
    cache.max_memory_size = 1000
    original = CacheEntry(
        key="other-report",
        data=b"old",
        created_at=datetime.now(UTC),
        expires_at=None,
        size_bytes=300,
    )
    assert await cache._write_to_memory(original) is True
    oversized = CacheEntry(
        key="report",
        data=b"x" * 1200,
        created_at=datetime.now(UTC),
        expires_at=None,
        size_bytes=1200,
    )
    assert await cache._write_to_memory(oversized) is False
    assert cache.memory_cache["other-report"] is original
    assert cache.current_memory_size == 300
    assert cache.stats["evictions"] == 0


async def test_result_exceeding_memory_budget_remains_available_from_redis(cache):
    cache.max_memory_size = 1
    value = {"report": "x" * 2000}
    assert await cache.get_or_compute("large-report", lambda: value, ttl=60) == value
    assert await cache.get("large-report") == value
    assert cache.memory_cache == {}
    assert cache.current_memory_size == 0


async def test_oversized_replacement_does_not_leave_old_memory_value(cache):
    assert await cache.set("report", "old", ttl=60) is True
    assert "report" in cache.memory_cache
    cache.max_memory_size = 1
    assert await cache.set("report", "new", ttl=60) is False
    assert "report" not in cache.memory_cache
    assert await cache.get("report") == "new"
    assert cache.current_memory_size == 0


async def test_rewriting_same_key_does_not_inflate_memory_accounting(cache):
    for i in range(10):
        await cache.set(
            "same",
            "v" * 50,
            cache_level=CacheLevel.MEMORY,
            strategy=CacheStrategy.WRITE_TO_LEVEL,
        )
    assert cache.current_memory_size == cache.memory_cache["same"].size_bytes


async def test_memory_write_error_returns_false(cache, monkeypatch):
    async def boom(required_space):
        raise RuntimeError("evict failed")

    cache.max_memory_size = 1000
    existing = CacheEntry(
        key="existing",
        data=b"1",
        created_at=datetime.now(UTC),
        expires_at=None,
        size_bytes=600,
    )
    assert await cache._write_to_memory(existing) is True
    monkeypatch.setattr(cache, "_evict_lru_memory", boom)
    entry = CacheEntry(
        key="k",
        data=b"1",
        created_at=datetime.now(UTC),
        expires_at=None,
        size_bytes=600,
    )
    assert await cache._write_to_memory(entry) is False


async def test_hot_key_promotes_after_threshold_with_capped_ttl(cache, fake_db):
    await cache.set("p", {"v": 1}, ttl=30, strategy=CacheStrategy.WRITE_TO_LEVEL)
    for _ in range(5):
        await cache.get("p")
    assert "p" not in cache.memory_cache
    await cache.get("p")
    entry = cache.memory_cache["p"]
    remaining = (entry.expires_at - datetime.now(UTC)).total_seconds()
    assert remaining <= 30


async def test_admin_keys_promote_on_first_hit_and_keep_tags(cache, fake_db):
    await cache.set(
        "admin:dash", [1], ttl=60, tags=["dash"], strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    await cache.get("admin:dash")
    assert cache.memory_cache["admin:dash"].tags == ["dash"]
    assert fake_db.store["cache_meta:admin:dash"]["access_count"] == 1


async def test_promote_without_known_count_reads_meta(cache, fake_db):
    await cache.set("admin:x", 5, ttl=60, strategy=CacheStrategy.WRITE_TO_LEVEL)
    fake_db.store["cache_meta:admin:x"]["access_count"] = 3
    await cache._promote_to_memory("admin:x", 5)
    assert "admin:x" in cache.memory_cache
    await cache._promote_to_memory("missing", 5)
    assert "missing" not in cache.memory_cache


async def test_stale_value_is_never_promoted(cache):
    await cache._promote_to_memory("admin:s", 1, access_count=99, stale=True)
    assert "admin:s" not in cache.memory_cache


async def test_promotion_error_is_swallowed(cache, fake_db):
    fake_db.fail_get = True
    await cache._promote_to_memory("admin:e", 1)
    assert "admin:e" not in cache.memory_cache


async def test_delete_clears_all_tiers_and_reverse_index(cache, fake_db):
    await cache.set("d", 1, tags=["t"])
    assert await cache.delete("d") is True
    assert "d" not in cache.memory_cache
    assert "cache:d" not in fake_db.store and "cache_meta:d" not in fake_db.store
    assert "d" not in fake_db.sets.get("cache_tags:t", set())


async def test_delete_reports_false_when_redis_fails(cache, fake_db):
    fake_db.fail_pipeline = True
    assert await cache.delete("d") is False


async def test_read_meta_tags_tolerates_errors_and_bad_shapes(cache, fake_db):
    fake_db.store["cache_meta:a"] = {"tags": "notalist"}
    assert await cache._read_meta_tags("a") == []
    fake_db.store["cache_meta:b"] = {"tags": ["ok", 3]}
    assert await cache._read_meta_tags("b") == ["ok"]
    fake_db.store["cache_meta:c"] = 7
    assert await cache._read_meta_tags("c") == []
    fake_db.fail_get = True
    assert await cache._read_meta_tags("b") == []


async def test_invalidate_by_tags_drops_redis_and_memory_members(cache, fake_db):
    await cache.set("a", 1, tags=["net"])
    await cache.set("b", 2, tags=["net", "dev"])
    await cache.set("c", 3, tags=["other"])
    assert await cache.invalidate_by_tags(["net"]) == 2
    assert "cache:a" not in fake_db.store and "cache:b" not in fake_db.store
    assert "cache:c" in fake_db.store
    assert "a" not in cache.memory_cache and "b" not in cache.memory_cache
    assert "c" in cache.memory_cache
    assert "cache_tags:net" not in fake_db.sets


@pytest.mark.parametrize("lifetimes", [(300, 30), (30, 300), (0, 30), (30, 0)])
async def test_tag_index_outlives_all_members(cache, fake_db, lifetimes):
    for index, lifetime in enumerate(lifetimes):
        await cache.set(
            f"report-{index}",
            {"revision": index},
            ttl=lifetime,
            tags=["reports"],
            strategy=CacheStrategy.WRITE_TO_LEVEL,
        )
    if 0 in lifetimes:
        assert "cache_tags:reports" not in fake_db.expires
    else:
        assert fake_db.expires["cache_tags:reports"] >= 299
    assert fake_db.sets["cache_tags:reports"] == {"report-0", "report-1"}
    assert await cache.invalidate_by_tags(["reports"]) == 2
    assert await cache.get("report-0") is None
    assert await cache.get("report-1") is None


async def test_tag_index_failure_reports_write_failure(cache, fake_db, monkeypatch):
    async def unavailable(*args):
        return None

    monkeypatch.setattr(fake_db, "execute_lua", unavailable)
    assert (
        await cache.set(
            "report", 1, ttl=60, tags=["reports"], strategy=CacheStrategy.WRITE_TO_LEVEL
        )
        is False
    )


async def test_invalidate_by_tags_empty_and_unknown(cache):
    assert await cache.invalidate_by_tags([]) == 0
    assert await cache.invalidate_by_tags(["nothing"]) == 0


@pytest.mark.parametrize("redis_member", [False, True])
async def test_tag_invalidation_clears_memory_only_entries(cache, redis_member):
    await cache.set(
        "memory-report",
        {"revision": 1},
        ttl=60,
        tags=["reports"],
        cache_level=CacheLevel.MEMORY,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    await cache.set(
        "other-report",
        {"revision": 2},
        ttl=60,
        tags=["other"],
        cache_level=CacheLevel.MEMORY,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    if redis_member:
        await cache.set("redis-report", 3, ttl=60, tags=["reports"])

    assert await cache.invalidate_by_tags(["reports"]) == 1 + int(redis_member)
    assert await cache.get("memory-report", cache_level=CacheLevel.MEMORY) is None
    assert await cache.get("other-report", cache_level=CacheLevel.MEMORY) == {
        "revision": 2
    }
    assert cache.current_memory_size == sum(
        entry.size_bytes for entry in cache.memory_cache.values()
    )


async def test_tag_invalidation_drops_local_directory_when_redis_pipeline_fails(
    cache, fake_db
):
    await cache.set(
        "remote-report", 1, tags=["users"], strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    await cache.set(
        "voice-directory",
        ["old account"],
        tags=["users"],
        cache_level=CacheLevel.MEMORY,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    await cache.set("other", 2, tags=["unrelated"], cache_level=CacheLevel.MEMORY)
    fake_db.fail_pipeline = True
    assert await cache.invalidate_by_tags(["users"]) == 1
    assert await cache.get("voice-directory", cache_level=CacheLevel.MEMORY) is None
    assert await cache.get("other", cache_level=CacheLevel.MEMORY) == 2
    assert "cache:remote-report" in fake_db.store


async def test_get_stats_hit_ratio_and_redis_count(cache, fake_db):
    assert (await cache.get_stats())["hit_ratio"] == 0
    await cache.set("a", 1)
    await cache.get("a")
    await cache.get("nope")
    stats = await cache.get_stats()
    assert stats["hit_ratio"] == 0.5
    assert stats["redis_entries"] == 1
    assert stats["memory_entries"] == 1
    fake_db.fail_count = True
    assert (await cache.get_stats())["redis_entries"] == 0


async def test_cleanup_loop_evicts_expired_memory_entries(cache, monkeypatch):
    await cache.set(
        "old", 1, cache_level=CacheLevel.MEMORY, strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    await cache.set(
        "new", 1, cache_level=CacheLevel.MEMORY, strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    cache.memory_cache["old"].expires_at = datetime.now(UTC) - timedelta(seconds=1)
    calls = {"n": 0}

    async def fake_sleep(_):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("tick failure is logged, loop continues")
        if calls["n"] > 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(ac.asyncio, "sleep", fake_sleep)
    await cache._cleanup_loop()
    assert "old" not in cache.memory_cache and "new" in cache.memory_cache


async def test_start_and_stop_drain_background_tasks(cache):
    await cache.start()
    cleanup = cache._cleanup_task
    assert cleanup is not None
    await cache.start()
    assert cache._cleanup_task is cleanup
    pending = asyncio.create_task(asyncio.Event().wait())
    cache._writeback_tasks.add(pending)
    await cache.stop()
    assert cleanup.done() and cache._cleanup_task is None
    assert pending.cancelled()
    assert not cache._writeback_tasks


async def test_write_back_reaches_redis_without_initial_delay(cache, fake_db):
    assert await cache.set("wb", {"v": 1}, strategy=CacheStrategy.WRITE_BACK) is True
    assert "wb" in cache.memory_cache
    await asyncio.gather(*list(cache._writeback_tasks))
    assert fake_db.store["cache_meta:wb"]["tags"] == []


async def test_delayed_write_retries_with_backoff_then_gives_up(cache, monkeypatch):
    sleeps: list[float] = []
    attempts = {"n": 0}

    async def fake_sleep(s):
        sleeps.append(s)

    async def failing(_entry):
        attempts["n"] += 1
        if attempts["n"] == 2:
            raise RuntimeError("boom")
        return False

    monkeypatch.setattr(ac.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(cache, "_write_to_redis", failing)
    entry = CacheEntry(
        key="k", data=b"1", created_at=datetime.now(UTC), expires_at=None
    )
    await cache._delayed_redis_write(entry)
    assert attempts["n"] == 3
    assert sleeps == [2.0, 4.0]


async def test_delayed_write_succeeds_on_retry(cache, monkeypatch):
    results = iter([False, True])

    async def flaky(_entry):
        return next(results)

    async def fake_sleep(_):
        return None

    monkeypatch.setattr(ac.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(cache, "_write_to_redis", flaky)
    entry = CacheEntry(
        key="k", data=b"1", created_at=datetime.now(UTC), expires_at=None
    )
    await cache._delayed_redis_write(entry)


async def test_delayed_write_propagates_cancellation(cache, monkeypatch):
    async def cancelled(_entry):
        raise asyncio.CancelledError

    monkeypatch.setattr(cache, "_write_to_redis", cancelled)
    entry = CacheEntry(
        key="k", data=b"1", created_at=datetime.now(UTC), expires_at=None
    )
    with pytest.raises(asyncio.CancelledError):
        await cache._delayed_redis_write(entry)


async def test_encrypted_entry_round_trips_and_never_stores_plaintext(
    fake_db, fake_crypto, fake_system_values
):
    c = AdvancedCache(compression_threshold=10)
    secret = {"user": "alice", "pad": "y" * 100}
    assert await c.set("e", secret, ttl=60, encrypt=True, tags=["users"]) is True
    assert isinstance(fake_db.store["cache:e"], str)
    assert fake_db.store["cache:e"].startswith("ENC:")
    assert isinstance(fake_db.store["cache_meta:e"], str)
    assert c.encryption_count == 2
    c.memory_cache.clear()
    c.access_order.clear()
    assert await c.get("e") == secret
    assert c._meta_bump_pending["e"] == 1
    assert await c._read_meta_tags("e") == ["users"]


async def test_encrypt_flag_ignored_when_global_kill_switch_off(cache, fake_db):
    await cache.set("e", {"a": 1}, encrypt=True)
    assert isinstance(fake_db.store["cache_meta:e"], dict)


async def test_encrypted_payload_decrypt_failure_is_a_miss(
    fake_db, fake_crypto, fake_system_values
):
    c = AdvancedCache()
    await c.set("e", {"a": 1}, encrypt=True, strategy=CacheStrategy.WRITE_TO_LEVEL)
    fake_db.store["cache:e"] = "ENC:garbage-not-b64!"
    assert await c.get("e") is None


async def test_undecryptable_meta_reaps_entry(fake_db, fake_crypto, fake_system_values):
    c = AdvancedCache()
    await c.set("e", 1, encrypt=True, strategy=CacheStrategy.WRITE_TO_LEVEL)
    fake_crypto["fail_decrypt"] = True
    assert await c.get("e") is None
    assert "cache:e" not in fake_db.store


async def test_bytes_meta_is_decoded_before_decrypt(fake_db, fake_crypto):
    c = AdvancedCache()
    meta = {"tags": ["x"]}
    blob = "ENC:" + __import__("base64").b64encode(json.dumps(meta).encode()).decode()
    assert await c._decode_meta(blob.encode()) == meta


async def test_pending_bump_map_is_bounded(fake_db, fake_crypto, fake_system_values):
    c = AdvancedCache()
    c._META_BUMP_PENDING_CAP = 2
    for k in ("a", "b", "c"):
        await c.set(k, 1, encrypt=True, strategy=CacheStrategy.WRITE_TO_LEVEL)
        await c.get(k)
    assert list(c._meta_bump_pending) == ["b", "c"]


async def test_key_exhaustion_refuses_encrypted_writes_but_not_plain(
    fake_db, fake_crypto, fake_system_values
):
    c = AdvancedCache()
    c.encryption_count = ac._ENCRYPTION_COUNT_FLOOR
    with pytest.raises(KeyExhaustionError):
        c._enforce_encryption_budget()
    assert c._encryption_exhausted is True
    with pytest.raises(KeyExhaustionError):
        c._enforce_encryption_budget()
    assert await c.set("e", 1, encrypt=True) is False
    assert "cache:e" not in fake_db.store
    assert await c.set("p", 1, encrypt=False) is True


async def test_getdel_memory_tier(cache, monkeypatch):
    await cache.set(
        "g",
        {"v": 1},
        cache_level=CacheLevel.MEMORY,
        strategy=CacheStrategy.WRITE_TO_LEVEL,
    )
    decompress = cache._decompress_if_needed

    async def check_evicted_before_decode(data, compressed):
        assert "g" not in cache.memory_cache
        assert "g" not in cache.access_order
        return await decompress(data, compressed)

    monkeypatch.setattr(cache, "_decompress_if_needed", check_evicted_before_decode)
    assert await cache.getdel("g", CacheLevel.MEMORY) == {"v": 1}
    assert await cache.getdel("g", CacheLevel.MEMORY) is None
    await cache.set(
        "x", 1, cache_level=CacheLevel.MEMORY, strategy=CacheStrategy.WRITE_TO_LEVEL
    )
    cache.memory_cache["x"].expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert await cache.getdel("x", CacheLevel.MEMORY) is None


async def test_getdel_fallback_path_consumes_value_once(cache, fake_db):
    await cache.set("one", "secret", tags=["eph"])
    assert await cache.getdel("one") == "secret"
    assert await cache.getdel("one") is None
    assert "one" not in cache.memory_cache
    assert "one" not in fake_db.sets.get("cache_tags:eph", set())


class _GetdelClient:
    def __init__(self, db, fail=False):
        self.db = db
        self.fail = fail

    async def getdel(self, key):
        if self.fail:
            raise RuntimeError("no GETDEL")
        return self.db.store.pop(key, None)


async def test_getdel_atomic_path(cache, fake_db):
    from types import SimpleNamespace

    fake_db.redis_backend = SimpleNamespace(client=_GetdelClient(fake_db))
    await cache.set("a", {"k": 1}, strategy=CacheStrategy.WRITE_TO_LEVEL)
    assert await cache.getdel("a") == {"k": 1}
    assert "cache_meta:a" not in fake_db.store
    assert await cache.getdel("a") is None


async def test_getdel_atomic_failure_falls_back(cache, fake_db):
    from types import SimpleNamespace

    fake_db.redis_backend = SimpleNamespace(client=_GetdelClient(fake_db, fail=True))
    await cache.set("a", 7, strategy=CacheStrategy.WRITE_TO_LEVEL)
    assert await cache.getdel("a") == 7


async def test_getdel_unexpected_error_is_a_miss(cache, monkeypatch):
    async def boom(_key):
        raise RuntimeError("x")

    monkeypatch.setattr(cache, "delete", boom)
    assert await cache.getdel("a") is None


async def test_get_with_meta_exposes_age_and_expiry(cache, fake_db):
    await cache.set("m", 1, ttl=60, strategy=CacheStrategy.WRITE_TO_LEVEL)
    created = datetime.now(UTC) - timedelta(seconds=10)
    fake_db.store["cache_meta:m"]["created_at"] = created.isoformat()
    read = await cache.get_with_meta("m")
    assert read.fresh and read.age_sec >= 9
    assert read.generated_at == created
    assert read.expires_at is not None


def test_build_cache_read_tolerates_bad_timestamps():
    r = AdvancedCache._build_cache_read(
        1, {"created_at": "garbage", "expires_at": "garbage"}
    )
    assert r.hit and r.generated_at is None and r.expires_at is None
