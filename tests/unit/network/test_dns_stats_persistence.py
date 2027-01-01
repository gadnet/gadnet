import importlib
import json

import pytest

dns_stats_mod = importlib.import_module("api.network.dns_filter.dns_stats")

NOW = 1_790_000_000.0


class _FakeDb:

    def __init__(self):
        self.data = {}
        self.writes = []
        self.durable = []
        self.file_backend = None

    async def set(self, key, value, expire=None, *, durable=True):
        self.data[key] = json.dumps(value)
        self.writes.append(key)
        self.durable.append(durable)
        return True

    async def get(self, key):
        raw = self.data.get(key)
        return None if raw is None else json.loads(raw)

    async def mget(self, keys):
        return [await self.get(k) for k in keys]

    async def mget_primary(self, keys):
        return await self.mget(keys)


@pytest.fixture
def fake_db(monkeypatch):
    db = _FakeDb()
    monkeypatch.setattr(dns_stats_mod, "db", db)
    monkeypatch.setattr(dns_stats_mod, "_persist_interval_sec", lambda: 300)
    return db


@pytest.fixture
def clock(monkeypatch):
    state = {"now": NOW}
    monkeypatch.setattr(dns_stats_mod.time, "time", lambda: state["now"])
    return state


def _fill(agg):
    for _ in range(5):
        agg.record_query("example.com", "A")
    agg.record_query("ads.example", "AAAA")
    agg.record_block("ads.example", source="gadnet-ads")


@pytest.mark.asyncio
async def test_restart_keeps_the_numbers(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    before = agg._compute(clock["now"], 10, 24)
    assert await agg.persist_state(force=True)

    clock["now"] += 30
    fresh = dns_stats_mod.DNSStatsAggregator()
    assert await fresh.restore_state()
    after = fresh._compute(clock["now"], 10, 24)

    for key in ("queries", "blocked", "top_queried", "top_blocked", "query_types"):
        assert after[key] == before[key]
    assert after["blocked_by_list"] == [{"list": "gadnet-ads", "count": 1}]
    assert after["since"] == before["since"]
    assert after["gaps"] == []


@pytest.mark.asyncio
async def test_long_downtime_is_a_gap_not_zero_queries(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)
    saved_at = clock["now"]

    clock["now"] += 3 * 3600
    fresh = dns_stats_mod.DNSStatsAggregator()
    await fresh.restore_state()
    stats = fresh._compute(clock["now"], 10, 24)

    assert stats["gaps"] == [{"start": int(saved_at), "end": int(clock["now"])}]
    gap_points = [p for p in stats["timeline"] if p.get("gap")]
    assert len(gap_points) >= 2
    assert all(p["queries"] == 0 for p in gap_points)
    assert stats["queries"] == 6


@pytest.mark.asyncio
async def test_an_earlier_gap_survives_the_next_restart(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)
    first_gap_start = clock["now"]

    clock["now"] += 3 * 3600
    second = dns_stats_mod.DNSStatsAggregator()
    await second.restore_state()
    second.record_query("example.com", "A")
    await second.persist_state(force=True)

    clock["now"] += 60
    third = dns_stats_mod.DNSStatsAggregator()
    await third.restore_state()
    stats = third._compute(clock["now"], 10, 24)
    assert [g["start"] for g in stats["gaps"]] == [int(first_gap_start)]


@pytest.mark.asyncio
async def test_state_older_than_the_window_is_dropped(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)

    clock["now"] += 30 * 3600
    fresh = dns_stats_mod.DNSStatsAggregator()
    assert not await fresh.restore_state()
    assert fresh.is_empty()
    assert fresh._started_at == clock["now"]


@pytest.mark.asyncio
async def test_empty_aggregator_never_overwrites_a_saved_state(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)
    saved = fake_db.data[dns_stats_mod._STATE_KEY]

    assert not await dns_stats_mod.DNSStatsAggregator().persist_state(force=True)
    assert fake_db.data[dns_stats_mod._STATE_KEY] == saved


@pytest.mark.asyncio
async def test_closed_slice_is_written_once_and_saves_are_paced(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)
    first_slice = f"{dns_stats_mod._STATE_SLICE_PREFIX}{int(NOW // 60) // 10}"

    clock["now"] += 20 * 60
    agg.record_query("later.example", "A")
    fake_db.writes.clear()
    assert await agg.persist_state()
    closed_key = next(
        key for key in fake_db.writes if key.startswith(first_slice + ":")
    )

    clock["now"] += 10
    assert not await agg.persist_state()

    clock["now"] += 301
    fake_db.writes.clear()
    assert await agg.persist_state()
    assert closed_key not in fake_db.writes


@pytest.mark.asyncio
async def test_restore_adds_to_counts_already_recorded(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)

    fresh = dns_stats_mod.DNSStatsAggregator()
    fresh.record_query("example.com", "A")
    await fresh.restore_state()
    stats = fresh._compute(clock["now"], 10, 24)
    assert stats["queries"] == 7
    assert stats["top_queried"][0] == {"domain": "example.com", "count": 6}


@pytest.mark.asyncio
async def test_qps_after_restore_ignores_downtime(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    await agg.persist_state(force=True)
    for _ in range(60):
        agg.record_query("example.com", "A")
    await agg.persist_state(force=True)

    clock["now"] += 3600
    fresh = dns_stats_mod.DNSStatsAggregator()
    await fresh.restore_state()
    clock["now"] += 10
    for _ in range(10):
        fresh.record_query("example.com", "A")
    stats = fresh._compute(clock["now"], 10, 24)
    assert stats["qps"] == 1.0
    assert stats["since"] == round(NOW, 0)


@pytest.mark.asyncio
async def test_start_and_stop_persistence(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    await agg.persist_state(force=True)

    fresh = dns_stats_mod.DNSStatsAggregator()
    await fresh.start_persistence()
    assert dns_stats_mod._SNAPSHOT_KEY in fake_db.data
    assert fresh._persist_task is not None
    original_task = fresh._persist_task
    await fresh.start_persistence()
    assert fresh._persist_task is original_task
    assert fresh._compute(clock["now"], 10, 24)["queries"] == 6
    fresh.record_query("after.example", "A")
    fake_db.writes.clear()
    await fresh.stop_persistence()
    assert fresh._persist_task is None
    assert dns_stats_mod._STATE_KEY in fake_db.writes
    await fresh.start_persistence()
    try:
        assert fresh._compute(clock["now"], 10, 24)["queries"] == 7
    finally:
        await fresh.stop_persistence()


@pytest.mark.parametrize("declined", ["slice", "state"])
async def test_unconfirmed_write_does_not_advance_checkpoint(
    fake_db, clock, monkeypatch, declined
):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    clock["now"] += 20 * 60
    previous_set = fake_db.set

    async def cache_only(key, value, **kwargs):
        if (
            declined == "slice" and key.startswith(dns_stats_mod._STATE_SLICE_PREFIX)
        ) or (declined == "state" and key == dns_stats_mod._STATE_KEY):
            return True
        return await previous_set(key, value, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(fake_db, "set", cache_only)
        assert not await agg.persist_state()

    assert not agg._persisted_slices
    assert not agg._last_persist
    assert dns_stats_mod._STATE_KEY not in fake_db.data
    assert await agg.persist_state()
    assert agg._persisted_slices


async def test_snapshot_keeps_minute_and_slice_from_same_capture(
    fake_db, clock, monkeypatch
):
    agg = dns_stats_mod.DNSStatsAggregator()
    agg.record_query("example.com", "A")
    previous_set = fake_db.set

    async def record_during_save(key, value, **kwargs):
        if key == dns_stats_mod._STATE_KEY:
            agg.record_query("example.com", "A")
        return await previous_set(key, value, **kwargs)

    monkeypatch.setattr(fake_db, "set", record_during_save)
    assert await agg.persist_state(force=True)
    restored = dns_stats_mod.DNSStatsAggregator()
    assert await restored.restore_state()
    stats = restored._compute(clock["now"], 10, 24)
    assert stats["queries"] == 1
    assert stats["top_queried"][0]["count"] == 1


async def test_failed_publication_preserves_previous_checkpoint(
    fake_db, clock, monkeypatch
):
    agg = dns_stats_mod.DNSStatsAggregator()
    agg.record_query("example.com", "A")
    assert await agg.persist_state(force=True)
    agg.record_query("example.com", "A")
    clock["now"] += 20 * 60
    agg.record_query("new.example", "A")
    previous_set = fake_db.set

    async def fail_publish(key, value, **kwargs):
        if key == dns_stats_mod._STATE_KEY:
            return False
        return await previous_set(key, value, **kwargs)

    with monkeypatch.context() as patcher:
        patcher.setattr(fake_db, "set", fail_publish)
        assert not await agg.persist_state(force=True)

    restored = dns_stats_mod.DNSStatsAggregator()
    assert await restored.restore_state()
    stats = restored._compute(clock["now"], 10, 24)
    assert stats["queries"] == 1
    assert stats["top_queried"] == [{"domain": "example.com", "count": 1}]


async def test_restore_legacy_unversioned_slices(fake_db, clock):
    minute = int(clock["now"] // 60)
    await fake_db.set(dns_stats_mod._STATE_KEY, {"minutes": {str(minute): [3, 0]}})
    await fake_db.set(
        f"{dns_stats_mod._STATE_SLICE_PREFIX}{minute // 10}",
        {"q": {"legacy.example": 3}},
    )
    restored = dns_stats_mod.DNSStatsAggregator()
    assert await restored.restore_state()
    stats = restored._compute(clock["now"], 10, 24)
    assert stats["queries"] == 3
    assert stats["top_queried"] == [{"domain": "legacy.example", "count": 3}]


@pytest.mark.parametrize("failure_key", ["checkpoint", "slice"])
async def test_startup_read_failure_defers_save_until_history_is_restored(
    fake_db, clock, monkeypatch, failure_key
):
    owner = dns_stats_mod.DNSStatsAggregator()
    owner.record_query("saved.example", "A")
    clock["now"] += 20 * 60
    assert await owner.persist_state(force=True)
    checkpoint = fake_db.data[dns_stats_mod._STATE_KEY]
    read_primary = fake_db.mget_primary
    available = False

    async def read(keys):
        is_checkpoint = keys == [dns_stats_mod._STATE_KEY]
        if not available and is_checkpoint == (failure_key == "checkpoint"):
            raise OSError("Redis unavailable")
        return await read_primary(keys)

    monkeypatch.setattr(fake_db, "mget_primary", read)
    fresh = dns_stats_mod.DNSStatsAggregator()
    await fresh.start_persistence()
    try:
        fresh.record_query("live.example", "A")
        assert not await fresh.persist_state(force=True)
        assert fake_db.data[dns_stats_mod._STATE_KEY] == checkpoint

        available = True
        assert await fresh.persist_state(force=True)
        assert await fresh.persist_state(force=True)
        restored = dns_stats_mod.DNSStatsAggregator()
        assert await restored.restore_state()
        stats = restored._compute(clock["now"], 10, 24)
        assert stats["queries"] == 2
        assert {row["domain"] for row in stats["top_queried"]} == {
            "saved.example",
            "live.example",
        }
    finally:
        available = True
        await fresh.stop_persistence()


@pytest.mark.asyncio
async def test_unreadable_state_is_ignored(fake_db, clock):
    fake_db.data[dns_stats_mod._STATE_KEY] = json.dumps({"minutes": {"x": [1]}})
    fresh = dns_stats_mod.DNSStatsAggregator()
    assert not await fresh.restore_state()
    assert fresh.is_empty()


def test_persist_interval_has_a_floor(monkeypatch):
    from api.core import config

    monkeypatch.setattr(config, "_get_system_value", lambda *a, **k: "5")
    assert dns_stats_mod._persist_interval_sec() == 30


async def test_state_is_never_written_to_the_encrypted_files(fake_db, clock):
    agg = dns_stats_mod.DNSStatsAggregator()
    _fill(agg)
    assert await agg.persist_state(force=True)
    assert fake_db.writes and not any(fake_db.durable)


async def test_old_file_copies_are_dropped(fake_db):
    class _Backend:
        def __init__(self):
            self.patterns = []

        async def delete_pattern(self, pattern):
            self.patterns.append(pattern)
            return 3

    fake_db.file_backend = _Backend()
    agg = dns_stats_mod.DNSStatsAggregator()
    await agg._drop_file_copies()
    assert fake_db.file_backend.patterns == ["dns:stats:state*"]
