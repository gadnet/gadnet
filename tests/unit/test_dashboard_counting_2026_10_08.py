from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi import HTTPException

from api.network.dns_filter import dns_stats as dns_stats_mod

NOW = 1_790_000_000.0
MINUTE = int(NOW // 60)


def _agg_at(started_minutes_ago: int = 3 * 24 * 60) -> dns_stats_mod.DNSStatsAggregator:
    agg = dns_stats_mod.DNSStatsAggregator()
    agg._started_at = NOW - started_minutes_ago * 60
    return agg


def _record(agg, minutes_ago: int, domain: str, *, blocked: bool = False) -> None:
    ts = NOW - minutes_ago * 60
    with patch.object(dns_stats_mod.time, "time", return_value=ts):
        if blocked:
            agg.record_block(domain, source="gadnet-ads")
        else:
            agg.record_query(domain, "A")


def test_every_figure_covers_the_same_window():
    agg = _agg_at()
    _record(agg, 2, "recent.example")
    _record(agg, 2, "ads.example", blocked=True)
    _record(agg, 3 * 60, "older.example")
    _record(agg, 30 * 60, "stale.example")

    one = agg._compute(NOW, 10, 1)
    six = agg._compute(NOW, 10, 6)
    day = agg._compute(NOW, 10, 24)

    assert (one["queries"], six["queries"], day["queries"]) == (1, 2, 2)
    assert [d["domain"] for d in one["top_queried"]] == ["recent.example"]
    assert {d["domain"] for d in six["top_queried"]} == {
        "recent.example",
        "older.example",
    }
    assert "stale.example" not in {d["domain"] for d in day["top_queried"]}
    assert one["blocked_by_list"] == [{"list": "gadnet-ads", "count": 1}]
    assert sum(t["count"] for t in day["query_types"]) == day["queries"]


def test_window_start_is_aligned_and_never_longer_than_asked():
    agg = _agg_at()
    _record(agg, 0, "a.example")
    for hours, step, align in ((1, 300, 600), (6, 1800, 1800), (24, 3600, 3600)):
        stats = agg._compute(NOW, 10, hours)
        covered = NOW - stats["window_start"]
        assert hours * 3600 - align <= covered <= hours * 3600
        assert stats["timeline_step_sec"] == step
        assert stats["timeline"][0]["t"] == stats["window_start"]
        assert sum(p["queries"] for p in stats["timeline"]) == stats["queries"]
    assert len(agg._compute(NOW, 10, 24)["timeline"]) == 24
    assert len(agg._compute(NOW, 10, 1)["timeline"]) <= 12


def test_legacy_24h_keys_only_on_the_24h_answer():
    agg = _agg_at()
    _record(agg, 1, "a.example")
    assert agg._compute(NOW, 10, 24)["queries_24h"] == 1
    assert "queries_24h" not in agg._compute(NOW, 10, 1)


def test_qps_divides_by_the_seconds_its_buckets_span():
    agg = _agg_at()
    for minutes_ago in range(5):
        for _ in range(60):
            _record(agg, minutes_ago, "a.example")
    _record(agg, 5, "outside.example")
    now = MINUTE * 60 + 30.0
    stats = agg._compute(now, 10, 24)
    assert stats["qps"] == round(300 / 270, 2)


def test_coverage_start_says_when_counting_began():
    agg = _agg_at(started_minutes_ago=30)
    _record(agg, 1, "a.example")
    stats = agg._compute(NOW, 10, 6)
    assert stats["coverage_start"] == round(NOW - 30 * 60)
    assert stats["coverage_start"] > stats["window_start"]


@pytest.mark.asyncio
async def test_each_window_has_its_own_snapshot(monkeypatch):
    stored: dict = {}

    class _DB:
        async def set(self, key, value, expire=None):
            stored[key] = value

        async def get(self, key):
            return stored.get(key)

    monkeypatch.setattr(dns_stats_mod, "db", _DB())
    agg = dns_stats_mod.DNSStatsAggregator()
    agg.record_query("a.example", "A")
    await agg.mirror_snapshot_to_redis()
    assert set(stored) == {
        "dns:stats:snapshot",
        "dns:stats:snapshot:1",
        "dns:stats:snapshot:6",
    }
    empty = dns_stats_mod.DNSStatsAggregator()
    assert (await empty.get_stats(hours=6))["window_hours"] == 6


@pytest.mark.asyncio
async def test_dns_stats_endpoint_refuses_an_unoffered_window():
    from api.admin.routes import dashboard_metrics

    with pytest.raises(HTTPException) as exc:
        await dashboard_metrics.dns_stats(top_n=10, hours=2)
    assert exc.value.status_code == 422


@pytest.mark.asyncio
async def test_monitor_does_not_replay_an_existing_log(tmp_path, monkeypatch):
    import importlib

    mon_mod = importlib.import_module("api.network.dns_filter.dns_query_monitor")

    log = tmp_path / "unbound.log"
    log.write_text(
        "[1] unbound[1:0] info: 192.168.1.10 old.example. A IN\n", encoding="utf-8"
    )
    monitor = mon_mod.DNSQueryMonitor(log_path=str(log))
    seen: list[str] = []

    async def _process(line):
        seen.append(line)
        monitor._running = False

    async def _noop(*_a, **_k):
        return None

    async def _sleep(_s):
        if not seen:
            with log.open("a", encoding="utf-8") as f:
                f.write("[2] unbound[1:0] info: 192.168.1.10 new.example. A IN\n")
        else:
            monitor._running = False

    monkeypatch.setattr(monitor, "_process_line", _process)
    monkeypatch.setattr(monitor, "_refresh_heartbeat", _noop)
    monkeypatch.setattr(monitor, "_flush_ai_usage", _noop)
    monkeypatch.setattr(mon_mod.asyncio, "sleep", _sleep)
    monitor._running = True
    await monitor._monitor_loop()
    assert seen and "new.example" in seen[0]
    assert not any("old.example" in line for line in seen)


def test_downsample_averages_into_time_buckets_and_keeps_gaps():
    from api.monitoring.metrics_history import downsample

    start, end = 0.0, 1000.0
    points = [{"t": float(t), "v": 1.0} for t in range(0, 500, 5)]
    points += [{"t": float(t), "v": 3.0} for t in range(900, 1000, 5)]
    out = downsample(points, start, end, 10)
    assert len(out) == 6
    assert out[0]["v"] == 1.0 and out[-1]["v"] == 3.0
    assert all(out[i]["t"] < out[i + 1]["t"] for i in range(len(out) - 1))
    assert downsample(points[:5], start, end, 10) == points[:5]


def test_window_for_clamps_to_retention():
    from api.monitoring import metrics_history

    with patch.object(metrics_history, "_window_seconds", return_value=86400):
        assert metrics_history.window_for(None) == 86400
        assert metrics_history.window_for(1800) == 1800
        assert metrics_history.window_for(10**7) == 86400


@pytest.mark.asyncio
async def test_refusals_in_24h_do_not_count_a_25th_hour(monkeypatch):
    from api.auth import refusal_counters as rc

    class _DB:
        def __init__(self):
            self.kv: dict = {}

        async def mget(self, keys):
            return [self.kv.get(k) for k in keys]

    db = _DB()
    monkeypatch.setattr(rc, "db", db)
    end = 100 * 3600 + 1800.0
    start = end - 86400
    db.kv[rc._KEY.format(kind=rc.THREAT, hour=76)] = 10
    db.kv[rc._KEY.format(kind=rc.THREAT, hour=100)] = 3
    counts = await rc.count_refusals(start, end)
    assert counts[rc.THREAT] == 8
