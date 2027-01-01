from __future__ import annotations

import time
from unittest.mock import AsyncMock

import pytest

pytestmark = pytest.mark.asyncio


class FakeZDB:

    def __init__(self):
        self.z: dict[str, dict[str, float]] = {}
        self.kv: dict[str, object] = {}
        self.ttl: dict[str, int] = {}

    async def zadd(self, key, member, score):
        self.z.setdefault(key, {})[member] = score
        return 1

    async def zremrangebyscore(self, key, mn, mx):
        bucket = self.z.get(key, {})
        rm = [m for m, s in bucket.items() if mn <= s <= mx]
        for m in rm:
            del bucket[m]
        return len(rm)

    async def zrevrangebyscore(self, key, min_score, max_score, offset=0, count=None):
        bucket = self.z.get(key, {})
        items = sorted(bucket.items(), key=lambda kv: kv[1], reverse=True)
        members = [m for m, s in items if min_score <= s <= max_score]
        if count is not None:
            members = members[offset : offset + count]
        return members

    async def expire(self, key, seconds):
        self.ttl[key] = seconds
        return True

    async def get(self, key):
        return self.kv.get(key)


async def test_metrics_history_record_and_series_roundtrip(monkeypatch):
    from api.monitoring import metrics_history

    fake = FakeZDB()
    monkeypatch.setattr(metrics_history, "db", fake)

    base = time.time()
    for i in range(5):
        await metrics_history.record("cpu_temp", 40.0 + i, ts=base - (4 - i) * 30)

    points = await metrics_history.series("cpu_temp", 3600)
    assert [p["v"] for p in points] == [40.0, 41.0, 42.0, 43.0, 44.0]
    assert points == sorted(points, key=lambda p: p["t"])
    assert metrics_history._key("cpu_temp") in fake.ttl


async def test_metrics_history_unknown_series_ignored(monkeypatch):
    from api.monitoring import metrics_history

    fake = FakeZDB()
    monkeypatch.setattr(metrics_history, "db", fake)

    await metrics_history.record("not_a_series", 1.0)
    assert fake.z == {}
    assert await metrics_history.series("not_a_series") == []


async def test_metrics_history_nan_and_none_guard(monkeypatch):
    from api.monitoring import metrics_history

    fake = FakeZDB()
    monkeypatch.setattr(metrics_history, "db", fake)

    await metrics_history.record("cpu_percent", float("nan"))
    await metrics_history.record("cpu_percent", None)
    assert fake.z == {}


async def test_metrics_history_window_clamped(monkeypatch):
    from api.monitoring import metrics_history

    fake = FakeZDB()
    monkeypatch.setattr(metrics_history, "db", fake)
    cfg_window = metrics_history._window_seconds()
    pts = await metrics_history.series("dns_qps", cfg_window * 100)
    assert pts == []


async def test_dns_stats_counts_and_top_lists(monkeypatch):
    from api.network.dns_filter import dns_stats as dns_stats_mod

    fake = FakeZDB()
    monkeypatch.setattr(dns_stats_mod, "db", fake)

    agg = dns_stats_mod.DNSStatsAggregator()
    for _ in range(3):
        agg.record_query("a.com")
    agg.record_query("b.com")
    agg.record_block("ad.com")
    agg.record_block("ad.com")

    stats = await agg.get_stats()
    assert stats["queries_24h"] == 4
    assert stats["blocked_24h"] == 2
    assert stats["allowed_24h"] == 2
    assert stats["top_queried"][0] == {"domain": "a.com", "count": 3}
    assert stats["top_blocked"][0] == {"domain": "ad.com", "count": 2}
    assert stats["qps"] >= 0
    assert stats["window_hours"] == 24


async def test_dns_stats_blocked_headline_counts_only_observed_blocks(monkeypatch):
    from api.network.dns_filter import dns_stats as dns_stats_mod

    fake = FakeZDB()
    fake.kv["dns:blocked_today"] = 500
    monkeypatch.setattr(dns_stats_mod, "db", fake)

    agg = dns_stats_mod.DNSStatsAggregator()
    agg.record_query("x.com")
    agg.record_query("ads.example")
    agg.record_block("ads.example")
    stats = await agg.get_stats()
    assert stats["blocked_24h"] == 1
    assert stats["allowed_24h"] == 1


async def test_dns_stats_trim_caps_counter():
    from api.network.dns_filter import dns_stats as dns_stats_mod

    agg = dns_stats_mod.DNSStatsAggregator()
    total = dns_stats_mod._SLICE_TOP_CAP + 50
    for i in range(total):
        agg.record_query(f"d{i}.com")
    sizes = [len(sl.queried) for sl in agg._slices.values()]
    assert all(n <= dns_stats_mod._SLICE_TOP_CAP for n in sizes)
    assert sum(sizes) < total


async def test_derive_environment_maps_system_info():
    from api.admin.pwa import _derive_environment

    env = _derive_environment(
        {
            "hostname": "gadnet-router",
            "versions": {
                "app_version": "1.0.0",
                "alpine_version": "3.19.1",
                "kernel_version": "6.6.8",
            },
            "cpu": {"model": "Cortex-A76", "cores": 4},
            "uptime": {
                "uptime_formatted": "1 day",
                "boot_time": "2025-01-05T00:00:00Z",
            },
            "cpu_temperature": {"celsius": 42.3, "available": True},
        }
    )
    assert env["hostname"] == "gadnet-router"
    assert env["alpine_version"] == "3.19.1"
    assert env["kernel_version"] == "6.6.8"
    assert env["cpu_model"] == "Cortex-A76"
    assert env["cpu_temp_c"] == 42.3
    assert env["uptime_formatted"] == "1 day"


async def test_derive_environment_handles_empty():
    from api.admin.pwa import _derive_environment

    env = _derive_environment({})
    assert env["alpine_version"] is None
    assert env["cpu_temp_c"] is None


async def test_get_cert_expiry_soon_filters_and_sorts(monkeypatch):
    from api.admin.pwa import _get_cert_expiry_soon
    from api.certificates import internal_ca

    now = time.time()

    def iso(days):
        from datetime import UTC, datetime, timedelta

        return (datetime.now(UTC) + timedelta(days=days)).isoformat()

    fake_ca = AsyncMock()
    fake_ca.list_certificates = AsyncMock(
        return_value={
            "certificates": {
                "1": {"common_name": "soon.gadnet", "expiry_date": iso(5)},
                "2": {"common_name": "later.gadnet", "expiry_date": iso(200)},
                "3": {"common_name": "verysoon.gadnet", "expiry_date": iso(1)},
            }
        }
    )
    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", lambda: fake_ca)

    out = await _get_cert_expiry_soon(warning_days=30)
    names = [c["name"] for c in out]
    assert names == ["verysoon.gadnet", "soon.gadnet"]
    assert out[0]["days"] <= out[1]["days"]


async def test_setup_ap_and_inactive_certificates_are_not_flagged(monkeypatch):
    from datetime import UTC, datetime, timedelta

    from api.admin.pwa import _get_cert_expiry_soon
    from api.certificates import internal_ca

    def iso(days):
        return (datetime.now(UTC) + timedelta(days=days)).isoformat()

    fake_ca = AsyncMock()
    fake_ca.list_certificates = AsyncMock(
        return_value={
            "certificates": {
                "1": {
                    "common_name": "setup.gadnet",
                    "certificate_type": "server",
                    "status": "active",
                    "expiry_date": iso(3),
                },
                "2": {
                    "common_name": "setup.gadnet.lan",
                    "certificate_type": internal_ca.SETUP_AP_CERT_TYPE,
                    "status": "active",
                    "expiry_date": iso(-2),
                },
                "3": {
                    "common_name": "old.gadnet",
                    "status": "revoked",
                    "expiry_date": iso(4),
                },
                "4": {
                    "common_name": "admin.gadnet.lan",
                    "certificate_type": "server",
                    "status": "active",
                    "expiry_date": iso(6),
                },
            }
        }
    )
    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", lambda: fake_ca)

    out = await _get_cert_expiry_soon(warning_days=30)
    assert [c["name"] for c in out] == ["admin.gadnet.lan"]


async def test_monitoring_config_metrics_history_defaults():
    from api.core.config import MonitoringConfig

    m = MonitoringConfig()
    assert m.METRICS_HISTORY_ENABLED is True
    assert m.METRICS_HISTORY_SAMPLE_SEC == 30
    assert m.METRICS_HISTORY_WINDOW_SEC == 86400
    assert m.METRICS_HISTORY_MAX_POINTS == 120
    assert m.DASHBOARD_TTL_DNS_STATS_SEC >= 1
    assert m.DASHBOARD_TTL_SECURITY_SUMMARY_SEC >= 1


async def test_metrics_history_endpoint_single_vs_multi(monkeypatch):
    from api.admin.routes import dashboard_metrics

    async def fake_series(name, window=None, **kw):
        return [{"t": 1.0, "v": 5.0}] if name == "cpu_temp" else []

    monkeypatch.setattr(dashboard_metrics.metrics_history, "series", fake_series)

    single = await dashboard_metrics.metrics_history_endpoint(
        series="cpu_temp", window=1800
    )
    assert single["series"] == "cpu_temp"
    assert single["window"] == 1800
    assert single["window_max"] >= 1800
    assert single["points"] == [{"t": 1.0, "v": 5.0}]

    multi = await dashboard_metrics.metrics_history_endpoint(
        series="cpu_temp,dns_qps", window=None
    )
    assert set(multi["series"].keys()) == {"cpu_temp", "dns_qps"}
    assert multi["series"]["cpu_temp"] == [{"t": 1.0, "v": 5.0}]
    assert multi["series"]["dns_qps"] == []
