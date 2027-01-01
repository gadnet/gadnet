from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta

import pytest

from api.network.dns_filter.dns_stats import DNSStatsAggregator

monitor_mod = importlib.import_module("api.network.dns_filter.dns_query_monitor")

_PREFIX = "[1790540406] unbound[3633:0] info: "


def _line(body: str) -> str:
    return _PREFIX + body


@pytest.fixture
def aggregator(monkeypatch):
    agg = DNSStatsAggregator()
    import api.network.dns_filter.dns_stats as stats_mod

    monkeypatch.setattr(stats_mod, "dns_stats_aggregator", agg)
    return agg


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            "rpz: applied [gadnet-ads] *.doubleclick.net. nxdomain "
            "192.168.1.10@53321 googleads.g.doubleclick.net. A IN",
            "googleads.g.doubleclick.net",
        ),
        (
            "rpz: applied [gadnet-rpz-guest] tracker.example. nodata "
            "10.0.2.7@4000 tracker.example. AAAA IN",
            "tracker.example",
        ),
        (
            "rpz: applied bad.example. drop fd00::5@53 bad.example. HTTPS IN",
            "bad.example",
        ),
    ],
)
def test_block_actions_are_counted_under_the_queried_name(aggregator, body, expected):
    monitor_mod.DNSQueryMonitor._record_rpz_decision(_line(body))
    assert sum(sl.blocked[expected] for sl in aggregator._slices.values()) == 1
    assert sum(b[1] for b in aggregator._buckets.values()) == 1


@pytest.mark.parametrize(
    "body",
    [
        "rpz: applied [gadnet-allow] ok.example. passthru 192.168.1.10@1 ok.example. A IN",
        "rpz: applied [gadnet-safesearch] www.google.com. local-data "
        "192.168.1.10@1 www.google.com. A IN",
        "rpz: applied [gadnet-ads] ads.example. nxdomain 127.0.0.1@1 ads.example. A IN",
    ],
)
def test_non_blocks_and_loopback_are_not_counted(aggregator, body):
    monitor_mod.DNSQueryMonitor._record_rpz_decision(_line(body))
    assert not any(sl.blocked for sl in aggregator._slices.values())
    assert aggregator.is_empty()


@pytest.mark.asyncio
async def test_rpz_line_is_not_treated_as_a_query(aggregator):
    monitor = monitor_mod.DNSQueryMonitor(log_path="unused")
    await monitor._process_line(
        _line(
            "rpz: applied [gadnet-ads] ads.example. nxdomain "
            "192.168.1.10@1 ads.example. A IN"
        )
    )
    stats = await aggregator.get_stats()
    assert stats["blocked_24h"] == 1
    assert stats["queries_24h"] == 0


@pytest.mark.asyncio
async def test_blocked_connections_count_only_the_last_24h(monkeypatch):
    from api.network.tls_fingerprint import manager as tls_manager

    now = datetime.now(UTC)
    log = [
        {"timestamp": (now - timedelta(minutes=5)).isoformat()},
        {"timestamp": (now - timedelta(hours=23)).isoformat()},
        {"timestamp": (now - timedelta(hours=25)).isoformat()},
        {"timestamp": (now - timedelta(days=3)).isoformat()},
    ]

    async def _get(key):
        return log if key == tls_manager.KEY_BLOCKED_LOG else None

    monkeypatch.setattr(tls_manager.db, "get", _get)
    assert await tls_manager.tls_fingerprint_manager.count_blocked_connections(24) == 2


@pytest.mark.asyncio
async def test_blocked_today_is_unknown_not_zero_when_unreadable(monkeypatch):
    from api.admin import pwa
    from api.network.tls_fingerprint import manager as tls_manager

    async def _boom(key):
        raise ConnectionError("redis down")

    monkeypatch.setattr(tls_manager.db, "get", _boom)
    assert await pwa._blocked_connections_24h() is None
