import importlib
import re
from pathlib import Path

import pytest

monitor_mod = importlib.import_module("api.network.dns_filter.dns_query_monitor")
dns_stats_mod = importlib.import_module("api.network.dns_filter.dns_stats")

REPO = Path(__file__).resolve().parents[3]


@pytest.fixture
def aggregator(monkeypatch):
    agg = dns_stats_mod.DNSStatsAggregator()
    monkeypatch.setattr(dns_stats_mod, "dns_stats_aggregator", agg)
    return agg


def _line(body: str) -> str:
    return f"[1790540406] unbound[3633:0] info: {body}"


@pytest.mark.asyncio
async def test_block_is_attributed_to_the_list_that_blocked_it(aggregator):
    monitor_mod.DNSQueryMonitor._record_rpz_decision(
        _line(
            "rpz: applied [gadnet-ads] *.doubleclick.net. nxdomain "
            "192.168.1.10@53321 googleads.g.doubleclick.net. A IN"
        )
    )
    stats = await aggregator.get_stats()
    assert stats["blocked_by_list"] == [{"list": "gadnet-ads", "count": 1}]


@pytest.mark.asyncio
async def test_query_types_and_block_rate(aggregator):
    monitor = monitor_mod.DNSQueryMonitor(log_path="unused")
    for rtype in ("A", "A", "AAAA", "HTTPS"):
        await monitor._process_line(_line(f"192.168.1.10 example.com. {rtype} IN"))
    aggregator.record_block("ads.example", source="gadnet-ads")

    stats = await aggregator.get_stats()
    assert stats["query_types"][0] == {"type": "A", "count": 2}
    assert {t["type"] for t in stats["query_types"]} == {"A", "AAAA", "HTTPS"}
    assert stats["block_rate"] == 25.0


@pytest.mark.asyncio
async def test_timeline_is_24_hourly_points_oldest_first(aggregator):
    now = 1_790_000_000.0
    current_minute = int(now // 60)
    aggregator._buckets[current_minute] = [5, 2]
    aggregator._buckets[current_minute - 3 * 60] = [7, 0]
    aggregator._buckets[current_minute - 30 * 60] = [99, 99]

    timeline = aggregator._timeline(current_minute)

    assert len(timeline) == 24
    assert [p["t"] for p in timeline] == sorted(p["t"] for p in timeline)
    assert timeline[-1] == {
        "t": (current_minute // 60) * 3600,
        "queries": 5,
        "blocked": 2,
    }
    assert timeline[-4]["queries"] == 7
    assert sum(p["queries"] for p in timeline) == 12


@pytest.mark.asyncio
async def test_empty_aggregator_block_rate_is_zero(aggregator, monkeypatch):
    async def _no_snapshot(hours=24):
        return None

    monkeypatch.setattr(aggregator, "read_snapshot_from_redis", _no_snapshot)
    stats = await aggregator.get_stats()
    assert stats["block_rate"] == 0.0
    assert stats["blocked_by_list"] == []
    assert len(stats["timeline"]) == 24


@pytest.mark.asyncio
async def test_mirrored_snapshot_is_sliced_to_the_requested_length(
    aggregator, monkeypatch
):
    snapshot = {
        "queries_24h": 10,
        "top_queried": [{"domain": f"d{i}.example", "count": 1} for i in range(50)],
        "top_blocked": [],
        "blocked_by_list": [{"list": f"gadnet-{i}", "count": 1} for i in range(30)],
    }

    async def _snapshot(hours=24):
        return snapshot

    monkeypatch.setattr(aggregator, "read_snapshot_from_redis", _snapshot)
    stats = await aggregator.get_stats(top_n=20)
    assert len(stats["top_queried"]) == 20
    assert len(stats["blocked_by_list"]) == 20
    assert len(snapshot["top_queried"]) == 50


def test_statistics_is_the_first_and_active_tab():
    html = (REPO / "router/api/templates/dns_filter.html").read_text(encoding="utf-8")
    nav_match = re.search(
        r'<nav\b[^>]*\bid="dns-filter-tabs"[^>]*>(.*?)</nav>', html, re.DOTALL
    )
    assert nav_match is not None
    nav = nav_match[1]
    first = nav[nav.index("<button") : nav.index("</button>")]
    assert 'data-tab="statistics"' in first
    assert re.findall(r'data-tab="([^"]+)"', nav) == [
        "statistics",
        "categories",
        "custom",
        "sources",
        "zones",
        "devices",
        "connections",
        "tls-fp",
        "conditional",
        "upstream",
    ]
    assert "tab-btn active" in first
    assert nav.count("tab-btn active") == 1
    assert html.count('class="tab-content active"') == 1
    assert 'class="tab-content active" role="tabpanel" id="tab-statistics"' in html

    js = (REPO / "router/api/static/js/dns-filter.js").read_text(encoding="utf-8")
    assert "this.activeTab = null;" in js
    assert "await this._switchTab('statistics');" in js


def test_help_links_match_the_order_of_all_filtering_tabs():
    html = (REPO / "router/api/templates/dns_filter.html").read_text(encoding="utf-8")
    navigation = re.search(
        r'<nav\b[^>]*\bid="dns-filter-tabs"[^>]*>(.*?)</nav>', html, re.DOTALL
    )
    help_panel = re.search(
        r'<dialog\b[^>]*\bid="dns-filter-help"[^>]*>(.*?)</dialog>', html, re.DOTALL
    )
    assert navigation is not None and help_panel is not None
    tabs = re.findall(r'data-tab="([^"]+)"', navigation[1])
    assert re.findall(r'data-dns-tab-link="([^"]+)"', help_panel[1]) == tabs
    assert re.findall(r'href="\?tab=([^"]+)"', help_panel[1]) == tabs
    assert help_panel[1].count("<dd>") == len(tabs)
