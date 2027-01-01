from __future__ import annotations

import ipaddress
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from api.core import config as cfg
from api.network import threat_ip as ti
from api.network.netfilter import names, nft

SPAMHAUS = """; Spamhaus DROP List 2026/10/15 - (c) 2026 The Spamhaus Project SLU
; https://www.spamhaus.org/drop/drop.txt
1.10.16.0/20 ; SBL256894
1.19.0.0/16 ; SBL434604
2.56.192.0/22 ; SBL459831
; EOF
"""
SPAMHAUS_V6 = """; Spamhaus IPv6 DROP List
2001:678:254::/48 ; SBL697648
2a06:1280::/29 ; SBL1
; EOF
"""
FEODO = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (IPs only)     #
################################################################
#
# DstIP
162.243.103.246
178.62.3.223
# END 2 entries
"""
FEEDS = {
    "https://feeds.test/drop.txt": SPAMHAUS,
    "https://feeds.test/dropv6.txt": SPAMHAUS_V6,
    "https://feeds.test/feodo.txt": FEODO,
}


@pytest.fixture
def conf(monkeypatch, tmp_path):
    values = {
        "FIREWALL_BACKEND": "nftables",
        "THREAT_IP_BLOCK_ENABLED": "true",
        "THREAT_IP_FEEDS": ",".join(FEEDS),
        "THREAT_IP_CACHE_DIR": str(tmp_path / "cache"),
        "THREAT_IP_MAX_ENTRIES": "1000",
        "THREAT_IP_ALLOWLIST": "",
        "THREAT_IP_REFRESH_HOURS": "12",
    }
    for k, v in values.items():
        monkeypatch.setitem(cfg.SYSTEM_CONFIG, k, v)
    return values


def _fetcher(bodies: dict[str, Any]):
    async def _get(url: str) -> str:
        body = bodies[url]
        if isinstance(body, Exception):
            raise body
        return body

    return _get


def test_parse_spamhaus_and_feodo_formats() -> None:
    nets, rejected = ti.parse_feed(SPAMHAUS + FEODO)
    assert [str(n) for n in nets] == [
        "1.10.16.0/20",
        "1.19.0.0/16",
        "2.56.192.0/22",
        "162.243.103.246/32",
        "178.62.3.223/32",
    ]
    assert rejected == 0
    v6, _ = ti.parse_feed(SPAMHAUS_V6)
    assert [str(n) for n in v6] == ["2001:678:254::/48", "2a06:1280::/29"]


@pytest.mark.parametrize(
    "line",
    [
        "10.0.0.0/8",
        "192.168.1.0/24",
        "172.16.5.4",
        "127.0.0.1",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "100.64.0.0/10",
        "0.0.0.0/0",
        "8.0.0.0/7",
        "240.0.0.0/4",
        "fc00::/7",
        "fe80::/10",
        "::1",
        "ff02::1",
        "2000::/3",
        "not-an-ip",
        "1.2.3.4/33",
    ],
)
def test_parse_refuses_unsafe_or_garbage(line: str) -> None:
    nets, rejected = ti.parse_feed(f"{line} ; comment\n")
    assert nets == [] and rejected == 1


def test_build_sets_drops_router_overlaps_and_carves_allowlist() -> None:
    nets, _ = ti.parse_feed(
        "1.10.16.0/20\n1.10.16.0/24\n81.0.113.0/24\n5.5.5.0/24\n2001:678:254::/48\n"
    )
    wan = [ipaddress.ip_network("81.0.113.0/26")]
    allow = [ipaddress.ip_network("5.5.5.128/25")]
    v4, v6, dropped = ti.build_sets(nets, allow=allow, router_nets=wan, limit=100)
    assert dropped == 1
    assert "81.0.113.0/24" not in v4
    assert "1.10.16.0/20" in v4 and "1.10.16.0/24" not in v4
    assert "5.5.5.0/25" in v4 and not any(c.startswith("5.5.5.128") for c in v4)
    assert v6 == ["2001:678:254::/48"]


def test_build_sets_caps_entries() -> None:
    nets = [ipaddress.ip_network(f"5.{i}.0.0/16") for i in range(0, 200, 2)]
    v4, v6, _ = ti.build_sets(nets, allow=[], router_nets=[], limit=10)
    assert len(v4) + len(v6) == 10


@pytest.mark.asyncio
async def test_nft_one_transaction_sets_and_chain(conf) -> None:
    with (nft.capture() as rec,):
        res = await ti.ThreatIpBlocker().apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(FEEDS), router_nets=[]
        )
    assert res["applied"] is True and res["v4"] == 5 and res["v6"] == 2
    assert len(rec.scripts) == 1
    text = rec.text
    assert "add set inet gadnet G_THREAT_V4 { type ipv4_addr; flags interval;" in text
    assert "add set inet gadnet G_THREAT_V6 { type ipv6_addr; flags interval;" in text
    assert "flush set inet gadnet G_THREAT_V4" in text
    assert "162.243.103.246/32" in text and "2001:678:254::/48" in text
    assert f"flush chain inet gadnet {names.THREAT_IP}" in text
    assert (
        f"add rule inet gadnet {names.THREAT_IP} ip daddr @G_THREAT_V4 counter drop"
        in text
    )
    assert "ip6 daddr @G_THREAT_V6 counter drop" in text
    assert 'log prefix "THREAT_IP: " level warn' in text
    assert "limit rate 6/minute burst 10 packets counter log" in text
    assert text.index("add set inet gadnet G_THREAT_V4") < text.index(
        f"add rule inet gadnet {names.THREAT_IP}"
    )
    assert "forward" not in text.split()


def test_nft_rules_counter_before_every_verdict() -> None:
    for rule in ti.rules_nft("6/min"):
        if " drop" in rule:
            assert rule.index("counter") < rule.index(" drop")
        else:
            assert "counter" in rule and "log prefix" in rule


@pytest.mark.asyncio
async def test_stage1_writes_nothing(conf) -> None:
    with nft.capture() as rec:
        res = await ti.ThreatIpBlocker().apply(
            admin_configured=False, fetch=True, fetcher=_fetcher(FEEDS)
        )
    assert res["reason"] == "stage1" and rec.scripts == []


@pytest.mark.asyncio
async def test_disabled_empties_chain_never_deletes(conf, monkeypatch) -> None:
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "THREAT_IP_BLOCK_ENABLED", "false")
    with nft.capture() as rec:
        res = await ti.ThreatIpBlocker().apply(admin_configured=True, fetch=False)
    assert res["reason"] == "disabled_or_empty"
    assert f"flush chain inet gadnet {names.THREAT_IP}" in rec.text
    assert "delete chain" not in rec.text


@pytest.mark.asyncio
async def test_fetch_failure_keeps_last_good(conf) -> None:
    blocker = ti.ThreatIpBlocker()
    with nft.capture():
        await blocker.apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(FEEDS), router_nets=[]
        )
    broken = {
        "https://feeds.test/drop.txt": ti.FeedError("HTTP 503"),
        "https://feeds.test/dropv6.txt": "garbage only\n",
        "https://feeds.test/feodo.txt": FEODO.replace("178.62.3.223", "9.9.9.0/24"),
    }
    with nft.capture() as rec:
        res = await blocker.apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(broken), router_nets=[]
        )
    assert res["applied"] is True
    text = rec.text
    assert "1.10.16.0/20" in text
    assert "2001:678:254::/48" in text
    assert "9.9.9.0/24" in text and "178.62.3.223" not in text
    feeds = ti.read_state()["feeds"]
    assert feeds["https://feeds.test/drop.txt"]["source"] == "cache"
    assert feeds["https://feeds.test/feodo.txt"]["source"] == "fetched"


@pytest.mark.asyncio
async def test_oversized_feed_is_refused_and_keeps_last_good(conf, monkeypatch) -> None:
    blocker = ti.ThreatIpBlocker()
    with nft.capture():
        await blocker.apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(FEEDS), router_nets=[]
        )
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "THREAT_IP_MAX_ENTRIES", "2")
    huge = dict(FEEDS)
    huge["https://feeds.test/drop.txt"] = "\n".join(f"5.{i}.0.0/16" for i in range(9))
    with nft.capture() as rec:
        await blocker.apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(huge), router_nets=[]
        )
    assert "5.1.0.0/16" not in rec.text


@pytest.mark.asyncio
async def test_no_entries_at_all_keeps_kernel_contents(conf) -> None:
    blocker = ti.ThreatIpBlocker()
    with nft.capture():
        await blocker.apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(FEEDS), router_nets=[]
        )
    for url in FEEDS:
        import os

        os.unlink(ti._cache_path(ti.cache_dir(), url))
    down = {u: ti.FeedError("offline") for u in FEEDS}
    with nft.capture() as rec:
        res = await blocker.apply(
            admin_configured=True, fetch=True, fetcher=_fetcher(down), router_nets=[]
        )
    assert res["reason"] == "no_entries_kept_previous"
    assert rec.scripts == []


def test_refresh_due(conf) -> None:
    sig = ti.config_signature()
    assert ti.refresh_due({}) is True
    assert ti.refresh_due(
        {"signature": sig, "refreshed_at": 1000}, now=1000 + 13 * 3600
    )
    assert not ti.refresh_due({"signature": sig, "refreshed_at": 1000}, now=1000 + 3600)
    assert ti.refresh_due({"signature": "other", "refreshed_at": 1000}, now=1001)


def test_feed_urls_require_https(conf, monkeypatch) -> None:
    monkeypatch.setitem(
        cfg.SYSTEM_CONFIG,
        "THREAT_IP_FEEDS",
        "http://x.test/a, https://u:p@x.test/b https://ok.test/c,https://ok.test/c",
    )
    assert ti.feed_urls() == ["https://ok.test/c"]


LINE = (
    "Oct 15 12:00:01 gadnet kern.warn kernel: THREAT_IP: IN=br-lan OUT=eth0 "
    "MAC=aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00 SRC=192.168.1.50 "
    "DST=162.243.103.246 LEN=60 PROTO=TCP SPT=50000 DPT=443"
)


def test_parse_hit() -> None:
    hit = ti.parse_hit(LINE)
    assert hit == {
        "src": "192.168.1.50",
        "dst": "162.243.103.246",
        "mac": "11:22:33:44:55:66",
        "spt": "50000",
        "dpt": "443",
        "proto": "TCP",
    }
    assert ti.parse_hit("kernel: UNLEASED_SRC: SRC=1.2.3.4 DST=5.6.7.8") is None


@pytest.mark.asyncio
async def test_hit_watcher_alerts_once_per_pair(conf) -> None:
    now = [100.0]
    watcher = ti.HitWatcher(clock=lambda: now[0])
    notify = AsyncMock(return_value=1)
    audit = AsyncMock()
    with (
        patch("api.infrastructure.notifications.dispatch.notify_admin_alert", notify),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            audit,
        ),
        patch.object(ti.HitWatcher, "_label", AsyncMock(return_value="Phone")),
    ):
        assert await watcher.tick([LINE, LINE, "noise"]) == 1
        assert await watcher.tick([LINE]) == 0
        now[0] += 7200
        assert await watcher.tick([LINE]) == 1
    args, kwargs = notify.call_args
    assert args == ("threat_ip_hit",)
    assert kwargs["event_key"] == "192.168.1.50:162.243.103.246"
    assert "162.243.103.246" in kwargs["body"]
    details = audit.call_args.kwargs["details"]
    assert audit.call_args.kwargs["event_type"] == "threat_ip_hit"
    assert details["device_mac"] == "11:22:33:44:55:66"
    assert details["destination_ip"] == "162.243.103.246"
    assert details["source_port"] == "50000"


def test_alert_catalogue_row() -> None:
    from api.infrastructure.notifications.alert_catalog import ALERTS

    row = next(a for a in ALERTS if a.id == "threat_ip_hit")
    assert row.group == "threats" and row.default_level == "alert"


def test_settings_validators() -> None:
    from api.admin.routes.settings_schema import SETTINGS_FIELDS

    feeds = SETTINGS_FIELDS["THREAT_IP_FEEDS"].validator
    assert feeds("https://a.test/x, https://b.test/y") == (
        "https://a.test/x,https://b.test/y"
    )
    with pytest.raises(ValueError):
        feeds("http://a.test/x")
    allow = SETTINGS_FIELDS["THREAT_IP_ALLOWLIST"].validator
    assert allow("1.2.3.4, 2001:db8::/32") == "1.2.3.4/32,2001:db8::/32"
    with pytest.raises(ValueError):
        allow("1.2.3.4;rm")
    assert SETTINGS_FIELDS["THREAT_IP_BLOCK_ENABLED"].section == "threat_intel"
