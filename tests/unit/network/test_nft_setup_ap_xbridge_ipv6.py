from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core import config as cfg
from api.network.netfilter import names, nft


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def _no_iptables():
    async def boom(argv, *a, **kw):
        raise AssertionError(f"iptables in nft mode: {argv}")

    return patch(
        "api.network.zones.utils._execute_validated_command",
        new=AsyncMock(side_effect=boom),
    )


@pytest.mark.asyncio
async def test_xbridge_grant_is_a_timed_set_element():
    from api.auth.services.zone_assigner import XBRIDGE_V6_SET, ZoneAssigner

    za = ZoneAssigner()
    with _no_iptables(), nft.capture() as rec:
        await za._install_ipv6_cross_bridge_rule("FD00:1:2:3::1234")
    text = rec.text
    ttl = ZoneAssigner.IPV6_CROSS_BRIDGE_RULE_TTL_HOURS * 3600
    assert (
        f"add set inet gadnet {XBRIDGE_V6_SET} {{ type ipv6_addr; flags timeout; }}"
        in text
    )
    assert (
        f"add rule inet gadnet {names.XBRIDGE_V6} ip6 saddr @{XBRIDGE_V6_SET} "
        'counter accept comment "gadnet:fw:xbridge-v6"'
    ) in text
    lines = text.splitlines()
    d = lines.index(
        f"destroy element inet gadnet {XBRIDGE_V6_SET} {{ fd00:1:2:3::1234 }}"
    )
    a = lines.index(
        f"add element inet gadnet {XBRIDGE_V6_SET} {{ fd00:1:2:3::1234 timeout {ttl}s }}"
    )
    assert d < a
    assert len(rec.scripts) == 1


@pytest.mark.asyncio
async def test_xbridge_invalid_address_raises_without_transaction():
    from api.auth.services.zone_assigner import ZoneAssigner

    with _no_iptables(), nft.capture() as rec, pytest.raises(RuntimeError):
        await ZoneAssigner()._install_ipv6_cross_bridge_rule("192.168.1.5")
    assert not rec.scripts


@pytest.mark.asyncio
async def test_xbridge_refused_transaction_raises():
    from api.auth.services.zone_assigner import ZoneAssigner

    async def refuse(op, args, stdin):
        raise nft.NftError("refused")

    nft.set_runner(refuse)
    try:
        with _no_iptables(), pytest.raises(RuntimeError):
            await ZoneAssigner()._install_ipv6_cross_bridge_rule("fd00::1")
    finally:
        nft.set_runner(None)


@pytest.mark.asyncio
async def test_xbridge_sweeper_is_a_noop_kernel_expires():
    from api.auth.services.zone_assigner import ZoneAssigner

    with _no_iptables(), nft.capture() as rec:
        assert await ZoneAssigner.sweep_stale_ipv6_cross_bridge_rules() == 0
    assert not rec.scripts and not rec.lists


def test_zone_block_rules_keep_log_prefix_bytes_and_dedupe():
    from api.auth.services.ip_reconciler import IPReconciler

    rules = IPReconciler.ipv6_zone_block_rules(
        [
            ("m1", "FD00:5::10", "trusted"),
            ("m2", "fd00:5::10", "iot"),
            ("m3", "bogus", "guest"),
        ]
    )
    assert rules == [
        'ip6 saddr fd00:5::10 counter log prefix "IPV6_ZONE_BLOCK_trusted:" level warn',
        "ip6 saddr fd00:5::10 counter drop",
    ]


@pytest.mark.asyncio
async def test_zone_block_rewrites_chain_whole():
    from api.auth.services.ip_reconciler import IPReconciler

    with _no_iptables(), nft.capture() as rec:
        assert await IPReconciler()._apply_ipv6_zone_block_nft(
            [("m", "fd00:9::20", "iot")]
        )
        assert await IPReconciler()._apply_ipv6_zone_block_nft([])
    first, second = rec.scripts
    assert f"flush chain inet gadnet {names.IPV6_ZONE_BLOCK}" in first
    assert "drop" in first
    assert "add rule" not in second, "empty desired set = empty chain"


@pytest.mark.asyncio
async def test_zone_block_hash_not_recorded_when_refused():
    from api.auth.services import ip_reconciler as mod

    r = mod.IPReconciler()

    calls: list[str] = []

    async def refuse(op, args, stdin):
        calls.append(op)
        raise nft.NftError("refused")

    fake_db = AsyncMock()
    fake_db.get = AsyncMock(return_value=None)
    fake_db.mget = AsyncMock(return_value=[{"ipv6_prefixes": ["fd00:5::/64"]}])
    fake_db.set = AsyncMock(return_value=True)
    nft.set_runner(refuse)
    try:
        with (
            _no_iptables(),
            patch.object(mod, "db", fake_db),
            patch.object(
                r,
                "_get_ipv6_neighbor_table",
                new=AsyncMock(return_value={"aa:bb:cc:dd:ee:01": ["fd00:9::20"]}),
            ),
            patch.object(
                r,
                "_build_mac_zone_lookup",
                new=AsyncMock(return_value={"aa:bb:cc:dd:ee:01": "trusted"}),
            ),
            patch(
                "api.core.config.get_config",
                return_value=SimpleNamespace(
                    network=SimpleNamespace(IPV6_ENABLED=True)
                ),
            ),
        ):
            await r._reconcile_ipv6_zones(is_flat=True)
    finally:
        nft.set_runner(None)
    assert calls == ["nft_apply"], "the chain rewrite was attempted"
    fake_db.set.assert_awaited_once_with(
        r._IPV6_BLOCK_HASH_KEY, "pending", expire=86400
    )


@pytest.mark.asyncio
async def test_startup_logs_firewall_backend(caplog, monkeypatch):
    from api.startup import startup_helpers

    caplog.set_level(logging.INFO)
    assert await startup_helpers.log_firewall_backend() == "nftables"
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "iptables")
    assert await startup_helpers.log_firewall_backend() == "nftables"
    assert "Firewall backend: FIREWALL_BACKEND=iptables" not in caplog.text


@pytest.mark.asyncio
async def test_startup_reports_missing_skeleton(caplog, monkeypatch):
    from api.startup import startup_helpers

    monkeypatch.setattr(startup_helpers, "IS_WINDOWS", False)
    monkeypatch.setattr(startup_helpers, "IS_DEVELOPMENT", False)
    caplog.set_level(logging.INFO)
    with nft.capture():
        await startup_helpers.log_firewall_backend()
    assert "has no skeleton" in caplog.text
    present = {
        "nftables": [{"chain": {"name": names.SETUP_AP_INPUT}}],
    }
    caplog.clear()
    with nft.capture({"table inet gadnet": present}):
        await startup_helpers.log_firewall_backend()
    assert "ready" in caplog.text and "has no skeleton" not in caplog.text
