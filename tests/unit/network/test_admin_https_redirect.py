from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from tests.nft_rules import chain

from api.core.config import SYSTEM_CONFIG
from api.network.dns_filter.encrypted_dns_zones import (
    ADMIN_HTTPS_CHAIN,
    ZoneNetInfo,
    admin_https_redirect_blocked_by_doh,
    apply_admin_https_redirect,
    build_admin_https_redirect_rules,
)
from api.network.netfilter import nft


@pytest.fixture(autouse=True)
def _single_label_hostname(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet")


_ADMIN = ZoneNetInfo(
    "admin",
    "192.168.10.1",
    "192.168.10.0/24",
    "br-admin",
    "192.168.1.2",
    "192.168.1.10",
)


def _rules(**overrides):
    kwargs = {
        "flat_mode": True,
        "admin_info": _ADMIN,
        "router_ip": "192.168.1.1",
        "lan_bridge": "br-lan",
        "admin_port": 8443,
        "doh_zones": [],
        "doh_port": 443,
        "admin_configured": True,
    }
    kwargs.update(overrides)
    return build_admin_https_redirect_rules(**kwargs)


def test_flat_redirects_only_the_admin_range_to_the_router():
    assert _rules() == [
        [
            "-i",
            "br-lan",
            "-m",
            "iprange",
            "--src-range",
            "192.168.1.2-192.168.1.10",
            "-d",
            "192.168.1.1",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            "8443",
        ]
    ]


def test_vlan_redirects_admin_subnet_on_admin_bridge():
    (rule,) = _rules(flat_mode=False)
    assert rule[:6] == ["-i", "br-admin", "-s", "192.168.10.0/24", "-d", "192.168.10.1"]
    assert rule[-2:] == ["--to-ports", "8443"]


def test_two_label_hostname_needs_no_redirect(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    assert _rules() == []
    assert not admin_https_redirect_blocked_by_doh(["admin"], 443)


def test_stage1_leaves_443_to_setup_ap():
    assert _rules(admin_configured=False) == []


def test_admin_doh_on_443_keeps_the_port():
    assert _rules(doh_zones=["admin", "guest"]) == []
    assert admin_https_redirect_blocked_by_doh(["admin"], 443)


def test_other_zone_doh_or_doh_elsewhere_keeps_the_redirect():
    assert _rules(doh_zones=["guest", "trusted"])
    assert _rules(doh_zones=["admin"], doh_port=8053)
    assert not admin_https_redirect_blocked_by_doh(["guest"], 443)


def test_missing_admin_keys_fail_closed():
    missing = ZoneNetInfo("admin", "", "", "", "", "")
    assert _rules(admin_info=missing) == []
    assert _rules(admin_info=missing, flat_mode=False) == []
    assert _rules(admin_info=None) == []


async def _apply(stage2: bool, doh_zones: list[str]):
    mod = "api.network.dns_filter.encrypted_dns_zones."
    with (
        patch(mod + "load_zone_net_info", AsyncMock(return_value={"admin": _ADMIN})),
        patch(mod + "is_flat_mode", return_value=True),
        patch(mod + "stage2_confirmed", AsyncMock(return_value=stage2)),
        nft.capture() as rec,
    ):
        ok, msg = await apply_admin_https_redirect(doh_zones=doh_zones, doh_port=443)
    return ok, msg, chain(rec, ADMIN_HTTPS_CHAIN)


@pytest.mark.asyncio
async def test_apply_redirects_the_admin_range():
    ok, msg, rules = await _apply(True, [])
    assert ok, msg
    (rule,) = rules
    assert "ip saddr 192.168.1.2-192.168.1.10" in rule
    assert "tcp dport 443" in rule and "redirect to :8443" in rule


@pytest.mark.asyncio
async def test_apply_in_stage1_empties_the_chain():
    ok, _, rules = await _apply(False, [])
    assert ok and rules == []


@pytest.mark.asyncio
async def test_apply_withheld_when_admin_uses_doh():
    ok, msg, rules = await _apply(True, ["admin"])
    assert ok and "withheld" in msg and rules == []
