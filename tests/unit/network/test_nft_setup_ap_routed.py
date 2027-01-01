from __future__ import annotations

from unittest.mock import patch

import pytest

from api.core import config as cfg
from api.network.netfilter import names, nft
from api.network.wireless import setup_ap_nft

from .test_nft_setup_ap import _SYSCONF, _flushed, _manager, _no_subprocess, _rules_of

ROUTED_FWD = setup_ap_nft.sub_chain("forward", "routed")


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def _sysconf(mode: str, **extra):
    lookup = dict(_SYSCONF[mode], **extra)
    return patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: lookup.get(key, default),
    )


async def _install(mode: str, **extra):
    m = _manager(mode)
    with _sysconf(mode, **extra), _no_subprocess(), nft.capture() as rec:
        ok = await m._install_setup_portal_firewall()
    return ok, rec


@pytest.mark.asyncio
async def test_isolated_install_writes_script_permits(tmp_path):
    lan_file = tmp_path / "setup-ap-lan-iface"
    lan_file.write_text("eth0\n", encoding="utf-8")
    _m, rec = await _install("isolated", SETUP_AP_LAN_IFACE_FILE=str(lan_file))
    assert _rules_of(rec.text, ROUTED_FWD) == [
        "meta nfproto ipv4 ct state established,related counter accept "
        'comment "gadnet:setup_ap:routed_established"',
        'iifname "wlan0" ip daddr 192.168.100.0/24 counter accept '
        'comment "gadnet:setup_ap:routed_ap_in"',
        'oifname "wlan0" ip saddr 192.168.100.0/24 counter accept '
        'comment "gadnet:setup_ap:routed_ap_out"',
        'iifname "eth0" ip daddr 192.168.100.0/24 counter accept '
        'comment "gadnet:setup_ap:routed_lan_in"',
        'oifname "eth0" ip saddr 192.168.100.0/24 counter accept '
        'comment "gadnet:setup_ap:routed_lan_out"',
    ]
    assert _rules_of(rec.text, names.SETUP_AP_FORWARD)[-1] == f"jump {ROUTED_FWD}"


@pytest.mark.asyncio
async def test_isolated_without_wired_port_has_only_the_ap_pair(tmp_path):
    _m, rec = await _install(
        "isolated", SETUP_AP_LAN_IFACE_FILE=str(tmp_path / "missing")
    )
    rules = _rules_of(rec.text, ROUTED_FWD)
    assert len(rules) == 3 and not [r for r in rules if "routed_lan" in r]


@pytest.mark.asyncio
async def test_bridged_install_writes_no_routed_permits():
    _m, rec = await _install("bridged")
    assert not _rules_of(rec.text, ROUTED_FWD)


@pytest.mark.asyncio
async def test_bad_wired_port_name_rejects_entire_portal_transaction(tmp_path):
    lan_file = tmp_path / "setup-ap-lan-iface"
    lan_file.write_text('eth0" accept', encoding="utf-8")
    ok, rec = await _install("isolated", SETUP_AP_LAN_IFACE_FILE=str(lan_file))
    assert ok is False
    assert not rec.scripts


@pytest.mark.asyncio
async def test_finalize_keeps_routed_and_stop_removes_it(monkeypatch):
    from api.network.captive_portal import setup_https_grant

    monkeypatch.setattr(setup_https_grant, "IS_WINDOWS", False)
    m = _manager("isolated")
    with _sysconf("isolated"), _no_subprocess(), nft.capture() as rec:
        await m._nft_finalize_sweep()
    assert ROUTED_FWD not in _flushed(rec.text), "untagged script rules survived"
    with _sysconf("isolated"), _no_subprocess(), nft.capture() as rec:
        await m._nft_stop_setup_ap_firewall()
    assert ROUTED_FWD in _flushed(rec.text)
    with _sysconf("isolated"), _no_subprocess(), nft.capture() as rec:
        await m._remove_setup_iface_rules()
    assert ROUTED_FWD not in _flushed(rec.text)
