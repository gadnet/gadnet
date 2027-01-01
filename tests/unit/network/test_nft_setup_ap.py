from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.core import config as cfg
from api.network.netfilter import names, nft
from api.network.wireless import setup_ap_nft

_SYSCONF = {
    "bridged": {
        "SETUP_AP_MODE": "bridged",
        "ROUTER_IP": "192.168.1.1",
        "ROUTER_SUBNET": "192.168.1.0/24",
        "BRIDGE_LAN": "br-lan",
        "WAN_IFACE": "eth0",
        "CERT_PROBE_PORT": "8444",
    },
    "isolated": {
        "SETUP_AP_MODE": "isolated",
        "SETUP_AP_IP": "192.168.100.1",
        "SETUP_AP_SUBNET": "192.168.100.0/24",
        "ROUTER_IP": "192.168.1.1",
        "BRIDGE_LAN": "br-lan",
        "WAN_IFACE": "eth0",
        "CERT_PROBE_PORT": "8444",
    },
}


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def _sysconf(mode: str):
    lookup = _SYSCONF[mode]
    return patch(
        "api.network.wireless.setup_ap._get_system_value",
        side_effect=lambda key, default=None: lookup.get(key, default),
    )


def _no_subprocess():

    async def boom(argv, *a, **kw):
        raise AssertionError(f"subprocess in nft mode: {argv}")

    return patch(
        "api.network.wireless.setup_ap.run_command_with_timeout",
        new=AsyncMock(side_effect=boom),
    )


def _manager(mode: str):
    from api.network.wireless.setup_ap import SetupAPManager

    with _sysconf(mode):
        m = SetupAPManager()
    m._skip_system_ops = True
    m.setup_interface = "wlan0"
    return m


def _rules_of(text: str, chain: str) -> list[str]:
    prefix = f"add rule inet gadnet {chain} "
    return [ln[len(prefix) :] for ln in text.splitlines() if ln.startswith(prefix)]


async def _install(mode: str, listings=None):
    m = _manager(mode)
    with _sysconf(mode), _no_subprocess(), nft.capture(listings) as rec:
        await m._install_setup_portal_firewall()
    return m, rec


@pytest.mark.asyncio
async def test_bridged_install_writes_lan_part_only():
    _m, rec = await _install("bridged")
    text = rec.text
    assert "wlan0" not in text, "bridged: wlan0 is a br-lan port (NS-14)"
    lan_in = _rules_of(text, setup_ap_nft.sub_chain("input", "lan"))
    for port in ("8443", "8444", "80"):
        assert any(f"tcp dport {port} counter accept" in r for r in lan_in), port
    assert any("udp dport 67-68" in r and "nfproto ipv4" in r for r in lan_in)
    assert any("udp dport 546-547" in r and "nfproto ipv6" in r for r in lan_in)
    assert _rules_of(text, names.SETUP_AP_FORWARD) == [
        "jump GADNET_SETUP_AP_FWD_POSTREG",
        "jump GADNET_SETUP_AP_FWD_LAN",
        "jump GADNET_SETUP_AP_FWD_IFACE",
        "jump GADNET_SETUP_AP_FWD_ROUTED",
    ]
    assert len(rec.scripts) == 1


@pytest.mark.asyncio
async def test_isolated_install_adds_wlan0_part():
    _m, rec = await _install("isolated")
    iface_in = _rules_of(rec.text, setup_ap_nft.sub_chain("input", "iface"))
    assert any('iifname "wlan0" tcp dport 80 counter accept' in r for r in iface_in)
    assert any("tcp dport 443 counter reject with tcp reset" in r for r in iface_in)
    pre = _rules_of(rec.text, setup_ap_nft.sub_chain("prerouting", "iface"))
    assert all("dnat ip to 192.168.100.1:53" in r for r in pre) and len(pre) == 2
    assert _rules_of(rec.text, setup_ap_nft.sub_chain("input", "lan"))


@pytest.mark.asyncio
async def test_pin_exemption_on_ipv4_443_rejects_only():
    _m, rec = await _install("bridged")
    fwd = _rules_of(rec.text, setup_ap_nft.sub_chain("forward", "lan"))
    rejects = [r for r in fwd if "reject" in r]
    pin = f"ip saddr != @{names.SETUP_PIN_SET}"
    for r in rejects:
        v4 = "ip daddr != 192.168.1.1" in r
        if v4 and "dport 443" in r:
            assert pin in r
        else:
            assert pin not in r, r
    assert len(rejects) == 8, "tcp/udp x 443/853 x IPv4/IPv6"
    assert f"add set inet gadnet {names.SETUP_PIN_SET} " in rec.text


@pytest.mark.asyncio
async def test_prerouting_443_redirect_scoped_to_router_and_http_dnat_exempts_pin():
    _m, rec = await _install("bridged")
    pre = _rules_of(rec.text, setup_ap_nft.sub_chain("prerouting", "lan"))
    pin = f"ip saddr != @{names.SETUP_PIN_SET}"

    redirect_443 = [r for r in pre if "lan_redirect_443" in r]
    assert len(redirect_443) == 1
    assert "ip daddr 192.168.1.1" in redirect_443[0]
    assert "redirect to :8443" in redirect_443[0]

    http_dnat = [r for r in pre if "lan_http_dnat" in r]
    assert len(http_dnat) == 1
    assert "ip daddr != 192.168.1.1" in http_dnat[0]
    assert pin in http_dnat[0]


@pytest.mark.asyncio
async def test_permissive_is_ipv4_and_in_forward_late():
    _m, rec = await _install("bridged")
    fwd = _rules_of(rec.text, setup_ap_nft.sub_chain("forward", "lan"))
    assert not [r for r in fwd if "lan_permissive" in r]
    assert all("lan_gw_accept" in r for r in fwd[:2])
    late = _rules_of(rec.text, setup_ap_nft.sub_chain("forward_late", "lanpermit"))
    assert late == [
        'iifname "br-lan" meta nfproto ipv4 counter accept '
        'comment "gadnet:setup_ap:lan_permissive"'
    ]
    assert _rules_of(rec.text, names.SETUP_AP_FORWARD_LATE) == [
        "jump GADNET_SETUP_AP_LATE_LANPERMIT"
    ]
    assert len(rec.scripts) == 1


@pytest.mark.asyncio
async def test_setup_mode_rules_skip_lan_leg():
    listing = {
        "nftables": [
            {
                "rule": {
                    "family": "inet",
                    "table": "gadnet",
                    "chain": names.ZONES_FORWARD,
                    "handle": 7,
                    "comment": "gadnet:setup_mode:fwd_reject",
                    "expr": [],
                }
            }
        ]
    }
    _m, rec = await _install(
        "bridged", {f"chain inet gadnet {names.ZONES_FORWARD}": listing}
    )
    assert not rec.scripts, "SETUP_MODE already carries br-lan: no duplicate"


@pytest.mark.asyncio
async def test_bad_interface_skips_part_without_transaction():
    m = _manager("bridged")
    lookup = dict(_SYSCONF["bridged"], BRIDGE_LAN='br-lan" accept')
    with (
        patch(
            "api.network.wireless.setup_ap._get_system_value",
            side_effect=lambda key, default=None: lookup.get(key, default),
        ),
        _no_subprocess(),
        nft.capture() as rec,
    ):
        await m._install_setup_portal_firewall()
    assert not rec.scripts


async def _post_reg(mode: str):
    m = _manager(mode)
    m._skip_system_ops = False
    with (
        _sysconf(mode),
        _no_subprocess(),
        patch.object(m, "_detect_wan_interface", new=AsyncMock(return_value="eth0")),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            new=AsyncMock(),
        ),
        nft.capture() as rec,
    ):
        assert await m.enable_post_registration_internet() is True
    return m, rec


@pytest.mark.asyncio
async def test_post_registration_bridged_masquerade_no_forward():
    m, rec = await _post_reg("bridged")
    post = _rules_of(rec.text, setup_ap_nft.sub_chain("postrouting", "postreg"))
    assert post == [
        'ip saddr 192.168.1.0/24 oifname "eth0" counter masquerade '
        'comment "gadnet:setup_ap:post_reg_masq"'
    ]
    assert not _rules_of(rec.text, setup_ap_nft.sub_chain("forward", "postreg"))


@pytest.mark.asyncio
async def test_post_registration_isolated_forward_rule():
    _m, rec = await _post_reg("isolated")
    fwd = _rules_of(rec.text, setup_ap_nft.sub_chain("forward", "postreg"))
    assert len(fwd) == 1
    assert 'iifname "wlan0" oifname "eth0" ip saddr 192.168.100.0/24' in fwd[0]


@pytest.mark.asyncio
async def test_post_registration_failure_returns_false():
    m = _manager("isolated")
    m._skip_system_ops = False

    async def refuse(op, args, stdin):
        raise nft.NftError("refused")

    nft.set_runner(refuse)
    try:
        with (
            _sysconf("isolated"),
            _no_subprocess(),
            patch.object(
                m, "_detect_wan_interface", new=AsyncMock(return_value="eth0")
            ),
        ):
            assert await m.enable_post_registration_internet() is False
    finally:
        nft.set_runner(None)


def _flushed(text: str) -> set[str]:
    return {
        ln.rsplit(" ", 1)[-1]
        for ln in text.splitlines()
        if ln.startswith("flush chain inet gadnet GADNET_SETUP_AP_")
    }


@pytest.mark.asyncio
async def test_remove_iface_rules_is_a_flush_in_any_mode():
    for mode in ("bridged", "isolated"):
        m = _manager(mode)
        with _sysconf(mode), _no_subprocess(), nft.capture() as rec:
            await m._remove_setup_iface_rules()
        assert not [
            ln
            for ln in rec.text.splitlines()
            if "add rule" in ln and "_IFACE" in ln.split()[4]
        ]
        assert {
            "GADNET_SETUP_AP_IN_IFACE",
            "GADNET_SETUP_AP_FWD_IFACE",
            "GADNET_SETUP_AP_PRE_IFACE",
        } <= _flushed(rec.text)
        assert not rec.lists, "no probe needed: the flush is idempotent"


@pytest.mark.asyncio
async def test_remove_post_registration_flushes_without_cached_wan():
    m = _manager("isolated")
    with _sysconf("isolated"), _no_subprocess(), nft.capture() as rec:
        await m.revoke_post_registration_internet()
    assert {
        "GADNET_SETUP_AP_FWD_POSTREG",
        "GADNET_SETUP_AP_POST_POSTREG",
    } <= _flushed(rec.text)


@pytest.mark.asyncio
async def test_finalize_sweep_keeps_post_registration_nat():
    m = _manager("isolated")
    with _sysconf("isolated"), _no_subprocess(), nft.capture() as rec:
        await m._nft_finalize_sweep()
    flushed = _flushed(rec.text)
    assert (
        "GADNET_SETUP_AP_IN_LAN" in flushed and "GADNET_SETUP_AP_PRE_IFACE" in flushed
    )
    assert "GADNET_SETUP_AP_LATE_LANPERMIT" in flushed
    assert "GADNET_SETUP_AP_POST_POSTREG" not in flushed
    assert "GADNET_SETUP_AP_FWD_POSTREG" not in flushed
    assert not [
        ln
        for ln in rec.text.splitlines()
        if ln.startswith("add rule") and "jump" not in ln
    ]


@pytest.mark.asyncio
async def test_stop_firewall_flushes_everything_and_the_pin_grants(monkeypatch):
    from api.network.captive_portal import setup_https_grant

    monkeypatch.setattr(setup_https_grant, "IS_WINDOWS", False)
    m = _manager("isolated")
    m._lan_setup_interface = "eth1"
    with _sysconf("isolated"), _no_subprocess(), nft.capture() as rec:
        await m._nft_stop_setup_ap_firewall()
    assert set(setup_ap_nft.all_sub_chains()) <= _flushed(rec.text)
    assert f"flush set inet gadnet {names.SETUP_PIN_SET}" in rec.text
    assert m._lan_setup_interface is None


@pytest.mark.asyncio
async def test_legacy_iptables_config_still_writes_nft(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "iptables")
    m = _manager("bridged")
    with (
        _sysconf("bridged"),
        patch(
            "api.network.wireless.setup_ap.run_command_with_timeout",
            new=AsyncMock(return_value=(0, b"", b"")),
        ),
        nft.capture() as rec,
    ):
        await m._install_setup_portal_firewall()
    assert rec.scripts
