import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core.config import SYSTEM_CONFIG

ez = importlib.import_module("api.network.dns_filter.encrypted_dns_zones")
nft = importlib.import_module("api.network.netfilter.nft")
zutils = importlib.import_module("api.network.zones.utils")


def _info(zone, **kw):
    return ez.ZoneNetInfo(zone_id=zone, **kw)


def test_normalize_and_flat_mode(monkeypatch):
    assert ez.normalize_zone_ids(["GUEST", "admin", "guest"]) == ["admin", "guest"]
    with pytest.raises(ValueError, match="Unknown zone"):
        ez.normalize_zone_ids(["isolation"])
    assert ez.normalize_zone_ids(["isolation", "iot"], strict=False) == ["iot"]
    monkeypatch.setitem(SYSTEM_CONFIG, "NETWORK_MODE", "vlan")
    assert ez.is_flat_mode() is False
    monkeypatch.setitem(SYSTEM_CONFIG, "NETWORK_MODE", "auto")
    fw = importlib.import_module("api.network.firewall")
    monkeypatch.setattr(fw, "read_persisted_topology_verdict", lambda: "vlan")
    assert ez.is_flat_mode() is False
    monkeypatch.setattr(fw, "read_persisted_topology_verdict", lambda: None)
    monkeypatch.setattr(ez.os.path, "exists", lambda p: True)
    assert ez.is_flat_mode() is True
    with pytest.raises(ValueError):
        ez._flat_range_cidrs("10.0.0.9", "10.0.0.1")


def test_resolve_listener_plan_skips():
    info = {
        "admin": _info("admin", flat_start="10.0.0.2", flat_end="10.0.0.3"),
        "trusted": _info("trusted"),
        "iot": _info("iot", flat_start="10.0.0.9", flat_end="10.0.0.1"),
    }
    plan = ez.resolve_listener_plan(
        ["admin", "trusted", "iot", "guest"],
        flat_mode=True,
        zone_info=info,
        router_ip="10.0.0.1",
        lan_bridge="br-lan",
    )
    assert plan.zone_ids == ["admin"] and plan.listen_ips == ["10.0.0.1"]
    reasons = dict(plan.skipped)
    assert "FLAT_TRUSTED_IP_START/END missing" in reasons["trusted"]
    assert reasons["iot"].startswith("invalid flat range")
    assert reasons["guest"] == "unknown zone"
    plan = ez.resolve_listener_plan(
        ["admin"], flat_mode=True, zone_info=info, router_ip="", lan_bridge=""
    )
    assert plan.skipped == [("admin", "ROUTER_IP/BRIDGE_LAN missing")]
    vinfo = {
        "admin": _info(
            "admin", gateway="10.1.0.1", subnet="10.1.0.0/24", bridge="br-a"
        ),
        "trusted": _info("trusted", gateway="10.2.0.1", bridge="br-t"),
        "iot": _info("iot", gateway="10.3.0.1", subnet="bogus", bridge="br-i"),
    }
    plan = ez.resolve_listener_plan(
        ["admin", "trusted", "iot"],
        flat_mode=False,
        zone_info=vinfo,
        router_ip="",
        lan_bridge="",
    )
    assert plan.source_cidrs == ["10.1.0.0/24"]
    reasons = dict(plan.skipped)
    assert reasons["trusted"] == "TRUSTED_SUBNET missing"
    assert reasons["iot"].startswith("invalid subnet")
    assert ez.lan_bridges_for(False, vinfo)[1:] == ["br-a", "br-t", "br-i"]


async def test_load_zone_net_info_overlay(monkeypatch):
    zm = importlib.import_module("api.network.zones.manager")
    monkeypatch.setattr(
        zm,
        "zone_manager",
        SimpleNamespace(
            list_zones=AsyncMock(
                return_value=[
                    SimpleNamespace(
                        zone_id="guest",
                        default_gateway="10.9.0.1",
                        flat_mode_ip_start="192.168.1.200",
                        flat_mode_ip_end=None,
                    ),
                    SimpleNamespace(zone_id="custom"),
                ]
            )
        ),
    )
    info = await ez.load_zone_net_info()
    assert info["guest"].gateway == "10.9.0.1"
    assert info["guest"].flat_start == "192.168.1.200"
    assert "custom" not in info
    monkeypatch.setattr(
        zm,
        "zone_manager",
        SimpleNamespace(list_zones=AsyncMock(side_effect=RuntimeError)),
    )
    assert set(await ez.load_zone_net_info()) == set(ez.ENCRYPTED_DNS_ZONE_IDS)


def test_doq_capability(monkeypatch, tmp_path):
    caps = tmp_path / "caps"
    monkeypatch.setitem(SYSTEM_CONFIG, "UNBOUND_CAPS_PATH", str(caps))
    monkeypatch.setattr(ez, "_RUNTIME_DOQ_PROBE", None)
    caps.write_text("OTHER=1\nUNBOUND_SUPPORTS_DOQ_SERVER=1\n")
    assert ez.unbound_supports_doq_server() is True
    caps.write_text("UNBOUND_SUPPORTS_DOQ_SERVER=0\n")
    assert ez.unbound_supports_doq_server() is False
    caps.unlink()
    monkeypatch.setattr(
        ez.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(stdout="configure --with-libngtcp2", stderr=""),
    )
    assert ez.unbound_supports_doq_server() is True
    assert ez._RUNTIME_DOQ_PROBE is True

    def _missing(*a, **k):
        raise FileNotFoundError("unbound")

    monkeypatch.setattr(ez.subprocess, "run", _missing)
    assert ez._probe_unbound_doq_server() is False


async def test_stage2_confirmed(monkeypatch, tmp_path):
    marker = tmp_path / ".setup-complete"
    monkeypatch.setitem(SYSTEM_CONFIG, "SETUP_COMPLETE_MARKER", str(marker))
    assert await ez.stage2_confirmed() is False
    marker.write_text("")
    st = importlib.import_module("api.core.admin_state")
    monkeypatch.setattr(st, "is_admin_configured", AsyncMock(return_value=True))
    assert await ez.stage2_confirmed() is True


def test_argv_to_nft_vocabulary():
    rule = ez.argv_to_nft(
        [
            "-i",
            "br-lan",
            "-s",
            "10.0.0.0/24",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "ACCEPT",
        ]
    )
    assert rule == (
        'meta nfproto ipv4 iifname "br-lan" ip saddr 10.0.0.0/24 '
        "tcp dport 443 counter accept"
    )
    assert ez.argv_to_nft(["-p", "udp", "-j", "REJECT"]).endswith(
        "meta l4proto udp counter reject with icmp type port-unreachable"
    )
    assert "redirect to :8443" in ez.argv_to_nft(
        [
            "-m",
            "iprange",
            "--src-range",
            "10.0.0.2-10.0.0.9",
            "-d",
            "10.0.0.1/32",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "REDIRECT",
            "--to-ports",
            "8443",
        ]
    )
    assert ez.argv_to_nft(["-j", "RETURN"]).endswith("counter return")
    for bad in (
        ["-s", "fd00::/64", "-j", "ACCEPT"],
        ["-p", "icmp", "-j", "ACCEPT"],
        ["--dport", "443", "-j", "ACCEPT"],
        ["-x", "y"],
        ["-j", "MASQUERADE"],
    ):
        with pytest.raises(ValueError):
            ez.argv_to_nft(bad)


def test_admin_redirect_rules(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet")
    assert ez.related_origins_needed() is True
    flat_info = _info("admin", flat_start="10.0.0.2", flat_end="10.0.0.9")
    common = {
        "router_ip": "10.0.0.1",
        "lan_bridge": "br-lan",
        "admin_port": 8443,
        "doh_port": 443,
        "admin_configured": True,
    }
    rules = ez.build_admin_https_redirect_rules(
        flat_mode=True, admin_info=flat_info, doh_zones=[], **common
    )
    assert rules[0][-1] == "8443" and "--src-range" in rules[0]
    assert (
        ez.build_admin_https_redirect_rules(
            flat_mode=True, admin_info=_info("admin"), doh_zones=[], **common
        )
        == []
    )
    assert (
        ez.build_admin_https_redirect_rules(
            flat_mode=False, admin_info=flat_info, doh_zones=[], **common
        )
        == []
    )
    bad_subnet = _info("admin", gateway="10.1.0.1", subnet="bogus", bridge="br-a")
    assert (
        ez.build_admin_https_redirect_rules(
            flat_mode=False, admin_info=bad_subnet, doh_zones=[], **common
        )
        == []
    )
    vinfo = _info("admin", gateway="10.1.0.1", subnet="10.1.0.0/24", bridge="br-a")
    assert ez.build_admin_https_redirect_rules(
        flat_mode=False, admin_info=vinfo, doh_zones=[], **common
    )[0][:2] == ["-i", "br-a"]
    assert (
        ez.build_admin_https_redirect_rules(
            flat_mode=False, admin_info=vinfo, doh_zones=["admin"], **common
        )
        == []
    )
    assert ez.admin_https_redirect_blocked_by_doh(["admin"], 443) is True
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    assert (
        ez.build_admin_https_redirect_rules(
            flat_mode=False, admin_info=vinfo, doh_zones=[], **common
        )
        == []
    )


@pytest.fixture
def zone_env(monkeypatch):
    monkeypatch.setattr(ez, "stage2_confirmed", AsyncMock(return_value=True))
    monkeypatch.setattr(ez, "is_flat_mode", lambda: False)
    info = {
        z: _info(z, gateway=f"10.{i}.0.1", subnet=f"10.{i}.0.0/24", bridge=f"br-{z}")
        for i, z in enumerate(ez.ENCRYPTED_DNS_ZONE_IDS, start=1)
    }
    monkeypatch.setattr(ez, "load_zone_net_info", AsyncMock(return_value=info))
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet")


async def test_nft_paths(zone_env, monkeypatch):

    replaced: dict = {}

    async def _replace(chain, rules):
        replaced[chain] = rules

    monkeypatch.setattr(nft, "replace_chain", _replace)
    ok, msg = await ez.apply_encrypted_dns_firewall(
        doh_zones=["admin"], doh_port=4443, doq_zones=["iot"], doq_port=853
    )
    assert ok
    assert any("tcp dport 4443" in r for r in replaced["GADNET_ENC_DNS"])
    assert any("redirect to" in r for r in replaced["GADNET_ADMIN_HTTPS"])
    ok, msg = await ez.apply_admin_https_redirect(doh_zones=["admin"], doh_port=443)
    assert ok and "withheld" in msg
    monkeypatch.setitem(SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    ok, msg = await ez.apply_admin_https_redirect(doh_zones=[], doh_port=443)
    assert msg.endswith("inactive")

    async def _fail(chain, rules):
        raise nft.NftError("rejected")

    monkeypatch.setattr(nft, "replace_chain", _fail)
    ok, msg = await ez.apply_encrypted_dns_firewall(
        doh_zones=["admin"], doh_port=443, doq_zones=[], doq_port=853
    )
    assert not ok and "nft apply failed" in msg
    ok, _ = await ez.apply_admin_https_redirect(doh_zones=[], doh_port=443)
    assert not ok
