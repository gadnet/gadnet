from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.nft_rules import chain, verdict

from api.network.dns_filter.dns_protocol_manager import DNSProtocolManager
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    DNSProtocolSettingsUpdate,
)
from api.network.dns_filter.encrypted_dns_zones import (
    ENC_DNS_CHAIN,
    ENCRYPTED_DNS_ZONE_IDS,
    DoQUnsupportedError,
    ZoneNetInfo,
    apply_encrypted_dns_firewall,
    build_firewall_rules,
    normalize_zone_ids,
    resolve_listener_plan,
)
from api.network.netfilter import nft

ALL = list(ENCRYPTED_DNS_ZONE_IDS)

_VLAN_INFO = {
    "trusted": ZoneNetInfo(
        "trusted",
        "192.168.20.1",
        "192.168.20.0/24",
        "br-trusted",
        "192.168.1.11",
        "192.168.1.50",
    ),
    "guest": ZoneNetInfo(
        "guest",
        "192.168.25.1",
        "192.168.25.0/24",
        "br-guest",
        "192.168.1.51",
        "192.168.1.100",
    ),
    "iot": ZoneNetInfo(
        "iot",
        "192.168.30.1",
        "192.168.30.0/24",
        "br-iot",
        "192.168.1.101",
        "192.168.1.150",
    ),
}


def _plan(zones, flat=False):
    return resolve_listener_plan(
        zones,
        flat_mode=flat,
        zone_info=_VLAN_INFO,
        router_ip="192.168.1.1",
        lan_bridge="br-lan",
    )


def test_stored_record_with_global_true_migrates_to_every_zone():
    stored = {"doh_server_enabled": True, "doq_server_enabled": False}
    s = DNSProtocolSettings(**stored)
    assert s.doh_server_zones == ALL
    assert s.doh_server_enabled is True
    assert s.doq_server_zones == []
    assert s.doq_server_enabled is False


def test_stored_record_with_global_false_migrates_to_none():
    s = DNSProtocolSettings(doh_server_enabled=False)
    assert s.doh_server_zones == [] and s.doh_server_enabled is False


def test_fresh_defaults_are_off():
    s = DNSProtocolSettings()
    assert s.doh_server_zones == [] and s.doq_server_zones == []


def test_explicit_zone_list_wins_and_flag_is_derived():
    s = DNSProtocolSettings(doh_server_enabled=True, doh_server_zones=[])
    assert s.doh_server_enabled is False
    s = DNSProtocolSettings(
        doh_server_enabled=False, doh_server_zones=["guest", "admin", "guest"]
    )
    assert s.doh_server_zones == ["admin", "guest"]
    assert s.doh_server_enabled is True


def test_round_trip_keeps_selection():
    s = DNSProtocolSettings(doh_server_zones=["iot"])
    again = DNSProtocolSettings(**s.model_dump(mode="json"))
    assert again.doh_server_zones == ["iot"]


def test_normalize_rejects_unknown_zone():
    with pytest.raises(ValueError):
        normalize_zone_ids(["br-lan"])


def test_update_model_rejects_unknown_zone():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        DNSProtocolSettingsUpdate(doh_server_zones=["lan"])


@pytest.fixture
def manager():
    mgr = DNSProtocolManager()
    mgr._settings = DNSProtocolSettings()
    mgr._initialized = True
    mgr._save_settings = AsyncMock()  # type: ignore[method-assign]
    return mgr


@pytest.mark.asyncio
async def test_update_with_zone_list(manager):
    s = await manager.update_settings(
        DNSProtocolSettingsUpdate(doh_server_zones=["trusted", "guest"])
    )
    assert s.doh_server_zones == ["trusted", "guest"]
    assert s.doh_server_enabled is True
    s = await manager.update_settings(DNSProtocolSettingsUpdate(doh_server_zones=[]))
    assert s.doh_server_zones == [] and s.doh_server_enabled is False


@pytest.mark.asyncio
async def test_update_with_legacy_flag(manager):
    s = await manager.update_settings(
        DNSProtocolSettingsUpdate(doh_server_enabled=True)
    )
    assert s.doh_server_zones == ALL
    s = await manager.update_settings(
        DNSProtocolSettingsUpdate(doh_server_enabled=False)
    )
    assert s.doh_server_zones == []


@pytest.mark.asyncio
async def test_update_refuses_doq_without_resolver_support(manager):
    with patch(
        "api.network.dns_filter.dns_protocol_manager.unbound_supports_doq_server",
        return_value=False,
    ):
        with pytest.raises(DoQUnsupportedError):
            await manager.update_settings(
                DNSProtocolSettingsUpdate(doq_server_zones=["trusted"])
            )
        s = await manager.update_settings(
            DNSProtocolSettingsUpdate(doq_server_zones=[])
        )
    assert s.doq_server_zones == []
    manager._save_settings.assert_awaited()


@pytest.mark.asyncio
async def test_update_allows_doq_with_resolver_support(manager):
    with patch(
        "api.network.dns_filter.dns_protocol_manager.unbound_supports_doq_server",
        return_value=True,
    ):
        s = await manager.update_settings(
            DNSProtocolSettingsUpdate(doq_server_zones=["iot"])
        )
    assert s.doq_server_zones == ["iot"] and s.doq_server_enabled is True


@pytest.fixture
def api_client():
    from fastapi import FastAPI
    from fastapi.routing import APIRoute
    from fastapi.testclient import TestClient

    from api.admin.routes.dns_protocol import dns_protocol_router

    user = MagicMock()
    user.username = "admin"
    user.roles = ["admin"]
    app = FastAPI()
    app.include_router(dns_protocol_router)
    for route in dns_protocol_router.routes:
        if isinstance(route, APIRoute):
            for dep in route.dependant.dependencies:
                app.dependency_overrides[dep.call] = lambda: user
    return TestClient(app)


def test_api_rejects_unknown_zone(api_client):
    resp = api_client.put("/dns-protocol/settings", json={"doh_server_zones": ["wan"]})
    assert resp.status_code == 422


def test_api_refuses_doq_without_capability_with_clear_message(api_client):
    from api.admin.routes import dns_protocol as mod

    with patch.object(
        mod.dns_protocol_manager,
        "update_settings",
        AsyncMock(side_effect=DoQUnsupportedError("no quic")),
    ):
        resp = api_client.put(
            "/dns-protocol/settings", json={"doq_server_zones": ["trusted"]}
        )
    assert resp.status_code == 422
    assert "QUIC" in resp.text


def test_api_accepts_zone_selection(api_client):
    from api.admin.routes import dns_protocol as mod

    saved = DNSProtocolSettings(doh_server_zones=["trusted"])
    with patch.object(
        mod.dns_protocol_manager, "update_settings", AsyncMock(return_value=saved)
    ):
        resp = api_client.put(
            "/dns-protocol/settings", json={"doh_server_zones": ["trusted"]}
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["settings"]["doh_server_zones"] == ["trusted"]
    assert body["settings"]["doh_server_enabled"] is True


def test_firewall_vlan_accepts_enabled_zone_on_its_bridge_and_rejects_rest():
    rules = build_firewall_rules(
        doh_plan=_plan(["trusted"]),
        doh_port=443,
        doq_plan=None,
        doq_port=853,
        lan_bridges=["br-lan", "br-trusted", "br-guest", "br-iot"],
        admin_configured=True,
    )
    assert rules[0] == [
        "-i",
        "br-trusted",
        "-s",
        "192.168.20.0/24",
        "-p",
        "tcp",
        "--dport",
        "443",
        "-j",
        "ACCEPT",
    ]
    rejects = [r for r in rules if "REJECT" in r]
    assert {r[1] for r in rejects} == {"br-lan", "br-trusted", "br-guest", "br-iot"}
    assert all("tcp-reset" in r for r in rejects)
    assert all("-i" in r for r in rules if "ACCEPT" in r)
    assert not any("udp" in r for r in rules)
    assert rules[-1] == ["-j", "RETURN"]


def test_firewall_flat_admits_zone_range_only():
    rules = build_firewall_rules(
        doh_plan=None,
        doh_port=443,
        doq_plan=_plan(["guest"], flat=True),
        doq_port=853,
        lan_bridges=["br-lan"],
        admin_configured=True,
    )
    accepts = [r for r in rules if "ACCEPT" in r]
    sources = {r[3] for r in accepts}
    assert "192.168.1.0/24" not in sources
    assert "192.168.1.64/27" in sources
    assert all(r[1] == "br-lan" and "udp" in r for r in accepts)
    assert [
        "-i",
        "br-lan",
        "-p",
        "udp",
        "--dport",
        "853",
        "-j",
        "REJECT",
        "--reject-with",
        "icmp-port-unreachable",
    ] in rules


def test_firewall_stage1_never_accepts():
    rules = build_firewall_rules(
        doh_plan=_plan(["trusted"]),
        doh_port=443,
        doq_plan=_plan(["iot"]),
        doq_port=853,
        lan_bridges=["br-lan"],
        admin_configured=False,
    )
    assert rules == [["-j", "RETURN"]]


async def _applied_chain(doh_zones: list[str]) -> list[str]:
    ez = "api.network.dns_filter.encrypted_dns_zones"
    with (
        patch(f"{ez}.load_zone_net_info", AsyncMock(return_value=_VLAN_INFO)),
        patch(f"{ez}.is_flat_mode", return_value=False),
        nft.capture() as rec,
    ):
        ok, msg = await apply_encrypted_dns_firewall(
            doh_zones=doh_zones, doh_port=443, doq_zones=[], doq_port=853
        )
    assert ok, msg
    assert f"flush chain inet gadnet {ENC_DNS_CHAIN}" in rec.text
    return chain(rec, ENC_DNS_CHAIN)


def _doh(rules, iif, saddr) -> str | None:
    return verdict(rules, iif=iif, saddr=saddr, proto="tcp", dport="443")


@pytest.mark.asyncio
async def test_apply_firewall_opens_the_enabled_zone_only(monkeypatch):
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones.stage2_confirmed",
        AsyncMock(return_value=True),
    )
    rules = await _applied_chain(["guest"])
    assert _doh(rules, "br-guest", "192.168.25.7") == "accept"
    assert _doh(rules, "br-iot", "192.168.30.7") == "reject"
    assert _doh(rules, "br-guest", "192.168.30.7") == "reject"


@pytest.mark.asyncio
async def test_apply_firewall_with_nothing_enabled_accepts_nothing(monkeypatch):
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones.stage2_confirmed",
        AsyncMock(return_value=True),
    )
    assert not any("accept" in r for r in await _applied_chain([]))


@pytest.mark.asyncio
async def test_apply_firewall_without_setup_marker_never_accepts(tmp_path):
    with (
        patch(
            "api.network.dns_filter.encrypted_dns_zones._get_system_value",
            side_effect=lambda k, d="", t=str: (
                str(tmp_path / "no-marker") if k == "SETUP_COMPLETE_MARKER" else d
            ),
        ),
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        rules = await _applied_chain(["guest"])
    assert not any("accept" in r for r in rules)


@pytest.mark.asyncio
async def test_stage2_needs_both_marker_and_flag(tmp_path):
    from api.network.dns_filter import encrypted_dns_zones as ez

    marker = tmp_path / ".setup-complete"
    with patch.object(ez, "_get_system_value", return_value=str(marker)):
        with patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
        ):
            assert await ez.stage2_confirmed() is False
            marker.write_text("")
            assert await ez.stage2_confirmed() is True
        with patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
        ):
            assert await ez.stage2_confirmed() is False


def test_isolation_is_not_selectable_and_legacy_true_means_four_zones():
    assert "isolation" not in ENCRYPTED_DNS_ZONE_IDS
    assert DNSProtocolSettings(doh_server_enabled=True).doh_server_zones == [
        "admin",
        "trusted",
        "iot",
        "guest",
    ]
    stored = DNSProtocolSettings(doh_server_zones=["isolation", "iot"])
    assert stored.doh_server_zones == ["iot"]


@pytest.mark.asyncio
async def test_discovery_snippet_empty_before_stage2(tmp_path, manager):
    import sys

    mod = sys.modules["api.network.dns_filter.dns_protocol_manager"]
    target = tmp_path / "encrypted-dns.conf"
    settings = DNSProtocolSettings(doh_server_zones=["trusted"])
    with (
        patch.object(mod, "_DNSMASQ_DISCOVERY_PATH", target),
        patch.object(mod, "stage2_confirmed", AsyncMock(return_value=False)),
        patch.object(
            mod, "run_command_with_timeout", AsyncMock(return_value=(0, b"", b""))
        ),
    ):
        await manager._write_discovery_snippet(settings, _plan(["trusted"]), None)
    assert "dhcp-option" not in target.read_text()
    with (
        patch.object(mod, "_DNSMASQ_DISCOVERY_PATH", target),
        patch.object(mod, "stage2_confirmed", AsyncMock(return_value=True)),
        patch.object(
            mod, "run_command_with_timeout", AsyncMock(return_value=(0, b"", b""))
        ),
    ):
        await manager._write_discovery_snippet(settings, _plan(["trusted"]), None)
    assert "dhcp-option-force=tag:zone_trusted,162," in target.read_text()


def test_ddr_keyed_on_placed_listeners_not_requested_set():
    info = dict(_VLAN_INFO)
    info["admin"] = ZoneNetInfo("admin", "192.168.5.1", "192.168.5.0/24", "br-admin")
    full = resolve_listener_plan(
        ALL,
        flat_mode=False,
        zone_info=info,
        router_ip="192.168.1.1",
        lan_bridge="br-lan",
    )
    info["admin"] = ZoneNetInfo("admin")
    partial = resolve_listener_plan(
        ALL,
        flat_mode=False,
        zone_info=info,
        router_ip="192.168.1.1",
        lan_bridge="br-lan",
    )
    s = DNSProtocolSettings(doh_server_zones=ALL)
    with patch(
        "api.network.dns_filter.dns_protocol_manager._get_system_value",
        side_effect=lambda k, d="", t=str: d,
    ):
        assert DNSProtocolManager._ddr_directives(s, full, None)
        assert DNSProtocolManager._ddr_directives(s, partial, None) == []


def test_vlan_dhcp_range_sets_zone_tag():
    from api.network.zones.services.dhcp_service import DHCPService

    zone = MagicMock()
    zone.zone_id = "guest"
    zone.zone_name = "Guest"
    zone.subnet = "192.168.25.0/24"
    zone.default_gateway = "192.168.25.1"
    zone.dns_servers = []
    zone.dhcp_lease_time = "12h"
    zone.dhcp_domain_name = "lan"
    zone.dhcp_max_leases = None
    zone.dhcp_range_start = "192.168.25.100"
    zone.dhcp_range_end = "192.168.25.200"
    zone.bridge_name = "br-guest"
    svc = DHCPService.__new__(DHCPService)
    svc._logger = MagicMock()
    with patch.object(DHCPService, "_get_zone_ipv6_subnet", return_value=None):
        text = svc._generate_vlan_dhcp_config(zone)
    assert "dhcp-range=set:zone_guest,192.168.25.100,192.168.25.200," in text
