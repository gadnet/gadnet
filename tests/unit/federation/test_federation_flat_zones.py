from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from api.federation import gateway as G
from api.federation import service as S
from api.federation import terms as T
from api.network.ports import zones as PZ
from api.network.zones import manager as M
from api.network.zones.models import NetworkTopology, NetworkZone, ZoneType

LAN = "192.168.1.0/24"
ROUTER = "192.168.1.1"
RANGES = {
    "admin": ("192.168.1.2", "192.168.1.10"),
    "trusted": ("192.168.1.11", "192.168.1.50"),
    "guest": ("192.168.1.51", "192.168.1.100"),
    "iot": ("192.168.1.101", "192.168.1.150"),
    "isolation": ("192.168.1.200", "192.168.1.250"),
}
ORDERS = [list(RANGES), list(reversed(RANGES)), ["trusted", "isolation", "admin"]]


def _zone(zone_id: str, bounds: tuple[str | None, str | None]) -> NetworkZone:
    now = datetime.now(UTC)
    return NetworkZone(
        zone_id=zone_id,
        zone_name=zone_id.title(),
        zone_type=ZoneType.TRUSTED,
        vlan_id=10,
        subnet=LAN,
        interface_name="br-lan",
        bridge_name="br-lan",
        flat_mode_ip_start=bounds[0],
        flat_mode_ip_end=bounds[1],
        created_at=now,
        last_modified=now,
    )


def _install(monkeypatch, order, *, topology=NetworkTopology.FLAT_NETWORK, **changed):
    ranges = {**RANGES, **changed}
    manager = SimpleNamespace(
        _topology=topology, zones={z: _zone(z, ranges[z]) for z in order}
    )
    monkeypatch.setattr(M, "zone_manager", manager)
    monkeypatch.setattr(T, "_router_addresses", lambda: {ROUTER})


def _inside(address: str, networks: tuple[str, ...]) -> bool:
    return any(
        ipaddress.ip_address(address) in ipaddress.ip_network(n) for n in networks
    )


@pytest.mark.parametrize("order", ORDERS)
def test_a_target_belongs_to_the_zone_of_its_range(monkeypatch, order):
    _install(monkeypatch, order)
    assert T._check_target("192.168.1.30") == "192.168.1.30"
    for address in ("192.168.1.5", "192.168.1.210", "192.168.1.160", ROUTER):
        with pytest.raises(S.FederationError) as refused:
            T._check_target(address)
        assert refused.value.code == "service_target_zone"


@pytest.mark.parametrize("order", ORDERS)
def test_only_the_allowed_zone_may_use_a_partners_service(monkeypatch, order):
    _install(monkeypatch, order)
    sources = G._zone_subnets(["trusted", "isolation"])
    for address, allowed in {
        "192.168.1.11": True,
        "192.168.1.50": True,
        "192.168.1.10": False,
        "192.168.1.60": False,
        "192.168.1.210": False,
    }.items():
        assert G._source_allowed(address, sources) is allowed
        assert _inside(address, sources) is allowed


def test_the_firewall_rules_name_the_range_not_the_lan(monkeypatch):
    _install(monkeypatch, ORDERS[0])
    sources = G._zone_subnets(["trusted"])
    gateways = G._zone_gateways(["trusted"])
    assert {net for net, _gw in gateways} == set(sources)
    assert {gw for _net, gw in gateways} == {ROUTER}
    for protocol in ("tcp", "udp"):
        route = G.Route(
            partner="a" * 64,
            partner_label="A",
            service="crm",
            name="CRM",
            public_name=None,
            protocol=protocol,
            port=443,
            address="198.18.77.1",
            local_port=47100,
            sources=sources,
            relay={},
            gateways=gateways,
        )
        rules = G.nft_rules([route], 47100)
        text = "\n".join(rules[G.PREROUTING_CHAIN] + rules[G.INPUT_CHAIN])
        assert LAN not in text
        assert all(net.removesuffix("/32") in text for net in sources)


@pytest.mark.parametrize(
    "bounds", [(None, None), ("192.168.1.50", "192.168.1.11"), ("x", "192.168.1.50")]
)
def test_a_zone_without_a_usable_range_opens_nothing(monkeypatch, bounds):
    _install(monkeypatch, ORDERS[0], trusted=bounds)
    assert G._zone_subnets(["trusted"]) == ()
    assert G._zone_gateways(["trusted"]) == ()
    with pytest.raises(S.FederationError):
        T._check_target("192.168.1.30")


def test_a_relay_on_the_lan_is_refused_outside_the_ranges_too(monkeypatch):
    _install(monkeypatch, ORDERS[0])
    for host in ("192.168.1.30", "192.168.1.160", ROUTER):
        with pytest.raises(S.FederationError) as refused:
            T.check_received_relay({"url": f"wss://{host}/remote/v1"})
        assert refused.value.code == "offer_relay_invalid"


def test_vlan_mode_keeps_the_zone_subnet(monkeypatch):
    _install(monkeypatch, ["trusted"], topology=NetworkTopology.VLAN_MANAGED)
    assert PZ.zones()["trusted"]["flat_range"] is None
    assert G._zone_subnets(["trusted"]) == (LAN,)
    _install(monkeypatch, ["trusted"])
    assert PZ.zones()["trusted"]["flat_range"] == RANGES["trusted"]
