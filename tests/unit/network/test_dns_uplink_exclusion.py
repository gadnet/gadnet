from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from api.network import firewall_nft as fn

ROLES = {
    "WAN_IFACE": "eth0",
    "WAN_L3_IFACE": "ppp0",
    "STANDBY_WAN_IFACE": "eth2",
    "STANDBY_WAN_L3_IFACE": "eth2",
    "LAN_INTERFACES": "eth1",
}
CLIENTS = ("br-lan", "br-guest")
CLIENT_SET = '{ "br-lan", "br-guest" }'


def test_uplink_devices_lists_every_uplink_once_wan_first() -> None:
    assert fn.uplink_devices("ppp0", ROLES) == ["ppp0", "eth0", "eth2"]
    assert fn.uplink_devices(None, {}) == []
    assert fn.uplink_devices("eth0", {}) == ["eth0"]
    assert fn.uplink_devices("eth0", {"STANDBY_WAN_IFACE": 'x" accept'}) == ["eth0"]


def test_nft_dns_dnat_matches_clients_in_both_families() -> None:
    rules = fn.render_dns_dnat(
        router_ip="192.168.1.1",
        client_ifaces=CLIENTS,
        front_port=5335,
        force=True,
        ipv6=True,
    )
    assert len(rules) == 6
    for rule in rules:
        assert f"iifname {CLIENT_SET} " in rule, rule
    v6 = [r for r in rules if r.startswith("meta nfproto ipv6 ")]
    assert len(v6) == 2
    assert all(" redirect to :5335 " in r for r in v6)


def test_nft_single_client_keeps_the_plain_form() -> None:
    rules = fn.render_dns_dnat(
        router_ip="192.168.1.1",
        client_ifaces=("br-lan",),
        front_port=None,
        force=True,
        ipv6=True,
    )
    assert all('iifname "br-lan" ' in r for r in rules)


@pytest.mark.parametrize("ipv6", [False, True])
def test_nft_front_accept_matches_clients(ipv6: bool) -> None:
    rules = fn.render_dns_front_accept(
        client_ifaces=CLIENTS, front_port=5335, ipv6=ipv6
    )
    assert len(rules) == (4 if ipv6 else 2)
    assert all(r.startswith(f"iifname {CLIENT_SET} ") for r in rules)
    assert all("ct status dnat" in r and "counter accept" in r for r in rules)
    assert all("size 65535" in r and "saddr timeout 30s" in r for r in rules)
    assert [r.split(" saddr")[0].rsplit(" ", 1)[1] for r in rules] == ["ip", "ip"] + (
        ["ip6", "ip6"] if ipv6 else []
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "roles, clients",
    [
        (ROLES, CLIENT_SET),
        ({}, '{ "br-lan", "br-guest", "eth2" }'),
        (
            {
                "WAN_IFACE": "br-lan",
                "WAN_L3_IFACE": "br-guest",
                "STANDBY_WAN_IFACE": "eth2",
            },
            None,
        ),
    ],
)
async def test_nft_write_dns_applies_positive_client_scope(roles, clients) -> None:
    from api.network.firewall import FirewallManager, ZoneConfig

    mgr = FirewallManager()
    mgr.zones = {
        "guest": ZoneConfig(
            zone_name="guest", interface="br-guest", subnet="192.0.2.0/24"
        ),
        "standby": ZoneConfig(
            zone_name="standby", interface="eth2", subnet="198.51.100.0/24"
        ),
        "wildcard": ZoneConfig(
            zone_name="wildcard", interface="br-*", subnet="203.0.113.0/24"
        ),
    }
    written: dict = {}

    async def fake_write(chains):
        written.update(chains)

    with (
        patch("api.core.config.read_interface_roles", return_value=roles),
        patch.object(
            fn,
            "get_config",
            return_value=SimpleNamespace(
                network=SimpleNamespace(ROUTER_INTERFACE="br-lan", WAN_INTERFACE="")
            ),
        ),
        patch.object(fn, "write_chains", side_effect=fake_write),
        patch.object(fn.FirewallNftMixin, "_nft_force_dns", return_value=True),
        patch.object(fn.FirewallNftMixin, "_nft_ipv6_enabled", return_value=True),
    ):
        await mgr._nft_write_dns("192.168.1.1", None, 5335)
    dnat = written[fn.names.DNS_FRONT_DNAT]
    accepts = written[fn.FW_INPUT_DNS]
    if clients is None:
        assert dnat == accepts == []
    else:
        assert len(dnat) == 6 and len(accepts) == 4
        assert all(f"iifname {clients} " in rule for rule in dnat + accepts)


