from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.network.zones.services import firewall_nft as nftz
from api.network.zones.services.firewall_service import FirewallService

_TRUSTED = "fd00:2::/64"
_ADMIN = "fd00:1::/64"
_MAC_T = "02:00:00:00:00:02"
_MAC_A = "02:00:00:00:00:01"


def _zones():
    return {
        "admin": SimpleNamespace(zone_id="admin", subnet_v6=_ADMIN),
        "trusted": SimpleNamespace(zone_id="trusted", subnet_v6=_TRUSTED),
        "guest": SimpleNamespace(zone_id="guest", subnet_v6=None),
    }


class _Db:
    def __init__(self, rows):
        self.rows = rows

    async def scan(self, cursor, match="*", count=100):
        return 0, list(self.rows)

    async def get(self, key):
        return self.rows.get(key)


def _net(ipv6=True):
    return SimpleNamespace(
        IPV6_ENABLED=ipv6, GADNET_PORT=8443, LEASE_ALLOWLIST_DNS_ENFORCED=True
    )


@pytest.mark.asyncio
async def test_owners_union_leases_and_assignments_flat_only():
    svc = FirewallService(zones_dict=_zones())
    db = _Db(
        {
            "zone_assignment:a": {
                "zone_id": "admin",
                "device_mac": _MAC_A.upper(),
                "is_active": True,
            },
            "zone_assignment:old": {
                "zone_id": "trusted",
                "device_mac": "02:00:00:00:00:99",
                "is_active": False,
            },
        }
    )
    pins = {"192.168.1.40": (_MAC_T, "trusted")}
    owners = await svc._ipv6_prefix_owners(db, pins, _net(), vlan=False)
    assert owners == [("admin", _ADMIN, [_MAC_A]), ("trusted", _TRUSTED, [_MAC_T])]
    assert await svc._ipv6_prefix_owners(db, pins, _net(), vlan=True) == []
    assert await svc._ipv6_prefix_owners(db, pins, _net(False), vlan=False) == []


def test_nft_forward_rules_pass_owners_and_drop_the_rest():
    rules = nftz.ipv6_prefix_pin_rules(
        [("trusted", _TRUSTED, [_MAC_T]), ("admin", _ADMIN, [])]
    )
    assert rules[0] == "ip6 saddr fe80::/10 counter return"
    assert f"ip6 saddr {_TRUSTED} ether saddr {_MAC_T} counter return" in rules
    assert any("IPV6_SPOOF:" in r and _TRUSTED in r for r in rules)
    assert f"ip6 saddr {_TRUSTED} counter drop" in rules
    assert not any(_ADMIN in r and "return" in r for r in rules)
    assert f"ip6 saddr {_ADMIN} counter drop" in rules


def test_nft_input_rules_are_limited_to_the_given_ports():
    rules = nftz.ipv6_prefix_pin_rules(
        [("trusted", _TRUSTED, [_MAC_T])],
        input_ports=[("tcp", "22"), ("udp", "53"), ("tcp", "53")],
    )
    drops = [r for r in rules if r.endswith("counter drop")]
    assert drops == [
        f"ip6 saddr {_TRUSTED} tcp dport {{ 22, 53 }} counter drop",
        f"ip6 saddr {_TRUSTED} udp dport 53 counter drop",
    ]


def test_nft_rules_are_empty_without_owners_and_skip_ipv4_prefixes():
    assert nftz.ipv6_prefix_pin_rules([]) == []
    rules = nftz.ipv6_prefix_pin_rules([("x", "192.168.1.0/24", [])])
    assert rules == ["ip6 saddr fe80::/10 counter return"]


def test_nft_ra_guard_exception_needs_the_bridge_mac():
    zones: list = []
    with_mac = nftz.zone_dispatch_rules(
        zones,
        flat_mode=True,
        router_ip="192.168.1.1",
        first_boot_iface=None,
        ra_guard_lls=["fe80::1"],
        ra_guard_macs=["02:aa:00:00:00:01"],
    )
    accept = [r for r in with_mac if "nd-router-advert" in r and "accept" in r]
    assert accept and "ether saddr 02:aa:00:00:00:01" in accept[0]
    drop = next(r for r in with_mac if "nd-router-advert" in r and " drop" in r)
    assert with_mac.index(accept[0]) < with_mac.index(drop)
    no_mac = nftz.zone_dispatch_rules(
        zones,
        flat_mode=True,
        router_ip="192.168.1.1",
        first_boot_iface=None,
        ra_guard_lls=["fe80::1"],
    )
    ra = [r for r in no_mac if "nd-router-advert" in r]
    assert len(ra) == 1 and ra[0].startswith(
        "icmpv6 type nd-router-advert counter drop"
    )
