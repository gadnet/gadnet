from __future__ import annotations

from types import SimpleNamespace

from _cov_zones_helpers import make_zone

from api.network.zones.models import ZoneType
from api.network.zones.services import firewall_nft as nz


def _ns(**kw):
    defaults = {
        "zone_id": "lab",
        "subnet": "10.42.0.0/24",
        "bridge_name": "br-lab",
        "flat_mode_ip_start": None,
        "flat_mode_ip_end": None,
        "default_gateway": None,
        "internet_access": True,
        "inter_zone_access": {},
        "subnet_v6": None,
    }
    defaults.update(kw)
    return SimpleNamespace(**defaults)


def test_captive_gateway_and_match():
    assert (
        nz.captive_gateway(
            _ns(default_gateway="10.42.0.254"), flat_mode=False, router_ip="1.1.1.1"
        )
        == "10.42.0.254"
    )
    assert (
        nz.captive_gateway(_ns(), flat_mode=False, router_ip="1.1.1.1") == "10.42.0.1"
    )
    flat = _ns(flat_mode_ip_start="192.168.1.2", flat_mode_ip_end="192.168.1.9")
    assert (
        nz.captive_gateway(flat, flat_mode=True, router_ip="192.168.1.1")
        == "192.168.1.1"
    )
    assert nz._captive_match4(_ns(), flat_mode=False) == 'iifname "br-lab"'
    assert nz.zone_dst4(_ns(), use_range=True) == "ip daddr 10.42.0.0/24"


def test_zone_forward_rules_edge_paths():
    peers = {
        "bad": _ns(zone_id="bad", subnet="not-a-net", bridge_name="BAD NAME"),
        "deny": _ns(
            zone_id="deny",
            subnet="10.43.0.0/24",
            subnet_v6="fd00:43::/64",
            bridge_name="br-deny",
        ),
    }
    zone = _ns(
        inter_zone_access={"ghost": True, "bad": True, "deny": False},
        subnet_v6="fd00:42::/64",
    )
    rules = nz.zone_forward_rules(
        zone,
        peers,
        flat_mode=False,
        router_ip="10.42.0.1",
        router_ll="fe80::1",
        dot_reject=True,
        doh_reject=True,
        doh_ips=["8.8.8.8", "1.1.1.0/24", "2606:4700::1111", "junk"],
        private_nets=["10.0.0.0/8"],
        drop_multicast=True,
        multicast_net="224.0.0.0/4",
    )
    text = "\n".join(rules)
    assert "ip daddr 10.43.0.0/24 limit" in text
    assert "ip daddr 10.43.0.0/24 counter drop" in text
    assert "tcp dport 853 counter reject" in text
    assert "{ 8.8.8.8, 1.1.1.0/24 }" in text
    assert "2606" not in text
    assert 'oifname "br-deny"' in text
    assert "ZONE6_BLOCK_lab:" in text
    assert "ip daddr 224.0.0.0/4 counter drop" in text


def test_zone_forward_rules_flat_v6_peers():
    zone = _ns(
        zone_id="guest",
        subnet="192.168.1.0/24",
        flat_mode_ip_start="192.168.1.51",
        flat_mode_ip_end="192.168.1.100",
        subnet_v6="fd00:25::/64",
        internet_access=False,
        inter_zone_access={"iot": True, "nov6": True, "bad6": True},
    )
    peers = {
        "iot": _ns(zone_id="iot", subnet_v6="fd00:30::/64"),
        "nov6": _ns(zone_id="nov6"),
        "bad6": _ns(zone_id="bad6", subnet_v6="zz"),
    }
    for index, peer in enumerate(peers.values()):
        peer.subnet = "192.168.1.0/24"
        peer.flat_mode_ip_start = f"192.168.1.{101 + index * 20}"
        peer.flat_mode_ip_end = f"192.168.1.{120 + index * 20}"
    rules = nz.zone_forward_rules(
        zone,
        peers,
        flat_mode=True,
        router_ip="192.168.1.1",
        router_ll=None,
        dot_reject=False,
        doh_reject=False,
    )
    text = "\n".join(rules)
    assert "ip6 saddr fd00:25::/64 ip6 daddr fd00:30::/64 counter accept" in text
    assert "tcp dport { 443, 853 } counter reject" in text


def test_zone_input_rules():
    zone = make_zone("isolation", internet_access=False, dhcp_enabled=False)
    rules = nz.zone_input_rules(
        zone,
        admin_port=8443,
        privileged_types=[ZoneType.ADMIN],
        isolated_type=ZoneType.ISOLATED,
    )
    assert "tcp dport 80 counter accept" in rules
    assert "udp dport 547 counter accept" not in rules
    admin = nz.zone_input_rules(
        make_zone("admin"),
        admin_port=8443,
        privileged_types=[ZoneType.ADMIN],
        isolated_type=ZoneType.ISOLATED,
    )
    assert "tcp dport 8443 counter accept" in admin


def test_zone_dispatch_rules_edge_paths():
    zones = [
        _ns(zone_id="iso", internet_access=False, subnet="bogus"),
        _ns(zone_id="norange", internet_access=True),
        _ns(
            zone_id="guest",
            flat_mode_ip_start="192.168.1.51",
            flat_mode_ip_end="192.168.1.100",
            subnet_v6="fd00:25::/64",
        ),
        _ns(zone_id="badbr", bridge_name="BAD NAME"),
    ]
    rules = nz.zone_dispatch_rules(
        zones,
        flat_mode=True,
        router_ip="192.168.1.1",
        first_boot_iface="br-lan",
        ra_guard_lls=["fe80::1", "garbage"],
        ra_guard_macs=["aa:bb:cc:dd:ee:ff", "nope"],
    )
    text = "\n".join(rules)
    assert "gadnet:first_boot:lan_permissive" in text
    assert "nd-router-advert ip6 saddr" in text
    assert 'meta nfproto ipv4 iifname "br-lab" counter jump ZONE_NORANGE' in text
    assert "ip6 saddr fd00:25::/64 counter jump ZONE_GUEST" in text
    assert "ZONE_BADBR" not in text
    no_macs = nz.zone_dispatch_rules(
        [],
        flat_mode=False,
        router_ip="1.1.1.1",
        first_boot_iface=None,
        ra_guard_lls=["fe80::1"],
    )
    assert no_macs == [
        'icmpv6 type nd-router-advert counter drop comment "GADNET_RA_GUARD"'
    ]


def test_input_dispatch_and_masq():
    zones = [
        _ns(zone_id="a", subnet_v6="fd00:1::/64"),
        _ns(zone_id="b", subnet_v6="bad"),
        _ns(zone_id="c"),
    ]
    assert nz.zone_input_dispatch_rules(zones, flat_mode=True) == [
        'iifname "br-lab" ip6 saddr fd00:1::/64 counter jump ZONE6_IN_A'
    ]
    masq = nz.zone_masq_rules(
        [
            _ns(zone_id="a", subnet_v6="fd00:1::/64"),
            _ns(zone_id="b", subnet="x"),
            _ns(zone_id="c", internet_access=False),
        ],
        flat_mode=False,
        wan="eth0",
        ula_nat=True,
    )
    assert len(masq) == 2 and "ip6 saddr fd00:1::/64" in masq[1]


def test_captive_dnat_rules_v6_branches():
    zones = [
        _ns(zone_id="a", internet_access=False, subnet_v6="fd00:1::/64"),
        _ns(zone_id="b", internet_access=False),
        _ns(zone_id="c", internet_access=False, subnet="bad"),
        _ns(zone_id="d", internet_access=False),
    ]
    rules = nz.captive_dnat_rules(
        zones,
        flat_mode=True,
        router_ip="192.168.1.1",
        http_port=80,
        https_port=8443,
        gateways_v6={"a": "fd00:1::1", "b": "fd00:2::1", "d": "garbage"},
    )
    text = "\n".join(rules)
    assert "zone_captive_redirect_v6:a" in text
    assert "zone_captive_redirect_v6:b" not in text
    assert "zone_captive_redirect:c" not in text
    assert "zone_captive_redirect_v6:d" not in text


def test_per_device_rule_builders():
    assert nz.pinning_rules({"bad": ("aa", "z")}, input_chain=False) == []
    pins = nz.pinning_rules(
        {"192.168.1.5": ("aa:bb:cc:dd:ee:ff", "z")}, input_chain=True
    )
    assert "MAC_SPOOF_IN_z:" in pins[1]
    assert nz.ipv6_prefix_pin_rules([]) == []
    v6 = nz.ipv6_prefix_pin_rules(
        [("a", "10.0.0.0/24", []), ("b", "fd00:b::/64", ["nope"])],
        input_ports=[("tcp", "8443"), ("udp", "53")],
    )
    assert any("tcp dport 8443" in r for r in v6)
    assert not any("ether saddr" in r for r in v6)
    fwd, inp = nz.allowlist_tail_rules(
        [
            ("BAD NAME", "10.0.0.0/24", "10.0.0.1"),
            (None, "192.168.1.0/24", "192.168.1.1"),
        ],
        "ip saddr 192.168.1.2-192.168.1.10",
        [8443],
        dns_ports=[("udp", "53"), ("icmp", "0")],
    )
    assert len(fwd) == 3 and "UNLEASED_DNS_SRC:" in "\n".join(inp)
    assert nz.admin_bridge_rules("br-admin", ["nope"], input_chain=True) == []
    admin = nz.admin_bridge_rules(
        "br-admin",
        ["aa:bb:cc:dd:ee:ff"],
        input_chain=True,
        service_ports=[("udp", "67")],
    )
    assert "meta nfproto != ipv4 return" in admin
    assert nz.arp_pin_rules({"bad": ("x", "z")}) == []
    mdns = nz.mdns_filter_rules(
        [("BAD NAME", "aa:bb:cc:dd:ee:ff")],
        ["br-lan", "BAD NAME"],
        log_limit="5/min",
        mcast_v4="224.0.0.251",
        mcast_v6="ff02::fb",
        port=5353,
    )
    assert "accept" not in "\n".join(mdns)
    assert (
        nz.mdns_input_rules(
            [("BAD NAME", "aa")], mcast_v4="224.0.0.251", mcast_v6="ff02::fb", port=5353
        )
        == []
    )


def test_owned_snapshot():
    doc = {
        "nftables": [
            "metainfo",
            {"chain": {"name": "ZONE_GUEST"}},
            {"rule": {"chain": "ZONE6_IN_GUEST"}},
            {"rule": {"chain": "SOMEONE_ELSE"}},
            {"set": {"name": "x"}},
        ]
    }
    assert len(nz.owned_snapshot(doc)["nftables"]) == 2


def test_zone_icmpv6_mld2_and_per_source_ndp():
    zone = make_zone("trusted")
    fwd = nz.zone_forward_rules(
        zone,
        {},
        flat_mode=False,
        router_ip="192.168.1.1",
        router_ll=None,
        dot_reject=False,
        doh_reject=False,
    )
    inp = nz.zone_input_rules(
        zone,
        admin_port=8443,
        privileged_types=[ZoneType.ADMIN],
        isolated_type=ZoneType.ISOLATED,
    )
    assert any("mld2-listener-report" in r for r in fwd)
    mld_in = [r for r in inp if "mld2-listener-report" in r]
    assert mld_in and "ip6 saddr fe80::/10 ip6 hoplimit 1" in mld_in[0]
    for rules, scope in ((fwd, "f"), (inp, "i")):
        ns = [r for r in rules if "nd-neighbor-solicit" in r]
        assert len(ns) == 1
        assert f"meter ndp6{scope}_ns_trusted " in ns[0]
        assert "{ ip6 saddr timeout 30s limit rate 30/second" in ns[0]


def test_ndp_meter_name_falls_back_for_long_ids():
    name = nz.ndp_meter_name("z" * 80, "i", "neighbour-solicitation")
    assert name.startswith("ndp6i_ns_") and len(name) <= 63
