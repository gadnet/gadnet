from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core import config as cfg
from api.network.nat_manager import NATManager, NATRule, NATType
from api.network.netfilter import nft
from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType
from api.network.zones.services import firewall_nft as nftz
from api.network.zones.services.firewall_service import FirewallService

LL = "fe80::1"


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


class _FakeDb:
    def __init__(self, topology: str = "flat") -> None:
        self.topology = topology

    async def get(self, key, *a, **kw):
        if key == "system:network_topology":
            return {"mode": self.topology}
        return None

    async def set(self, *a, **kw):
        return True

    async def delete(self, *a, **kw):
        return 1

    async def keys(self, *a, **kw):
        return []

    async def scan(self, cursor=0, **kw):
        return 0, []


@pytest.fixture
def env():
    state = SimpleNamespace(admin=True, exec=AsyncMock(return_value=(0, "", "")))
    fake = _FakeDb()

    async def _admin():
        return state.admin

    async def _pre_admin():
        return not state.admin

    with (
        patch("api.core.admin_state.is_admin_configured", _admin),
        patch("api.core.admin_state.pre_admin_access_confirmed", _pre_admin),
        patch.object(
            FirewallService, "_get_router_link_local", AsyncMock(return_value=LL)
        ),
        patch(
            "api.network.zones.services.firewall_service._execute_validated_command",
            state.exec,
        ),
        patch("api.core.database.db", fake),
        patch("api.network.nat_manager.db", fake),
        patch(
            "api.infrastructure.system.privileged.priv_arp_pin_sync_async",
            AsyncMock(return_value="OK"),
        ),
    ):
        state.db = fake
        yield state


def _zone(zid: str, **kw) -> NetworkZone:
    fields = {
        "zone_id": zid,
        "zone_name": zid.title(),
        "zone_type": (
            ZoneType(zid) if zid in {t.value for t in ZoneType} else ZoneType.GUEST
        ),
        "vlan_id": 10,
        "subnet": "192.168.1.0/24",
        "interface_name": "br-lan",
        "bridge_name": "br-lan",
        "status": ZoneStatus.ACTIVE,
        "created_at": datetime.now(UTC),
        "last_modified": datetime.now(UTC),
    }
    fields.update(kw)
    return NetworkZone(**fields)


def _flat() -> dict[str, NetworkZone]:
    return {
        "trusted": _zone(
            "trusted",
            flat_mode_ip_start="192.168.1.10",
            flat_mode_ip_end="192.168.1.99",
            subnet_v6="fd00:2::/64",
            inter_zone_access={"isolation": False, "iot": True},
        ),
        "iot": _zone(
            "iot",
            flat_mode_ip_start="192.168.1.150",
            flat_mode_ip_end="192.168.1.199",
            inter_zone_access={"trusted": False},
        ),
        "isolation": _zone(
            "isolation",
            flat_mode_ip_start="192.168.1.200",
            flat_mode_ip_end="192.168.1.250",
            subnet_v6="fd00:5::/64",
            internet_access=False,
            inter_zone_access={"trusted": False},
        ),
    }


def _svc(zones) -> FirewallService:
    svc = FirewallService(zones)
    svc._wan_detected = True
    svc.wan_interface = "eth0"
    return svc


def _chain(text: str, chain: str) -> list[str]:
    prefix = f"add rule inet gadnet {chain} "
    return [ln[len(prefix) :] for ln in text.splitlines() if ln.startswith(prefix)]


def _iptables_calls(exec_mock) -> list[list[str]]:
    return [
        c.args[0]
        for c in exec_mock.await_args_list
        if c.args and c.args[0] and "tables" in c.args[0][0]
    ]


async def test_flat_zone_install_is_one_transaction_with_both_families(env):
    zones = _flat()
    svc = _svc({k: v for k, v in zones.items() if k != "trusted"})
    with nft.capture() as rec:
        await svc.create_firewall_rules_for_zone(zones["trusted"], flat_mode=True)
        await svc.create_ipv6_firewall_rules_for_zone(zones["trusted"], flat_mode=True)

    assert len(rec.scripts) == 1, "zone chain + dispatchers must land together"
    assert _iptables_calls(env.exec) == []
    body = _chain(rec.text, "ZONE_TRUSTED")
    assert body[0] == "ct state established,related counter accept"
    assert (
        "ip saddr 192.168.1.10-192.168.1.99 ip daddr 192.168.1.10-192.168.1.99 counter accept"
        in body
    )
    assert (
        "ip saddr 192.168.1.10-192.168.1.99 ip daddr 192.168.1.150-192.168.1.199 counter accept"
        in body
    )
    assert any('log prefix "ZONE_BLOCK_trusted:"' in r for r in body)
    assert body[-1] == "counter drop"
    assert "ip6 saddr fd00:2::/64 ip6 daddr fd00:2::/64 counter accept" in body
    assert any(
        r.startswith("meta nfproto ipv6") and "ZONE6_DENY_trusted:" in r for r in body
    )
    assert any(
        r.startswith("meta nfproto ipv4") and "ZONE_DEFAULT_DENY_trusted:" in r
        for r in body
    )
    dispatch = _chain(rec.text, "GADNET_ZONE_DISPATCH")
    assert "ip saddr 192.168.1.10-192.168.1.99 counter jump ZONE_TRUSTED" in dispatch
    assert "ip6 saddr fd00:2::/64 counter jump ZONE_TRUSTED" in dispatch
    jumps = [r for r in dispatch if "jump ZONE_" in r]
    first_egress = next(i for i, r in enumerate(jumps) if " daddr " in r)
    assert all(" saddr " in r for r in jumps[:first_egress])
    assert all(" daddr " in r for r in jumps[first_egress:])
    assert _chain(rec.text, "ZONE6_IN_TRUSTED")[0] == "meta nfproto != ipv6 return"
    masq = _chain(rec.text, "GADNET_ZONE_MASQ")
    assert (
        'ip saddr 192.168.1.10-192.168.1.99 oifname "eth0" counter masquerade' in masq
    )


async def test_doh_blocklist_keeps_prefix_entries(env):
    zones = _flat()
    svc = _svc(zones)
    with nft.capture() as rec:
        await svc.create_firewall_rules_for_zone(zones["trusted"], flat_mode=True)
    doh = [r for r in _chain(rec.text, "ZONE_TRUSTED") if "zone_doh_block" in r]
    assert len(doh) == 2
    assert "tcp dport 443" in doh[0] and "udp dport 443" in doh[1]
    from api.network.doh_blocklist import DOH_IPV4_BLOCKLIST

    for rule in doh:
        for entry in DOH_IPV4_BLOCKLIST:
            assert entry.removesuffix("/32") in rule


async def test_isolation_zone_has_no_intra_accept_and_gets_captive(env):
    zones = _flat()
    svc = _svc(zones)
    with nft.capture() as rec:
        await svc.create_firewall_rules_for_zone(zones["isolation"], flat_mode=True)
    body = _chain(rec.text, "ZONE_ISOLATION")
    rng = "192.168.1.200-192.168.1.250"
    assert f"ip saddr {rng} ip daddr {rng} counter accept" not in body
    assert not any(
        "fd00:5::/64 ip6 daddr fd00:5::/64 counter accept" in r for r in body
    )
    assert any("zone_https_reject:isolation" in r for r in body)
    assert f"ip saddr {rng} counter drop" in body
    captive = _chain(rec.text, "GADNET_CAPTIVE_DNAT")
    gw = cfg.get_config().network.ROUTER_IP
    assert any(
        r.startswith(f"ip saddr {rng} tcp dport 80 ip daddr != {gw}")
        and "dnat ip to" in r
        for r in captive
    )
    assert any("redirect to :" in r and "local_redirect_https" in r for r in captive)
    assert any("dnat ip6 to [fd00:5::1]" in r for r in captive)
    dispatch = _chain(rec.text, "GADNET_ZONE_DISPATCH")
    first_jump = next(i for i, r in enumerate(dispatch) if "jump ZONE_" in r)
    rejects = [i for i, r in enumerate(dispatch) if "zone_fast_reject:isolation" in r]
    assert rejects and max(rejects) < first_jump
    assert not any("ZONE_ISOLATION" in r for r in _chain(rec.text, "GADNET_ZONE_MASQ"))


async def test_vlan_dispatch_by_interface_and_v6_input_by_bridge(env):
    a = _zone(
        "trusted",
        subnet="10.1.20.0/24",
        bridge_name="br-trusted",
        inter_zone_access={"guest-2": False},
    )
    b = _zone(
        "guest-2",
        subnet="10.1.30.0/24",
        bridge_name="br-guest2",
        inter_zone_access={"trusted": False},
    )
    svc = _svc({"trusted": a})
    with nft.capture() as rec:
        await svc.create_firewall_rules_for_zone(b, flat_mode=False)
    body = _chain(rec.text, "ZONE_GUEST_2")
    assert "ip saddr 10.1.30.0/24 ip daddr 10.1.30.0/24 counter accept" in body
    assert (
        'meta nfproto ipv6 iifname "br-guest2" oifname "br-guest2" counter accept'
        in body
    )
    assert any(
        r.startswith('meta nfproto ipv6 oifname "br-trusted"') and r.endswith("drop")
        for r in body
    )
    dispatch = _chain(rec.text, "GADNET_ZONE_DISPATCH")
    assert dispatch[-4:] == [
        'iifname "br-trusted" counter jump ZONE_TRUSTED',
        'iifname "br-guest2" counter jump ZONE_GUEST_2',
        'oifname "br-trusted" counter jump ZONE_TRUSTED',
        'oifname "br-guest2" counter jump ZONE_GUEST_2',
    ]
    assert (
        'meta nfproto ipv6 iifname "br-guest2" counter jump ZONE6_IN_GUEST_2'
        in _chain(rec.text, "GADNET_ZONE_INPUT_DISPATCH")
    )


async def test_remove_zone_rewrites_dispatch_then_deletes_chains(env):
    zones = _flat()
    svc = _svc(zones)
    with nft.capture() as rec:
        snapshot = await svc.remove_zone_firewall_rules(zones["iot"])
        await svc.remove_ipv6_firewall_rules(zones["iot"])
    assert json.loads(snapshot)["backend"] == "nftables"
    assert len(rec.scripts) == 1
    lines = rec.scripts[0].splitlines()
    assert not any("jump ZONE_IOT" in ln for ln in lines)
    delete_at = lines.index("delete chain inet gadnet ZONE_IOT")
    assert delete_at > max(
        i for i, ln in enumerate(lines) if "GADNET_ZONE_DISPATCH" in ln
    )
    assert "delete chain inet gadnet ZONE6_IN_IOT" in lines
    assert _iptables_calls(env.exec) == []


async def test_stage1_dispatch_carries_first_boot_permits_only_without_admin(env):
    zones = _flat()
    svc = _svc(zones)
    env.admin = False
    with nft.capture() as rec:
        await svc.nft_refresh_shared_chains(True)
    dispatch = _chain(rec.text, "GADNET_ZONE_DISPATCH")
    assert "first_boot:conntrack" in dispatch[0]
    assert "first_boot:lan_permissive" in dispatch[-1]
    assert "meta nfproto ipv4" in dispatch[-1]
    env.admin = True
    with nft.capture() as rec:
        await svc.nft_refresh_shared_chains(True)
    assert "first_boot" not in rec.text
    env.admin = False
    with (
        patch(
            "api.core.admin_state.pre_admin_access_confirmed",
            AsyncMock(return_value=False),
        ),
        nft.capture() as rec,
    ):
        await svc.nft_refresh_shared_chains(True)
    assert "first_boot" not in rec.text


async def test_reconcile_reinstalls_empty_zone_and_skips_when_in_place(env):
    zones = _flat()
    svc = _svc(zones)
    with nft.capture() as rec:
        restored = await svc.reconcile_forward_jumps(
            list(zones.values()), flat_mode=True
        )
    assert restored == 3
    assert len(rec.scripts) == 3

    expected = await svc._nft_shared_chains(svc._nft_zone_list(), True)
    items = []
    for chain, rules in expected.items():
        items += [{"rule": {"chain": chain}} for _ in rules]
    for zid in zones:
        items.append({"rule": {"chain": nftz.zone_chain_name(zid)}})
    with nft.capture({"table inet gadnet": {"nftables": items}}) as rec:
        restored = await svc.reconcile_forward_jumps(
            list(zones.values()), flat_mode=True
        )
    assert restored == 0
    assert rec.scripts == []


async def test_pinning_reconcile_rewrites_l3_chains_and_arp(env):
    pins = {
        "192.168.1.20": ("aa:bb:cc:dd:ee:02", "trusted"),
        "192.168.1.5": ("aa:bb:cc:dd:ee:01", "admin"),
    }
    svc = _svc(_flat())
    with (
        patch.object(svc, "_collect_lease_pins", AsyncMock(return_value=pins)),
        nft.capture() as rec,
    ):
        ok, msg = await svc.reconcile_mac_ip_pinning()
    assert ok, msg
    fwd = _chain(rec.text, "MAC_IP_PINNING")
    assert fwd[:3] == [
        "ip saddr 192.168.1.20 ether saddr aa:bb:cc:dd:ee:02 counter return",
        'ip saddr 192.168.1.20 limit rate 5/minute burst 10 packets counter log prefix "MAC_SPOOF_trusted:" level warn',
        "ip saddr 192.168.1.20 counter drop",
    ]
    net = cfg.get_config().network
    if net.LEASE_ALLOWLIST_ENFORCED:
        assert any('"UNLEASED_SRC:"' in r for r in fwd)
        assert fwd[-1] == f"ip saddr {net.ROUTER_SUBNET} counter drop"
    inp = _chain(rec.text, "MAC_IP_PINNING_INPUT")
    assert any('"MAC_SPOOF_IN_admin:"' in r for r in inp)
    assert "flush chain inet gadnet ADMIN_BRIDGE_MACS" in rec.scripts[0]
    if net.ARP_PINNING_ENABLED:
        assert (
            "add rule arp gadnet_arp GADNET_ARP_PIN arp saddr ip 192.168.1.5 "
            "arp saddr ether != aa:bb:cc:dd:ee:01 counter drop"
        ) in rec.text
    assert _iptables_calls(env.exec) == []


async def test_pinning_stage1_is_noop(env):
    env.admin = False
    svc = _svc(_flat())
    with nft.capture() as rec:
        ok, msg = await svc.reconcile_mac_ip_pinning()
    assert (ok, msg) == (True, "stage-1 noop")
    assert rec.scripts == []


def test_admin_bridge_rules_scope_and_fail_open():
    rules = nftz.admin_bridge_rules(
        "br-admin",
        ["AA:BB:CC:DD:EE:01"],
        input_chain=True,
        service_ports=[("udp", "67-68"), ("tcp", "8443")],
    )
    assert rules[:3] == [
        'iifname != "br-admin" return',
        "meta nfproto != ipv4 return",
        "ether saddr aa:bb:cc:dd:ee:01 counter return",
    ]
    assert rules[-1] == "counter drop"
    assert nftz.admin_bridge_rules("br-admin", ["junk"], input_chain=False) == []


async def test_isolation_macs_are_set_elements(env):
    svc = _svc({})
    with nft.capture() as rec:
        ok, msg = await svc.apply_isolation_firewall_rules(
            ["AA:BB:CC:DD:EE:01", "aa-bb-cc-dd-ee-01", "bogus"]
        )
    assert ok and msg == "1 isolated MAC(s)"
    text = rec.text
    assert "add element inet gadnet GADNET_ISOLATION_MACS { aa:bb:cc:dd:ee:01 }" in text
    rules = _chain(text, "GADNET_ISOLATION")
    assert rules[-1] == "ether saddr @GADNET_ISOLATION_MACS counter drop"
    assert (
        '"ISOLATION_DROP:"' in rules[0] and "update @GADNET_ISOLATION_LOGRL" in rules[0]
    )
    with nft.capture() as rec:
        ok, msg = await svc.apply_isolation_firewall_rules([])
    assert ok and "flush set inet gadnet GADNET_ISOLATION_MACS" in rec.text
    assert "add element" not in rec.text


async def test_isolation_stage1_noop(env):
    env.admin = False
    with nft.capture() as rec:
        ok, msg = await _svc({}).apply_isolation_firewall_rules(["aa:bb:cc:dd:ee:01"])
    assert (ok, msg, rec.scripts) == (True, "stage-1 noop", [])


async def test_mdns_filter_one_chain_both_families(env):
    zones = {"trusted": _zone("trusted", bridge_name="br-trusted")}
    svc = _svc(zones)
    dev = SimpleNamespace(
        device_mac="aa:bb:cc:dd:ee:21",
        zone_id="trusted",
        cast_receiver=True,
        cast_discoverer=False,
        is_active=True,
    )
    with (
        patch(
            "api.network.smart_home.knobs.mdns_filter_drop_log_limit",
            return_value="5/min",
        ),
        nft.capture() as rec,
    ):
        ok, msg = await svc.apply_smart_home_firewall_rules([dev])
    assert ok, msg
    rules = _chain(rec.text, "MDNS_FILTER")
    assert rules[0].startswith(
        'iifname . ether saddr { "br-trusted" . aa:bb:cc:dd:ee:21 }'
    )
    assert "ip daddr 224.0.0.251" in rules[0] and "ip6 daddr ff02::fb" in rules[1]
    assert any(
        '"MDNS_BLOCK[br-trusted]:"' in r and "burst 5 packets" in r for r in rules
    )
    assert rules[-2:] == [
        "udp dport 5353 ip daddr 224.0.0.251 counter drop",
        "udp dport 5353 ip6 daddr ff02::fb counter drop",
    ]
    assert len(rec.scripts) == 1
    assert _chain(rec.text, "MDNS_INPUT") == [
        'iifname . ether saddr { "br-trusted" . aa:bb:cc:dd:ee:21 } '
        "udp dport 5353 ip daddr 224.0.0.251 counter accept",
        'iifname . ether saddr { "br-trusted" . aa:bb:cc:dd:ee:21 } '
        "udp dport 5353 ip6 daddr ff02::fb counter accept",
    ]
    with nft.capture() as rec:
        ok, msg = await svc.apply_smart_home_firewall_rules([])
    assert ok and rec.scripts == [
        "add chain inet gadnet MDNS_FILTER\nflush chain inet gadnet MDNS_FILTER\n"
        "add chain inet gadnet MDNS_INPUT\nflush chain inet gadnet MDNS_INPUT\n"
    ]


async def test_portscan_log_prefix_and_sets(env):
    svc = _svc({})
    mon = cfg.get_config().monitoring
    with (
        patch.object(mon, "PORTSCAN_DETECTION_ENABLED", True),
        nft.capture() as rec,
    ):
        ok, msg = await svc.reconcile_portscan_chain()
    assert ok, msg
    rules = _chain(rec.text, "GADNET_PORTSCAN")
    skips, logs = rules[:3], rules[3:]
    assert skips[0] == "meta pkttype { broadcast, multicast } counter return"
    assert skips[1].startswith("fib daddr type local tcp dport { 22, 53, 80, ")
    assert skips[2].startswith("fib daddr type local udp dport { 53, 67, 123, ")
    assert all(r.endswith("counter return") for r in skips)
    assert "pkttype != host" not in rec.text
    assert len(logs) == 6
    assert all(r.endswith('log prefix "GADNET_PSCAN:" level warn') for r in logs)
    assert (
        'iifname "br*" tcp flags & (fin|syn|rst|ack) == syn ip daddr 10.0.0.0/8 ct state new'
        in logs[0]
    )
    assert msg == "GADNET_PORTSCAN: 6 log rule(s)"


async def test_portscan_router_services_follow_system_conf(env):
    from api.network.zones.services import firewall_service as fs

    values = {"GADNET_PORT": "9443", "BROWSER_TURN_PORT": "nope"}
    with patch.object(
        fs, "_get_system_value", lambda k, d=None, **kw: values.get(k, d)
    ):
        tcp, udp = fs.portscan_router_service_ports()
    assert 9443 in tcp and 8443 not in tcp
    assert 3478 not in udp
    assert tcp == sorted(set(tcp)) and len(tcp) <= 15


async def test_portscan_skip_router_services_off(env):
    svc = _svc({})
    mon = cfg.get_config().monitoring
    with (
        patch.object(mon, "PORTSCAN_DETECTION_ENABLED", True),
        patch.object(mon, "PORTSCAN_SKIP_ROUTER_SERVICES", False),
        nft.capture() as rec,
    ):
        ok, _ = await svc.reconcile_portscan_chain()
    rules = _chain(rec.text, "GADNET_PORTSCAN")
    assert ok and not any(r.startswith("fib daddr") for r in rules)
    assert rules[0] == "meta pkttype { broadcast, multicast } counter return"
    window = max(10, int(mon.PORTSCAN_WINDOW_SECONDS))
    assert (
        "add set inet gadnet GADNET_PSCAN_T0 { type ipv4_addr . ipv4_addr . inet_service; "
        f"flags dynamic, timeout; timeout {window}s; }}"
    ) in rec.text


async def test_portscan_off_flushes(env):
    env.admin = False
    with nft.capture() as rec:
        ok, msg = await _svc({}).reconcile_portscan_chain()
    assert (ok, msg) == (True, "portscan chain off")
    assert rec.scripts == [
        "add chain inet gadnet GADNET_PORTSCAN\nflush chain inet gadnet GADNET_PORTSCAN\n"
    ]


async def test_nat_manager_renders_owner_chains_and_skips_bad_rules(env):
    mgr = NATManager()
    mgr._rules_loaded = True
    mgr.rules = {
        "m": NATRule(
            name="m",
            nat_type=NATType.MASQUERADE,
            source_address="192.168.1.76/32",
            out_interface="eth0",
        ),
        "web": NATRule(
            name="web",
            nat_type=NATType.DNAT,
            protocol="tcp",
            destination_port=8080,
            in_interface="eth0",
            translated_address="192.168.1.20",
            translated_port=80,
        ),
        "bad": NATRule(
            name="bad",
            nat_type=NATType.DNAT,
            protocol="icmp",
            destination_port=1,
            translated_address="192.168.1.9",
        ),
    }
    with nft.capture() as rec:
        await mgr.setup_nat_chains()
        await mgr.apply_all_rules()
    assert len(rec.scripts) == 1
    text = rec.text
    assert _chain(text, "GADNET_MASQUERADE") == [
        'ip saddr 192.168.1.76/32 oifname "eth0" counter masquerade comment "gadnet:m"'
    ]
    assert _chain(text, "GADNET_DNAT") == [
        'meta l4proto tcp th dport 8080 iifname "eth0" counter dnat ip to '
        '192.168.1.20:80 comment "gadnet:web"'
    ]
    post = _chain(text, "GADNET_POSTROUTING")
    assert post[:3] == [
        "counter jump GADNET_HAIRPIN_SNAT",
        "counter jump GADNET_SNAT",
        "counter jump GADNET_MASQUERADE",
    ]
    assert not any("hairpin_web" in r for r in post)
    assert _chain(text, "GADNET_PREROUTING") == [
        "counter jump GADNET_DNAT",
        "counter jump GADNET_HAIRPIN_DNAT",
    ]
    assert "MANGLE" not in text
    assert text.index("add chain inet gadnet GADNET_DNAT") < text.index(
        "jump GADNET_DNAT"
    )

    with nft.capture() as rec:
        assert await mgr.remove_rule("web") is True
    assert "gadnet:web" not in rec.text and "hairpin_web" not in rec.text


async def test_nat_add_masquerade_loads_persisted_rules_first(env):
    mgr = NATManager()
    stored = NATRule(
        name="old", nat_type=NATType.MASQUERADE, source_address="10.0.0.5/32"
    )
    env.db.keys = AsyncMock(return_value=["nat_rules:old"])
    env.db.get = AsyncMock(return_value=stored.to_dict())
    with nft.capture() as rec:
        await mgr.add_masquerade_rule("new", "eth0", source_address="10.0.0.6/32")
    masq = _chain(rec.text, "GADNET_MASQUERADE")
    assert any("gadnet:old" in r for r in masq) and any("gadnet:new" in r for r in masq)


async def test_snapshot_keeps_only_this_area():
    doc = {
        "nftables": [
            {"chain": {"name": "ZONE_TRUSTED"}},
            {"rule": {"chain": "ZONE_TRUSTED", "expr": []}},
            {"rule": {"chain": "GADNET_ZONE_DISPATCH", "expr": []}},
            {"rule": {"chain": "PUSH_EGRESS", "expr": []}},
            {"chain": {"name": "GADNET_GEOBLOCK"}},
        ]
    }
    with nft.capture({"table inet gadnet": doc}):
        text = await FirewallService.nft_snapshot_text()
    data = json.loads(text)
    assert data["backend"] == "nftables"
    kept = [i.get("chain", i.get("rule")) for i in data["nft"]["nftables"]]
    names = {k.get("name") or k.get("chain") for k in kept}
    assert names == {"ZONE_TRUSTED", "GADNET_ZONE_DISPATCH"}


def test_dnat_port_without_transport_match_is_skipped_alone():
    bad = NATRule(
        name="legacy",
        nat_type=NATType.DNAT,
        translated_address="192.168.1.20",
        translated_port=80,
    )
    with pytest.raises(ValueError):
        NATManager._nft_rule_text(bad)
    ok = NATRule(
        name="udp_only",
        nat_type=NATType.DNAT,
        protocol="udp",
        translated_address="192.168.1.20",
        translated_port=53,
    )
    _chain, body = NATManager._nft_rule_text(ok)
    assert "meta l4proto udp" in body and "dnat ip to 192.168.1.20:53" in body
