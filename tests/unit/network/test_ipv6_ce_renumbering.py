import importlib.util
import ipaddress
import json
import struct
from pathlib import Path
from types import SimpleNamespace as Ns
from unittest.mock import AsyncMock

import pytest
from tests.unit.coverage.zones._cov_zones_helpers import make_zone

from api.network import ipv6_ce as ce
from api.network import ipv6_ce_firewall as guard
from api.network.ipv6_policy import grouped_owners, zone_sources
from api.network.zones.services import firewall_nft as nftz
from api.network.zones.services.dhcp_service import DHCPService

OLD = "2001:4860:1::/64"
NEW = "2001:4860:2::/64"
MAC = "aa:bb:cc:00:00:01"


@pytest.mark.parametrize("trusted", [True, False])
def test_ce_captive_hint_stays_on_trusted_isolation_vlan(monkeypatch, trusted):
    service = DHCPService.__new__(DHCPService)
    monkeypatch.setattr(service, "_captive_api_trusted", lambda: trusted)
    url = "https://admin.gadnet.lan:8443/.well-known/captive-portal"
    monkeypatch.setattr(service, "_captive_portal_url", lambda: url)
    isolation = service._ce_ra_config(
        make_zone("isolation", bridge_name="br-isolation")
    )
    assert (f'dhcp-option=tag:br-isolation,option6:103,"{url}"' in isolation) is trusted
    assert "option6:103" not in service._ce_ra_config(make_zone("guest"))
    assert "option6:103" not in service._ce_ra_config(
        make_zone("admin", bridge_name="br-lan"), flat=True
    )


@pytest.fixture
def helper():
    spec = importlib.util.spec_from_file_location(
        "ce_root_test",
        Path(__file__).resolve().parents[3]
        / "router/scripts/network/ipv6-ce-helper.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_snapshot_retains_deprecated_and_infinite_prefixes(helper):
    rows = [
        {
            "local": "2001:4860:1::1",
            "prefixlen": 64,
            "valid_life_time": 300,
            "preferred_life_time": 0,
            "deprecated": True,
        },
        {
            "local": "2001:4860:2::1",
            "prefixlen": 64,
            "valid_life_time": "forever",
            "preferred_life_time": "forever",
        },
        {
            "local": "2001:4860:3::1",
            "prefixlen": 64,
            "valid_life_time": 300,
            "preferred_life_time": 200,
            "tentative": True,
        },
    ]
    result = helper.prefix_snapshot([{"addr_info": rows}])
    assert result == [
        {"prefix": OLD, "valid": 300, "preferred": 0},
        {"prefix": NEW, "valid": 0xFFFFFFFF, "preferred": 0xFFFFFFFF},
    ]


@pytest.mark.parametrize("device", ["ppp0", "br-lan"])
@pytest.mark.parametrize("mtu", [1279, 1280, 1492])
def test_ce_checks_effective_link_mtu(helper, tmp_path, device, mtu):
    for name in ("ppp0", "br-lan"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "mtu").write_text(str(mtu if name == device else 1500))
    if mtu < 1280:
        with pytest.raises(ValueError, match=device):
            helper.validate_link_mtu("ppp0", {"br-lan": 0}, tmp_path)
    else:
        helper.validate_link_mtu("ppp0", {"br-lan": 0}, tmp_path)


def test_repeated_stale_advertisements_survive_restart_and_expire(helper):
    current = {"br-lan": [{"prefix": NEW, "valid": 500, "preferred": 300}]}
    history = {"br-lan": {OLD: 1200}}
    updated, stale = helper.reconcile_history(current, history, 1000)
    assert stale == {"br-lan": [OLD]}
    assert updated["br-lan"][NEW] == 1500
    again, stale = helper.reconcile_history(current, updated, 1100)
    assert again["br-lan"][OLD] == 1200
    assert stale["br-lan"] == [OLD]
    final, stale = helper.reconcile_history({}, again, 9000)
    assert not final and not stale["br-lan"]


def test_zero_pio_and_independent_route_information_option(helper):
    raw = helper.withdrawal_packet([OLD], 0, [{"prefix": NEW, "valid": 123}])
    assert len(raw) == 16 + 32 + 16
    assert struct.unpack("!BBHBBHII", raw[:16])[:2] == (134, 0)
    option = struct.unpack("!BBBBIII16s", raw[16:48])
    assert option[:7] == (3, 4, 64, 0xC0, 0, 0, 0)
    assert (
        ipaddress.IPv6Address(option[7]) == ipaddress.IPv6Network(OLD).network_address
    )
    assert struct.unpack("!BBBBI8s", raw[48:])[:5] == (24, 2, 64, 0, 123)


def test_large_ra_history_fits_minimum_ipv6_mtu(helper):
    prefixes = [f"2001:db8:{i:x}::/64" for i in range(128)]
    routes = [{"prefix": p, "valid": 900} for p in prefixes]
    batches = helper.advertisement_batches(prefixes, routes)
    assert len(batches) > 1
    assert [p for batch, _ in batches for p in batch] == prefixes
    assert [p for _, batch in batches for p in batch] == routes
    assert all(len(helper.withdrawal_packet(p, 0, r)) + 40 <= 1280 for p, r in batches)


def test_deprecated_pio_keeps_residual_valid_lifetime(helper):
    raw = helper.withdrawal_packet(
        [], 90, [{"prefix": OLD, "preferred": 0, "valid": 58}]
    )
    option = struct.unpack("!BBBBIII16s", raw[16:48])
    assert option[:7] == (3, 4, 64, 0xC0, 58, 0, 0)
    assert raw[48] == 24
    routes = [
        {"prefix": f"2001:db8:{i:x}::/64", "preferred": 0, "valid": 90}
        for i in range(128)
    ]
    assert all(
        len(helper.withdrawal_packet(p, 0, r)) + 40 <= 1280
        for p, r in helper.advertisement_batches([], routes)
    )


@pytest.fixture
def ce_env(monkeypatch):
    zone = make_zone("trusted", subnet_v6=None)
    manager = Ns(zones={"trusted": zone}, _dhcp_svc=Ns(update_zone_dhcp=AsyncMock()))

    async def update(zid, values):
        for key, value in values.items():
            setattr(zone, key, value)
        return True

    manager.update_zone = AsyncMock(side_effect=update)
    monkeypatch.setattr("api.network.zones.zone_manager", manager)
    monkeypatch.setattr(ce, "lease_state", {})
    monkeypatch.setattr(ce, "prefixes", {})
    monkeypatch.setattr(ce, "default_route", False)
    monkeypatch.setattr(ce, "_policy_ready", False)
    monkeypatch.setattr(ce, "_delegation_sample", None)
    monkeypatch.setattr(ce, "_lease_observed_at", 0.0)
    monkeypatch.setattr(ce, "flat_ra_owner", None)
    apply = AsyncMock()
    sync = AsyncMock()
    monkeypatch.setattr(ce, "_apply_guard", apply)
    monkeypatch.setattr(ce, "_sync_consumers", sync)
    return Ns(zone=zone, manager=manager, guard=apply, sync=sync)


async def test_delegation_status_requires_successful_current_wan_observation(
    ce_env, monkeypatch
):
    now = [100.0]
    monkeypatch.setattr(ce, "time", Ns(monotonic=lambda: now[0]))
    ce_env.manager._topology = object()
    config = Ns(IPV6_ENABLED=True, IPV6_MODE="routed-pd", WAN_INTERFACE="ppp0")
    monkeypatch.setattr(ce, "get_config", lambda: Ns(network=config))
    monkeypatch.setattr(ce, "db", Ns(get=AsyncMock(return_value={"trusted": 0})))
    reply = {
        "prefixes": {
            ce_env.zone.bridge_name: [{"prefix": NEW, "valid": 8, "preferred": 3}]
        },
        "default_route": True,
    }
    monkeypatch.setattr(ce, "_run_async", AsyncMock(return_value=json.dumps(reply)))

    assert ce.delegation_status("ppp0") is None
    await ce.reconcile()
    assert ce.delegation_status("eth0") is None
    assert ce.delegation_status("ppp0") == {
        "sample_age_seconds": 0,
        "valid_lan_prefixes": 1,
        "preferred_lan_prefixes": 1,
        "zones_with_delegation": 1,
    }
    ce.lease_state["guest"] = ce.lease_state["trusted"]
    assert ce.delegation_status("ppp0")["zones_with_delegation"] == 2
    assert ce.delegation_status("ppp0")["valid_lan_prefixes"] == 1
    now[0] = 104.0
    assert ce.delegation_status("ppp0")["preferred_lan_prefixes"] == 0
    assert ce.delegation_status("ppp0")["valid_lan_prefixes"] == 1
    now[0] = 108.0
    assert ce.delegation_status("ppp0")["valid_lan_prefixes"] == 0
    now[0] = 110.0
    assert ce.delegation_status("ppp0") is None

    await ce.reconcile()
    now[0] += 1
    await ce.apply_state({}, False)
    assert ce.delegation_status("ppp0") is None


async def test_overlapping_renumbering_keeps_old_until_valid_lifetime_ends(ce_env):
    env = ce_env
    await ce.apply_state({"trusted": OLD}, True)
    await ce.apply_state(
        {
            "trusted": [
                {"prefix": OLD, "valid": 600, "preferred": 0},
                {"prefix": NEW, "valid": 1800, "preferred": 900},
            ]
        },
        True,
    )
    assert env.zone.subnet_v6 == NEW
    assert env.zone.ipv6_prefixes == [OLD, NEW]
    assert zone_sources(env.zone) == [OLD, NEW]
    await ce.apply_state(
        {
            "trusted": [
                {"prefix": OLD, "valid": 0, "preferred": 0},
                {"prefix": NEW, "valid": 1500, "preferred": 600},
            ]
        },
        True,
    )
    assert env.zone.ipv6_prefixes == [NEW]
    await ce.apply_state({}, False)
    assert not env.zone.ipv6_prefixes and ce.ra_lifetime("trusted")[1] == 0


async def test_dns_failure_keeps_guard_closed_and_retry_recovers(ce_env):
    env = ce_env
    env.sync.side_effect = RuntimeError("DNS reload failed")
    with pytest.raises(RuntimeError, match="DNS"):
        await ce.apply_state({"trusted": OLD}, True)
    assert env.guard.await_args.kwargs["ready"] is False
    assert not ce._policy_ready
    env.sync.side_effect = None
    await ce.apply_state({"trusted": OLD}, True)
    assert env.guard.await_args.kwargs["ready"] is True


def test_shared_prefix_is_never_a_dns_zone_identifier():
    zone = make_zone(
        "trusted",
        subnet_v6=OLD,
        ipv6_prefixes=[OLD, NEW],
        ipv6_shared=True,
        ipv6_hosts=["2001:4860:1::20"],
    )
    assert zone_sources(zone) == ["2001:4860:1::20/128"]
    assert grouped_owners(
        [("admin", OLD, [MAC]), ("guest", OLD, ["aa:bb:cc:00:00:02"])]
    ) == [("ipv6", OLD, [MAC, "aa:bb:cc:00:00:02"])]


def test_ambiguous_neighbor_ip_is_not_assigned_to_a_policy_zone():
    zones = {"trusted": make_zone("trusted", bridge_name="br-lan")}
    rows = [
        {"dst": "2001:4860:1::20", "lladdr": m, "dev": "br-lan", "state": ["REACHABLE"]}
        for m in [MAC, "aa:bb:cc:00:00:02"]
    ]
    assert not ce.neighbor_hosts(
        zones,
        {"trusted": [{"prefix": OLD}]},
        {"trusted": [MAC, "aa:bb:cc:00:00:02"]},
        rows,
    )


def test_only_flat_link_owner_emits_ra_and_dns_is_stable(monkeypatch):
    monkeypatch.setattr(ce, "flat_ra_owner", "admin")
    monkeypatch.setattr(ce, "default_route", True)
    monkeypatch.setattr(
        ce, "lease_state", {"admin": [{"prefix": OLD, "valid": 90, "preferred": 30}]}
    )
    svc = DHCPService.__new__(DHCPService)
    text = svc._ce_ra_config(make_zone("admin", bridge_name="br-lan"), flat=True)
    assert "dhcp-range=::,constructor:br-lan,ra-stateless,64\n" in text
    assert "option6:dns-server,[fe80::]" in text
    assert "option6:domain-search,gadnet.lan" in text
    assert "ra-param=br-lan,30,90" in text
    assert "dhcp-range=" not in svc._ce_ra_config(
        make_zone("guest", bridge_name="br-lan"), flat=True
    )


def test_shared_forward_and_input_use_mac_identity_not_common_prefix():
    admin = make_zone(
        "admin",
        bridge_name="br-lan",
        subnet_v6=OLD,
        ipv6_prefixes=[OLD, NEW],
        ipv6_shared=True,
        ipv6_macs=[MAC],
        flat_mode_ip_start="192.168.1.2",
        flat_mode_ip_end="192.168.1.10",
    )
    guest = make_zone(
        "guest",
        bridge_name="br-lan",
        subnet_v6=OLD,
        ipv6_shared=True,
        ipv6_macs=["aa:bb:cc:00:00:02"],
        flat_mode_ip_start="192.168.1.11",
        flat_mode_ip_end="192.168.1.20",
        inter_zone_access={"admin": False},
    )
    dispatch = "\n".join(
        nftz.zone_dispatch_rules(
            [admin, guest],
            flat_mode=True,
            router_ip="192.168.1.1",
            first_boot_iface=None,
            ra_guard_lls=[],
        )
    )
    assert "ether saddr" in dispatch
    assert "ip6 saddr 2001:" not in dispatch
    text = "\n".join(
        nftz.zone_forward_rules(
            guest,
            {"admin": admin, "guest": guest},
            flat_mode=True,
            router_ip="192.168.1.1",
            router_ll=None,
            dot_reject=False,
            doh_reject=False,
            wan_interface="eth0",
        )
    )
    assert f"ether daddr {MAC} counter drop" in text
    assert "oifname" in text


def test_guard_pairs_known_address_to_mac_and_rejects_invalid_source():
    zone = make_zone(
        "admin",
        bridge_name="br-lan",
        subnet_v6=OLD,
        ipv6_prefixes=[OLD, NEW],
        ipv6_shared=True,
        ipv6_macs=[MAC],
    )
    n, ipt = guard.rules([zone], {"2001:4860:1::20": MAC}, ready=True)
    text = "\n".join(n)
    assert f"ip6 saddr 2001:4860:1::20 ether saddr {MAC} counter return" in text
    assert "ip6 saddr 2001:4860:1::20 counter drop" in text
    assert OLD in text and NEW in text
    assert "reject with icmpv6 type policy-fail" in text
    assert any("icmp6-policy-fail" in r for r in ipt)
    assert not any("-s" in r and r[r.index("-s") + 1] == OLD for r in ipt)


def test_vlan_link_local_dns_sources_keep_zone_identity(monkeypatch):
    monkeypatch.setattr(ce, "_neighbor_bindings", {})
    zone = make_zone("trusted", bridge_name="br-trusted", subnet_v6=OLD)
    hosts = ce.neighbor_hosts(
        {"trusted": zone},
        {"trusted": [{"prefix": OLD}]},
        {},
        [{"dev": "br-trusted", "dst": "fe80::20", "lladdr": MAC, "state": ["STALE"]}],
        shared=False,
    )
    zone.ipv6_hosts = hosts["trusted"]
    assert zone_sources(zone) == [OLD, "fe80::20/128"]
    n, ipt = guard.rules([zone], {}, ready=True)
    text = "\n".join(n)
    known = text.index("ip6 saddr fe80::20 counter return")
    unknown_dns = text.index("ip6 saddr fe80::/10 udp dport")
    other = text.index("ip6 saddr fe80::/10 counter return")
    assert known < unknown_dns < other
    assert any("--dports" in rule for rule in ipt)


async def test_guard_restored_periodically_without_dns_reload(ce_env, monkeypatch):
    await ce.apply_state({"trusted": OLD}, True)
    ce_env.guard.reset_mock()
    ce_env.sync.reset_mock()
    monkeypatch.setattr(ce, "_guard_refreshed", -100)
    await ce.apply_state({"trusted": OLD}, True)
    ce_env.guard.assert_awaited_once()
    assert ce_env.guard.await_args.kwargs["ready"] is True
    ce_env.sync.assert_not_awaited()


def test_lifetime_refresh_ignores_countdown_but_detects_changed_deadline():
    old = [{"prefix": OLD, "preferred": 3000, "valid": 7200}]
    assert not ce.lease_refresh_needed(
        old, [{"prefix": OLD, "preferred": 2997, "valid": 7197}], 3
    )
    assert ce.lease_refresh_needed(
        old, [{"prefix": OLD, "preferred": 0, "valid": 600}], 3
    )
    assert ce.lease_refresh_needed(
        old, [{"prefix": OLD, "preferred": 4000, "valid": 8000}], 3
    )


async def test_nonprimary_deprecation_refreshes_dnsmasq_without_model_change(
    ce_env, monkeypatch
):
    monkeypatch.setattr(ce, "_lease_observed_at", ce.time.monotonic())
    ce_env.zone.subnet_v6 = NEW
    leases = [
        {"prefix": OLD, "preferred": 3000, "valid": 7200},
        {"prefix": NEW, "preferred": 3600, "valid": 7200},
    ]
    await ce.apply_state({"trusted": leases}, True)
    ce_env.manager.update_zone.reset_mock()
    ce_env.manager._dhcp_svc.update_zone_dhcp.reset_mock()
    ce_env.sync.reset_mock()
    await ce.apply_state({"trusted": [{**leases[0], "preferred": 0}, leases[1]]}, True)
    ce_env.manager.update_zone.assert_not_awaited()
    ce_env.manager._dhcp_svc.update_zone_dhcp.assert_awaited_once()
    ce_env.sync.assert_not_awaited()
