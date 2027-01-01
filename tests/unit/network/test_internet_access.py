from __future__ import annotations

import time
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import ValidationError

from api.core import config as cfg
from api.network.internet_access import firewall as fw
from api.network.internet_access import service, sets
from api.network.internet_access.learning import InternetLearning
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
)
from api.network.internet_access.planner import build_plan, decide
from api.network.netfilter import nft

MAC = "aa:bb:cc:dd:ee:01"
P1 = "0123456789abcdef"
P2 = "fedcba9876543210"


def _profile(pid=P1, **kw) -> InternetProfile:
    data = {"profile_id": pid, "name": "Vendor", "domains": ["update.vendor.com"]}
    data.update(kw)
    return InternetProfile(**data)


def _policy(*rules, profiles=None) -> InternetPolicy:
    return InternetPolicy(profiles=profiles or [_profile()], rules=list(rules))


@pytest.fixture
def nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


def test_profile_normalises_and_refuses_bad_entries():
    p = _profile(
        domains=["*.Vendor.COM", "vendor.com", "api.vendor.com."],
        cidrs=["8.8.8.8/32", "1.1.1.0/24"],
        ports=["443, 8883", 443],
    )
    assert p.domains == ["vendor.com", "api.vendor.com"]
    assert p.cidrs == ["8.8.8.8", "1.1.1.0/24"]
    assert p.ports == [443, 8883]
    for bad in (
        {"cidrs": ["192.168.1.0/24"]},
        {"cidrs": ["2001:db8::/32"]},
        {"cidrs": ["0.0.0.0/0"]},
        {"ports": ["70000"]},
        {"domains": ["not a domain"]},
        {"dns_lists": ["../x"]},
    ):
        with pytest.raises(ValidationError):
            _profile(**bad)


def test_rule_targets_and_mode_cleanup():
    dev = InternetRule(scope="device", target="AA-BB-CC-DD-EE-01", mode="block_all")
    assert dev.target == MAC
    zone = InternetRule(scope="zone", target="iot", mode="allow_all", profiles=[P1])
    assert zone.profiles == []
    with pytest.raises(ValidationError):
        InternetRule(scope="device", target="not-a-mac", mode="block_all")
    with pytest.raises(ValidationError):
        InternetRule(scope="zone", target="bad zone", mode="block_all")


def test_policy_refuses_unknown_profile_and_duplicate_target():
    rule = InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P2])
    with pytest.raises(ValidationError):
        _policy(rule)
    a = InternetRule(scope="zone", target="iot", mode="block_all")
    b = InternetRule(scope="zone", target="iot", mode="allow_all")
    with pytest.raises(ValidationError):
        _policy(a, b)


def test_device_rule_beats_zone_rule_and_schedule_sleeps():
    zone = InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1])
    night = {d: [] for d in ("monday", "tuesday", "wednesday", "thursday")}
    night.update(
        {
            "friday": [],
            "saturday": [],
            "sunday": [],
            "timezone": "UTC",
        }
    )
    sleeping = InternetRule(
        scope="device", target=MAC, mode="block_all", schedule=night
    )
    plan = build_plan(_policy(zone, sleeping), datetime(2026, 10, 15, 12, tzinfo=UTC))
    assert MAC not in plan.devices
    assert decide(plan, zone_id="iot", mac=MAC)[0] == "allowlist"
    assert P1 in plan.profiles

    awake = InternetRule(scope="device", target=MAC, mode="block_all")
    plan = build_plan(_policy(zone, awake), datetime.now(UTC))
    assert decide(plan, zone_id="iot", mac=MAC)[0] == "block_all"
    assert decide(plan, zone_id="trusted", mac=None) == ("allow_all", None)


def test_disabled_rule_names_no_profile():
    off = InternetRule(
        scope="zone", target="iot", mode="allowlist", profiles=[P1], enabled=False
    )
    plan = build_plan(_policy(off), datetime.now(UTC))
    assert not plan.any_rule and not plan.profiles


def _plan(*rules, profiles=None):
    return build_plan(_policy(*rules, profiles=profiles), datetime.now(UTC))


def test_nft_zone_allowlist_rules():
    prof = _profile(cidrs=["93.184.216.34"], ports=[443, 123])
    plan = _plan(
        InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1]),
        profiles=[prof],
    )
    rules = fw.nft_zone_rules(plan, "iot")
    v4, _ = sets.set_names(P1)
    assert rules[0] == f"counter jump {fw.DEVICE_CHAIN}"
    assert rules[1].startswith(
        f"ip daddr @{v4} meta l4proto {{ tcp, udp }} th dport {{ 123, 443 }} counter accept"
    )
    assert "ip daddr 93.184.216.34 meta l4proto" in rules[2]
    assert 'log prefix "INET_DENY_iot:"' in rules[3]
    assert "reject with tcp reset" in rules[4]
    assert "reject with icmpx type admin-prohibited" in rules[5]
    assert all("counter" in r for r in rules)


def test_nft_zone_without_rule_only_asks_the_device_chain():
    assert fw.nft_zone_rules(_plan(), "trusted") == [f"counter jump {fw.DEVICE_CHAIN}"]


def test_nft_device_rules_match_the_mac():
    plan = _plan(
        InternetRule(scope="device", target=MAC, mode="block_all"),
        InternetRule(scope="device", target="aa:bb:cc:dd:ee:02", mode="allow_all"),
    )
    rules = fw.nft_device_rules(plan)
    assert rules[0].startswith(f"ether saddr {MAC} limit rate")
    assert rules[-1].startswith("ether saddr aa:bb:cc:dd:ee:02 counter accept")


def test_nft_allowlist_accepts_the_profile_port_then_rejects():
    prof = _profile(ports=[443])
    plan = _plan(
        InternetRule(scope="device", target=MAC, mode="allowlist", profiles=[P1]),
        profiles=[prof],
    )
    dev = fw.nft_device_rules(plan)
    v4, _ = sets.set_names(P1)
    accept = [i for i, r in enumerate(dev) if f"@{v4}" in r and " accept" in r]
    reject = [i for i, r in enumerate(dev) if "reject" in r]
    assert accept and reject and max(accept) < min(reject)
    assert all("443" in dev[i] and f"ether saddr {MAC}" in dev[i] for i in accept)
    zone = fw.nft_zone_rules(plan, "iot")
    assert zone[0] == f"counter jump {fw.DEVICE_CHAIN}"


def test_chain_names_fit_and_follow_zone_spelling():
    assert fw.zone_chain_name("guest-2") == "GADNET_INET_Z_GUEST_2"
    long = fw.zone_chain_name("a" * 20)
    assert long.startswith("GADNET_INET_Z_H") and len(long) <= 28


async def test_zone_chain_jumps_to_the_policy_before_its_accept(nft_backend):
    from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType
    from api.network.zones.services.firewall_service import FirewallService

    zone = NetworkZone(
        zone_id="iot",
        zone_name="IoT",
        zone_type=ZoneType.IOT,
        vlan_id=30,
        subnet="10.1.30.0/24",
        interface_name="br-iot",
        bridge_name="br-iot",
        status=ZoneStatus.ACTIVE,
        created_at=datetime.now(UTC),
        last_modified=datetime.now(UTC),
    )
    svc = FirewallService({})
    svc._wan_detected = True
    svc.wan_interface = "eth0"

    async def _admin():
        return True

    with (
        patch("api.core.admin_state.is_admin_configured", _admin),
        patch.object(
            FirewallService, "_get_router_link_local", AsyncMock(return_value=None)
        ),
        patch(
            "api.network.zones.services.firewall_service._execute_validated_command",
            AsyncMock(return_value=(0, "", "")),
        ),
        nft.capture() as rec,
    ):
        await svc.create_firewall_rules_for_zone(zone, flat_mode=False)
    text = rec.text
    assert f"add chain inet gadnet {fw.DEVICE_CHAIN}" in text
    assert "add chain inet gadnet GADNET_INET_Z_IOT" in text
    assert "flush chain inet gadnet GADNET_INET_Z_IOT" not in text
    body = [
        ln.split("ZONE_IOT ", 1)[1]
        for ln in text.splitlines()
        if ln.startswith("add rule inet gadnet ZONE_IOT ")
    ]
    jump = body.index("ip saddr 10.1.30.0/24 counter jump GADNET_INET_Z_IOT")
    assert body[jump + 1] == "ip saddr 10.1.30.0/24 counter accept"


async def test_nft_apply_is_one_transaction(nft_backend):
    plan = _plan(
        InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1])
    )
    with nft.capture() as rec:
        await fw.apply(plan, ["iot", "trusted"], None)
    assert len(rec.scripts) == 1
    script = rec.scripts[0]
    v4, v6 = sets.set_names(P1)
    assert (
        f"add set inet gadnet {v4}" in script and f"add set inet gadnet {v6}" in script
    )
    for chain in (fw.DEVICE_CHAIN, "GADNET_INET_Z_IOT", "GADNET_INET_Z_TRUSTED"):
        assert f"flush chain inet gadnet {chain}" in script


def test_shared_domain_names_every_profile_set_once():
    a = _profile(P1, domains=["shared.com", "a.com"])
    b = _profile(P2, name="B", domains=["shared.com"])
    text = sets.render_dnsmasq_conf([a, b])
    va, _ = sets.set_names(P1)
    vb, _ = sets.set_names(P2)
    shared = [ln for ln in text.splitlines() if "shared.com" in ln]
    assert len(shared) == 1 and va in shared[0] and vb in shared[0]
    assert text.count("a.com/") == 1


def test_dnsmasq_line_is_nftset_under_nft(nft_backend):
    text = sets.render_dnsmasq_conf([_profile()])
    assert "nftset=/update.vendor.com/4#inet#gadnet#G_IAP_V4_" in text


class _MemDb:
    def __init__(self):
        self.rows: dict[str, object] = {}

    async def get(self, key, *a, **kw):
        return self.rows.get(key)

    async def set(self, key, value, *a, **kw):
        self.rows[key] = value
        return True

    async def delete(self, key, *a, **kw):
        self.rows.pop(key, None)
        return True


async def test_learning_records_only_learning_targets():
    zone = SimpleNamespace(
        subnet="10.1.30.0/24", flat_mode_ip_start=None, flat_mode_ip_end=None
    )
    rule = InternetRule(scope="zone", target="iot", mode="block_all", learn=True)
    other = InternetRule(scope="zone", target="trusted", mode="block_all")
    learning = InternetLearning()
    learning._maintained_at = time.monotonic()
    with patch(
        "api.network.infrastructure.lease_lookup.resolve_ips_for_mac",
        AsyncMock(return_value=[]),
    ):
        await learning.refresh_targets([rule, other], {"iot": zone, "trusted": zone})
    learning.observe_query("10.1.30.7", "cloud.vendor.com")
    learning.observe_query("192.168.1.5", "news.example")
    line = (
        "kernel: INET_DENY_iot:IN=br-iot OUT=eth0 MAC=aa:bb SRC=10.1.30.7 "
        "DST=198.51.100.9 LEN=60 PROTO=TCP SPT=40000 DPT=8883"
    )
    assert learning.observe_refusal(line)
    db = _MemDb()
    with patch("api.core.database.db", db):
        await learning.flush()
    from api.network.internet_access.learning import domains_key, refused_key

    assert list(db.rows[domains_key(rule.rule_id)]) == ["cloud.vendor.com"]
    assert list(db.rows[refused_key(rule.rule_id)]) == ["198.51.100.9:8883/tcp"]


def test_learning_ignores_other_lines():
    learning = InternetLearning()
    assert not learning.observe_refusal("kernel: THREAT_IP: SRC=1.2.3.4 DST=5.6.7.8")


async def test_reconcile_is_a_noop_in_stage1(monkeypatch):
    async def _no_admin():
        return False

    monkeypatch.setattr(service, "_last_plan", None)
    with (
        patch("api.core.admin_state.is_admin_configured", _no_admin),
        patch.object(service, "db", _MemDb()),
        nft.capture() as rec,
    ):
        assert await service.reconcile(force=True) is None
    assert rec.scripts == []


async def test_reconcile_renders_and_refreshes_vlan_accepts_once(
    nft_backend, monkeypatch
):
    db = _MemDb()
    rule = InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1])
    db.rows[service.POLICY_KEY] = _policy(rule).model_dump(mode="json")
    zones = {"iot": SimpleNamespace(zone_id="iot", subnet="10.1.30.0/24")}

    async def _admin():
        return True

    refresh = AsyncMock()
    monkeypatch.setattr(service, "_vlan_any", None)
    monkeypatch.setattr(service, "_last_plan", None)
    with (
        patch("api.core.admin_state.is_admin_configured", _admin),
        patch.object(service, "db", db),
        patch.object(service, "_zones", AsyncMock(return_value=zones)),
        patch.object(service, "_refresh_vlan_wan_accepts", refresh),
        patch.object(sets, "sync_dnsmasq", AsyncMock(return_value=False)),
        patch.object(sets, "warm_seed", AsyncMock(return_value=0)),
        patch(
            "api.network.internet_access.learning.InternetLearning.refresh_targets",
            AsyncMock(),
        ),
        nft.capture() as rec,
    ):
        digest = await service.reconcile(force=True)
        written = len(rec.scripts)
        again = await service.reconcile()
    assert digest and again == digest
    assert written == 1
    assert len(rec.scripts) == written
    assert service.any_rule_rendered()
    refresh.assert_awaited_once()
    assert db.rows[service.STATE_KEY]["active_rules"] == [rule.rule_id]


async def test_dns_lists_are_merged_into_the_profile():
    prof = _profile(dns_lists=["list-1"], domains=["own.example"])
    policy = InternetPolicy(profiles=[prof])
    fake = SimpleNamespace(
        _initialized=True,
        get_custom_list=AsyncMock(
            return_value=SimpleNamespace(
                domains=["a.example", "own.example"], entry_type="domain"
            )
        ),
    )
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake):
        resolved = await service.resolve_dns_lists(policy)
    assert resolved.profiles[0].domains == ["own.example", "a.example"]
    assert policy.profiles[0].domains == ["own.example"]


async def test_profile_in_use_is_not_deleted():
    db = _MemDb()
    rule = InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1])
    db.rows[service.POLICY_KEY] = _policy(rule).model_dump(mode="json")
    with patch.object(service, "db", db):
        assert await service.delete_profile(P1, "admin") == [rule.rule_id]
        assert await service.delete_profile(P2, "admin") is None


def test_tightened_targets():
    allow = InternetRule(scope="zone", target="iot", mode="allow_all")
    only = InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1])
    block = InternetRule(scope="device", target=MAC, mode="block_all")
    none = _plan()
    assert service.tightened(none, _plan(only, block)) == [
        ("zone", "iot"),
        ("device", MAC),
    ]
    assert service.tightened(_plan(only), _plan(allow)) == []
    assert service.tightened(_plan(only), _plan(only)) == []
    wider = _profile(domains=["update.vendor.com", "cdn.vendor.com"])
    assert service.tightened(_plan(only), _plan(only, profiles=[wider])) == [
        ("zone", "iot")
    ]


def test_public_destinations_from_conntrack_listing():
    from api.network.internet_access.flows import public_destinations

    listing = (
        "tcp      6 431999 ESTABLISHED src=10.1.30.7 dst=93.184.216.34 sport=40000 "
        "dport=443 src=93.184.216.34 dst=198.51.100.2 sport=443 dport=40000\n"
        "udp      17 29 src=10.1.30.7 dst=10.1.30.1 sport=5353 dport=53\n"
    )
    assert public_destinations(listing) == ["93.184.216.34"]


async def test_cut_internet_flows_deletes_each_public_pair():
    from api.network.internet_access import flows

    listing = "tcp 6 10 ESTABLISHED src=10.1.30.7 dst=93.184.216.34 sport=1 dport=443"
    calls = []

    async def _run(cmd, timeout):
        calls.append(cmd)
        return (0, listing.encode() if "-L" in cmd else b"", b"")

    with patch.object(flows, "run_command_with_timeout", _run):
        assert await flows.cut_internet_flows(["10.1.30.7", "not-an-ip"]) == 1
    assert calls[-1][-4:] == ["-s", "10.1.30.7", "-d", "93.184.216.34"]
