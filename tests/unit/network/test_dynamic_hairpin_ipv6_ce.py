import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network import dynamic_hairpin as hp
from api.network import ipv6_ce as ce
from api.network.zones.models import NetworkTopology


def flow(src="192.168.20.10", mapped=45000, remote="198.51.100.2", proto="udp"):
    return f"ipv4 2 {proto} 17 90 src={src} dst={remote} sport=12000 dport=443 src={remote} dst=203.0.113.9 sport=443 dport={mapped} [ASSURED] mark=0 use=1"


def parse(raw, **kw):
    return hp.mappings_from_dump(raw, ["192.168.20.0/24"], {"203.0.113.9"}, **kw)


def test_mapping_selection_is_wan_bound_and_unambiguous():
    item = parse(flow(), limit=10)
    assert item == [hp.Mapping("udp", "192.168.20.10", 12000, "203.0.113.9", 45000)]
    assert parse(flow() + "\n" + flow(remote="198.51.100.3"), limit=10) == item
    assert parse(flow() + "\n" + flow(src="192.168.20.11"), limit=10) == []
    assert parse(flow(src="198.51.100.1"), limit=10) == []
    assert parse(flow().replace("203.0.113.9", "203.0.113.10"), limit=10) == []
    assert (
        parse(
            flow().replace("src=198.51.100.2 dst=", "src=192.168.20.12 dst="), limit=10
        )
        == []
    )


@pytest.mark.parametrize(
    "raw",
    [
        "garbage",
        "ipv6 10 udp 17",
        flow(mapped=0),
        flow(mapped=65536),
        flow(proto="icmp"),
        flow().replace("sport=12000", "sport=xyz"),
    ],
)
def test_invalid_flows_are_never_reflected(raw):
    assert parse(raw, limit=10) == []


def test_snapshot_limit_does_not_publish_a_partial_table():
    with pytest.raises(ValueError):
        parse(flow() + "\n" + flow(), limit=1)


def test_flat_hairpin_uses_actual_client_ranges():
    zone = SimpleNamespace(
        subnet="10.20.0.0/24",
        flat_mode_ip_start="192.168.1.32",
        flat_mode_ip_end="192.168.1.63",
    )
    manager = SimpleNamespace(
        _topology=NetworkTopology.FLAT_NETWORK, zones={"trusted": zone}
    )
    assert hp.lan_scopes(manager) == ["192.168.1.32/27"]


def test_static_hairpin_uses_configured_non24_subnet(monkeypatch):
    from api.core import config
    from api.network.nat_manager import NATManager

    monkeypatch.setattr(
        "api.network.zones.zone_manager",
        SimpleNamespace(
            _topology=NetworkTopology.VLAN_MANAGED,
            zones={"lab": SimpleNamespace(subnet="10.42.0.0/20")},
        ),
    )
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(ROUTER_SUBNET="192.168.1.0/24")
        ),
    )
    manager = NATManager()
    assert manager._get_internal_subnet_for_ip("10.42.3.4") == "10.42.0.0/20"
    assert manager._get_internal_subnet_for_ip("172.20.1.1") == "172.20.1.1/32"


async def test_mapping_read_failure_withdraws_previous_snapshot(monkeypatch):
    import socket

    manager = hp.DynamicHairpin()
    zone = SimpleNamespace(subnet="192.168.20.0/24")
    monkeypatch.setattr(
        "api.network.zones.zone_manager",
        SimpleNamespace(
            _topology=NetworkTopology.VLAN_MANAGED, zones={"trusted": zone}
        ),
    )
    monkeypatch.setattr(
        "psutil.net_if_addrs",
        lambda: {
            "eth0": [SimpleNamespace(family=socket.AF_INET, address="203.0.113.9")]
        },
    )
    monkeypatch.setattr(
        hp,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                WAN_INTERFACE="eth0", CONNTRACK_BIN="/usr/sbin/conntrack"
            )
        ),
    )
    reader = AsyncMock(side_effect=[(0, flow().encode(), b""), (2, b"", b"failed")])
    monkeypatch.setattr(hp, "run_command_with_timeout", reader)
    manager.replace = AsyncMock()
    await manager.poll_once()
    assert reader.await_args.args[0][-5:] == ["-L", "-f", "ipv4", "-o", "extended"]
    assert len(manager.replace.await_args.args[0]) == 1
    await manager.poll_once()
    manager.replace.assert_awaited_with([], [])


async def test_broker_event_storm_is_coalesced(monkeypatch):
    import asyncio

    from api.core import config

    monkeypatch.setattr(config, "IS_WINDOWS", False)
    monkeypatch.setattr(config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(hp, "_task", None)
    manager = SimpleNamespace(
        poll_once=AsyncMock(return_value=True),
        replace=AsyncMock(),
        _broker_generation=1,
    )
    monkeypatch.setattr(hp, "dynamic_hairpin", manager)
    monkeypatch.setattr(hp, "_get_system_value", lambda key, default, *args: default)
    monkeypatch.setattr(hp, "time", SimpleNamespace(monotonic=lambda: 0.0))
    changed = AsyncMock()
    monkeypatch.setattr(hp, "wait_for_change", changed)
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)
        raise asyncio.CancelledError

    monkeypatch.setattr(hp.asyncio, "sleep", sleep)
    await hp.start()
    try:
        with pytest.raises(asyncio.CancelledError):
            await hp._task
    finally:
        await hp.stop()
    assert sleeps == [1.0]
    changed.assert_awaited_once_with(1, 1.0)


async def test_failed_reads_back_off_and_recovery_restores_polling(monkeypatch):
    import asyncio

    from api.core import config

    monkeypatch.setattr(config, "IS_WINDOWS", False)
    monkeypatch.setattr(config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(hp, "_task", None)
    manager = SimpleNamespace(
        poll_once=AsyncMock(side_effect=[False, False, True]),
        replace=AsyncMock(),
        _broker_generation=None,
    )
    monkeypatch.setattr(hp, "dynamic_hairpin", manager)
    monkeypatch.setattr(hp, "_get_system_value", lambda key, default, *args: default)
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 3:
            raise asyncio.CancelledError

    monkeypatch.setattr(hp.asyncio, "sleep", sleep)
    await hp.start()
    try:
        with pytest.raises(asyncio.CancelledError):
            await hp._task
    finally:
        await hp.stop()
    assert sleeps == [2, 4, 1]


def test_reflection_preserves_mapped_port_and_does_not_add_forward_accept():
    pre, post, npre, npost = hp.rules_for(parse(flow(), limit=10), ["192.168.20.0/24"])
    assert "192.168.20.10:12000" in pre[0]
    assert "203.0.113.9:45000" in post[0]
    assert "--ctstate" in post[0] and "DNAT" in post[0]
    assert "ct status dnat" in npost[0]
    assert "203.0.113.9:45000" in npost[0]
    assert not any("accept" in rule for rule in npre + npost)


async def test_nft_snapshot_and_withdrawal_are_atomic(monkeypatch):

    apply = AsyncMock()
    monkeypatch.setattr(hp.nft, "apply", apply)
    manager = hp.DynamicHairpin()
    await manager.replace(parse(flow(), limit=10), ["192.168.20.0/24"])
    assert apply.await_count == 1
    await manager.replace([], [])
    assert apply.await_count == 2


def test_slot_assignments_survive_deletion_and_insertion():
    first = ce.stable_slots(["admin", "trusted"], {})
    second = ce.stable_slots(["guest", "trusted"], first)
    assert first["trusted"] == second["trusted"]
    assert second["guest"] != first["admin"]
    with pytest.raises(ValueError):
        ce.stable_slots(["x"], {"a": 0, "b": 0})


@pytest.fixture
def helper():
    path = (
        Path(__file__).resolve().parents[3] / "router/scripts/network/ipv6-ce-helper.py"
    )
    spec = importlib.util.spec_from_file_location("ce_helper", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ce_configuration_is_ipv6_only_with_stable_pd_and_duid(helper):
    text = helper.configuration(
        {"wan": "ppp0", "zones": {"br-admin": 0, "br-guest": 3}},
        "ppp0",
        "00:04" + ":01" * 16,
    )
    assert "noipv4\n" in text and "noipv6rs\n" in text
    assert "ia_na 1" in text and "ia_pd 1 br-admin/0/64/1 br-guest/3/64/1" in text
    assert "script /bin/true" in text
    assert "noauthrequired" not in text


@pytest.mark.parametrize(
    "payload",
    [
        {"wan": "eth1", "zones": {"br-admin": 0}},
        {"wan": "eth0\nscript /tmp/x", "zones": {"br-admin": 0}},
        {"wan": "eth0", "zones": {"br-a\nscript": 0}},
        {"wan": "eth0", "zones": {"eth1": 0}},
        {"wan": "eth0", "zones": {"br-a": 0, "br-b": 0}},
        {"wan": "eth0", "zones": {"br-a": True}},
    ],
)
def test_privileged_ce_configuration_refuses_untrusted_directives(helper, payload):
    with pytest.raises(ValueError):
        helper.configuration(payload, "eth0", "00:04" + ":01" * 16)


async def test_ce_reconciles_prefix_change_expiry_and_default_route(monkeypatch):
    monkeypatch.setattr(ce, "_apply_guard", AsyncMock())
    monkeypatch.setattr(ce, "_sync_consumers", AsyncMock())
    monkeypatch.setattr(ce, "_policy_ready", False)
    monkeypatch.setattr(ce, "_active", False)
    monkeypatch.setattr(ce, "_disabled_cleaned", False)
    zone = SimpleNamespace(zone_id="admin", bridge_name="br-admin", subnet_v6=None)

    async def update(zid, values):
        zone.subnet_v6 = values["subnet_v6"]
        return True

    manager = SimpleNamespace(
        zones={"admin": zone},
        _topology=NetworkTopology.VLAN_MANAGED,
        update_zone=AsyncMock(side_effect=update),
    )
    monkeypatch.setattr("api.network.zones.zone_manager", manager)
    monkeypatch.setattr(
        ce,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                IPV6_ENABLED=True, IPV6_MODE="routed-pd", WAN_INTERFACE="eth0"
            )
        ),
    )
    monkeypatch.setattr(ce.db, "get", AsyncMock(return_value=None))
    monkeypatch.setattr(ce.db, "set", AsyncMock())
    monkeypatch.setattr(ce, "prefixes", {})
    monkeypatch.setattr(ce, "default_route", False)
    runner = AsyncMock(
        side_effect=[
            json.dumps(
                {"prefixes": {"br-admin": "2001:4860:1::/64"}, "default_route": True}
            ).encode(),
            b'{"prefixes":{},"default_route":false}',
        ]
    )
    monkeypatch.setattr(ce, "_run_async", runner)
    await ce.reconcile()
    assert zone.subnet_v6 == "2001:4860:1::/64" and ce.default_route
    await ce.reconcile()
    assert zone.subnet_v6 is None and not ce.prefixes and not ce.default_route


async def test_flat_ce_shares_one_delegation_and_retains_mac_policies(monkeypatch):
    admin = SimpleNamespace(zone_id="admin", bridge_name="br-lan", subnet_v6=None)
    guest = SimpleNamespace(zone_id="guest", bridge_name="br-lan", subnet_v6=None)

    async def update(zid, updates):
        for key, value in updates.items():
            setattr(manager.zones[zid], key, value)
        return True

    manager = SimpleNamespace(
        _topology=NetworkTopology.FLAT_NETWORK,
        zones={"admin": admin, "guest": guest},
        get_zone_devices=AsyncMock(return_value=[]),
        _firewall_svc=SimpleNamespace(
            _collect_lease_pins=AsyncMock(
                return_value={
                    "192.168.1.2": ("aa:bb:cc:00:00:01", "admin"),
                    "192.168.1.3": ("aa:bb:cc:00:00:02", "guest"),
                }
            )
        ),
        update_zone=AsyncMock(side_effect=update),
    )
    monkeypatch.setattr("api.network.zones.zone_manager", manager)
    monkeypatch.setattr(
        ce,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                IPV6_ENABLED=True, IPV6_MODE="routed-pd", WAN_INTERFACE="eth0"
            )
        ),
    )
    monkeypatch.setattr(ce.db, "get", AsyncMock(return_value=None))
    monkeypatch.setattr(ce.db, "set", AsyncMock())
    monkeypatch.setattr(ce, "_apply_guard", AsyncMock())
    monkeypatch.setattr(ce, "_sync_consumers", AsyncMock())
    monkeypatch.setattr(ce, "_policy_ready", False)
    monkeypatch.setattr(ce, "flat_ra_owner", None)
    monkeypatch.setattr(ce, "prefixes", {})
    runner = AsyncMock(
        return_value=b'{"prefixes":{"br-lan":[{"prefix":"2001:4860:1::/64","valid":3600,"preferred":1800}]},"default_route":true}'
    )
    monkeypatch.setattr(ce, "_run_async", runner)
    await ce.reconcile()
    assert json.loads(runner.await_args.args[2])["zones"] == {"br-lan": 0}
    assert admin.subnet_v6 == guest.subnet_v6 == "2001:4860:1::/64"
    assert admin.ipv6_shared and guest.ipv6_shared
    assert admin.ipv6_macs == ["aa:bb:cc:00:00:01"]
    assert guest.ipv6_macs == ["aa:bb:cc:00:00:02"]
    assert ce.flat_ra_owner == "admin"
