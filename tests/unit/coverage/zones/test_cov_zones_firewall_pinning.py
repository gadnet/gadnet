from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_zones_helpers import FakeCmd, ScanDb, make_zone

from api.core.database_keys import DatabaseKeys
from api.network.zones.services import firewall_service as fs_mod

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"


def _config(**net_overrides):
    net = {
        "DHCP_LEASE_FILES": [
            "/var/lib/misc/dnsmasq.leases",
            "/run/gadnet-setup.leases",
        ],
        "SETUP_LAN_DHCP_START": "192.168.1.11",
        "SETUP_LAN_DHCP_END": "192.168.1.199",
        "LEASE_ALLOWLIST_ENFORCED": True,
        "LEASE_ALLOWLIST_DNS_ENFORCED": True,
        "ROUTER_SUBNET": "192.168.1.0/24",
        "ROUTER_IP": "192.168.1.1",
        "FLAT_ADMIN_IP_START": "192.168.1.2",
        "FLAT_ADMIN_IP_END": "192.168.1.10",
        "GADNET_PORT": 8443,
        "IPV6_ENABLED": True,
        "VLAN_PINNING_ENABLED": True,
        "ADMIN_BRIDGE_MAC_ALLOWLIST": True,
        "ADMIN_BRIDGE": "br-admin",
        "ARP_PINNING_ENABLED": True,
        "ROUTER_INTERFACE": "br-lan",
        "WAN_INTERFACE": "eth0",
    }
    for zone, octet in (("ADMIN", 5), ("TRUSTED", 20), ("GUEST", 25), ("IOT", 30)):
        net[f"{zone}_BRIDGE"] = f"br-{zone.lower()}"
        net[f"{zone}_SUBNET"] = f"192.168.{octet}.0/24"
        net[f"{zone}_GATEWAY"] = f"192.168.{octet}.1"
    net["ISOLATION_BRIDGE"] = "bad bridge name"
    net["ISOLATION_SUBNET"] = "192.168.10.0/24"
    net["ISOLATION_GATEWAY"] = "192.168.10.1"
    net.update(net_overrides)
    return SimpleNamespace(
        network=SimpleNamespace(**net),
        dns=SimpleNamespace(
            UNBOUND_FRONT_PORT=5335,
            DOQ_SERVER_PORT=853,
            DOH_ENABLED=True,
            DOH_SERVER_PORT=443,
        ),
        monitoring=SimpleNamespace(
            PORTSCAN_DETECTION_ENABLED=True,
            PORTSCAN_WINDOW_SECONDS=60,
            PORTSCAN_LOG_RATE_PER_MIN=6,
        ),
    )


@pytest.fixture
def env(monkeypatch):
    cmd = FakeCmd()
    db = ScanDb()
    cfg = _config()
    monkeypatch.setattr(fs_mod, "_execute_validated_command", cmd)

    monkeypatch.setattr(fs_mod, "get_config", lambda: cfg)
    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    leases = [SimpleNamespace(mac=MAC_A, ip="192.168.1.20")]
    monkeypatch.setattr(
        "api.network.infrastructure.lease_lookup.read_lease_file",
        AsyncMock(return_value=leases),
    )
    monkeypatch.setattr(
        "api.core.db_utils.cert_macs.newest_mac_per_cert",
        AsyncMock(return_value={"CERT1": (MAC_B, "2026")}),
    )
    arp_sync = AsyncMock(return_value="ok")
    monkeypatch.setattr(
        "api.infrastructure.system.privileged.priv_arp_pin_sync_async", arp_sync
    )
    zones = {
        "trusted": make_zone("trusted", subnet_v6="fd00:20::/64"),
        "guest": make_zone("guest", subnet_v6="not-v6"),
        "iot": make_zone("iot"),
    }
    svc = fs_mod.FirewallService(zones)
    restored: list[tuple[str, str, list]] = []

    async def restore(family, table, chain, rules):
        restored.append((family, chain, rules))

    svc._apply_chain_rules_via_restore = restore
    return SimpleNamespace(
        svc=svc, cmd=cmd, db=db, cfg=cfg, restored=restored, arp_sync=arp_sync
    )


@pytest.mark.parametrize(
    ("admin", "topology", "vlan_pinning", "expected"),
    [
        (False, {"mode": "flat"}, True, "stage-1 noop"),
        (True, None, True, "topology unknown noop"),
        (True, {"mode": "vlan"}, False, "vlan pinning disabled"),
    ],
)
async def test_reconcile_noops(
    env, monkeypatch, admin, topology, vlan_pinning, expected
):
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=admin)
    )
    if topology:
        env.db.store["system:network_topology"] = topology
    env.cfg.network.VLAN_PINNING_ENABLED = vlan_pinning
    assert await env.svc.reconcile_mac_ip_pinning() == (True, expected)


async def test_dhcp_lease_pinning_switches_to_full_rebuild_after_setup(
    env, monkeypatch
):
    env.db.store["system:network_topology"] = {"mode": "flat"}
    admin = AsyncMock(return_value=False)
    monkeypatch.setattr("api.core.admin_state.is_admin_configured", admin)

    full = AsyncMock(return_value=(True, "1 lease pin(s)"))
    env.svc._write_pinning_rules = full
    ip = "192.168.1.20"
    lease = (MAC_A, ip, "trusted")
    env.db.store[DatabaseKeys.dhcp_lease_key(MAC_A)] = {"ip_address": ip}
    env.db.store[f"dhcp_lease_by_ip:{ip}"] = {"mac_address": MAC_A}
    env.svc._collect_lease_pins = AsyncMock(
        return_value={"192.168.1.20": (MAC_A, "trusted")}
    )

    result = await env.svc.reconcile_mac_ip_pinning(dhcp_lease=lease)
    assert result == (True, "stage-1 noop")
    full.assert_not_awaited()
    env.svc._collect_lease_pins.assert_not_awaited()

    admin.return_value = True
    assert await env.svc.reconcile_mac_ip_pinning(dhcp_lease=lease) == (
        True,
        "1 lease pin(s)",
    )
    env.svc._collect_lease_pins.assert_awaited_once_with([lease])
    full.assert_awaited_once()


@pytest.mark.parametrize("mode", ["flat", "vlan"])
@pytest.mark.parametrize("changed_index", ["forward", "reverse", "read_error"])
async def test_dhcp_pin_is_checked_after_collecting_lease_files(
    env, mode, changed_index
):
    ip = "192.168.1.20"
    forward = DatabaseKeys.dhcp_lease_key(MAC_A)
    reverse = f"dhcp_lease_by_ip:{ip}"
    lease = (MAC_A, ip, "trusted")
    env.db.store["system:network_topology"] = {"mode": mode}
    env.db.store[forward] = {"ip_address": ip}
    env.db.store[reverse] = {"mac_address": MAC_A}
    full = AsyncMock()
    env.svc._write_pinning_rules = full

    async def collect(candidates):
        assert candidates == [lease]
        if changed_index == "forward":
            env.db.store[forward] = {"ip_address": "192.168.1.21"}
        elif changed_index == "reverse":
            env.db.store[reverse] = {"mac_address": MAC_B}
        else:
            env.db.mget_primary = AsyncMock(
                side_effect=ConnectionError("Redis unavailable")
            )
        return {ip: (MAC_A, "trusted")}

    env.svc._collect_lease_pins = collect
    ok, detail = await env.svc.reconcile_mac_ip_pinning(dhcp_lease=lease)
    if changed_index == "read_error":
        assert not ok
        assert "Redis unavailable" in detail
    else:
        assert (ok, detail) == (True, "DHCP lease no longer current")
    full.assert_not_awaited()


async def test_cancelled_pin_reconcile_holds_lock_through_arp(env, monkeypatch):

    env.db.store["system:network_topology"] = {"mode": "flat"}
    old = {"192.168.1.20": (MAC_A, "trusted")}
    new = {"192.168.1.20": (MAC_B, "trusted")}
    leases = AsyncMock(side_effect=[old, new])
    ip_write = AsyncMock(return_value=(True, ""))
    env.svc._collect_lease_pins = leases
    env.svc._nft_reconcile_pinning = ip_write
    arp_started = asyncio.Event()
    release_arp = asyncio.Event()
    second_entered = asyncio.Event()
    committed = []

    async def write_arp(pins):
        if pins == old:
            arp_started.set()
            await release_arp.wait()
        committed.append(pins)

    async def second_reconcile():
        second_entered.set()
        return await env.svc.reconcile_mac_ip_pinning()

    env.svc._rebuild_arp_pin_chain = write_arp
    first = asyncio.create_task(env.svc.reconcile_mac_ip_pinning())
    await asyncio.wait_for(arp_started.wait(), timeout=2)
    second = asyncio.create_task(second_reconcile())
    try:
        await asyncio.wait_for(second_entered.wait(), timeout=2)
        for _ in range(2):
            first.cancel()
            await asyncio.sleep(0)
            assert not first.done()
            leases.assert_awaited_once()
        assert committed == []
    finally:
        release_arp.set()
        first_result, second_result = await asyncio.gather(
            first, second, return_exceptions=True
        )

    assert isinstance(first_result, asyncio.CancelledError)
    assert second_result == (True, "1 lease pin(s)")
    assert committed == [old, new]


async def test_lease_ips_by_mac(env):
    device_key = DatabaseKeys.device_info_key(MAC_B)
    env.db.store[device_key] = {"zone": "guest"}
    env.db.get = AsyncMock(wraps=env.db.get)
    extra = [
        (MAC_B.upper(), "192.168.1.40", None),
        (MAC_A, "192.168.1.40", "trusted"),
        (MAC_B, "192.168.1.42", None),
    ]

    leases = await env.svc.lease_ips_by_mac(extra)

    assert leases == {MAC_B: "192.168.1.40", MAC_A: "192.168.1.20"}
    assert not any(
        call.args[0].startswith("device_info:") for call in env.db.get.await_args_list
    )

    pins = await env.svc._collect_lease_pins(extra)

    assert pins == {
        "192.168.1.40": (MAC_B, "guest"),
        "192.168.1.42": (MAC_B, "guest"),
        "192.168.1.20": (MAC_A, "isolation"),
    }
    assert sum(call.args[0] == device_key for call in env.db.get.await_args_list) == 1


@pytest.mark.parametrize("new_owner", [None, MAC_A, MAC_B])
async def test_released_file_lease_requires_current_dhcp_indexes(env, new_owner):
    ip = "192.168.1.20"
    released = "00000000-0000-0000-0000-000000000001:100.00"
    newer = "00000000-0000-0000-0000-000000000001:100.01"
    env.db.store[f"dhcp_lease_released:{MAC_A}:{ip}"] = {"event_stamp": released}
    forward = DatabaseKeys.dhcp_lease_key(MAC_A)
    env.db.store[forward] = {"ip_address": ip, "event_stamp": newer}
    if new_owner is not None:
        env.db.store[f"dhcp_lease_by_ip:{ip}"] = {
            "mac_address": new_owner,
            "event_stamp": newer,
        }
        env.db.store[DatabaseKeys.dhcp_lease_key(new_owner)] = {
            "ip_address": ip,
            "event_stamp": newer,
        }

    extra = [(MAC_A, ip, "trusted")]
    if new_owner == MAC_B:
        extra.append((MAC_B, ip, "guest"))
    assert await env.svc.lease_ips_by_mac(extra) == (
        {new_owner: ip} if new_owner else {}
    )


async def test_release_marker_preserves_independent_admin_grant(env):
    ip = "192.168.1.20"
    env.db.store[f"dhcp_lease_released:{MAC_A}:{ip}"] = {
        "event_stamp": "00000000-0000-0000-0000-000000000001:100.00"
    }
    env.db.store[f"cross_bridge_admin:{ip}"] = {
        "mac_address": MAC_A,
        "ip_address": ip,
    }

    assert await env.svc._collect_lease_pins([(MAC_A, ip, "trusted")]) == {
        ip: (MAC_A, "admin"),
    }


@pytest.mark.parametrize("redis_lost_marker", [False, True])
async def test_saved_release_marker_blocks_pin_after_redis_rollback(
    env, redis_lost_marker
):
    ip = "192.168.1.20"
    previous = "00000000-0000-0000-0000-000000000001:99.98"
    stale = "00000000-0000-0000-0000-000000000001:99.99"
    released = "00000000-0000-0000-0000-000000000001:100.00"
    key = f"dhcp_lease_released:{MAC_A}:{ip}"
    env.db.store[DatabaseKeys.dhcp_lease_key(MAC_A)] = {
        "ip_address": ip,
        "event_stamp": stale,
    }
    env.db.store[f"dhcp_lease_by_ip:{ip}"] = {
        "mac_address": MAC_A,
        "event_stamp": stale,
    }
    if not redis_lost_marker:
        env.db.store[key] = {"event_stamp": previous}
    env.db.mget_durable_copies = AsyncMock(
        return_value=([env.db.store.get(key)], [{"event_stamp": released}])
    )

    assert await env.svc.lease_ips_by_mac() == {}
    env.db.mget_durable_copies.assert_awaited_once_with([key])


async def test_lease_mirror_reads_large_scan_pages_in_bounded_batches(env):
    keys = []
    for index in range(501):
        mac = f"02:bb:cc:dd:{index // 256:02x}:{index % 256:02x}"
        key = DatabaseKeys.dhcp_lease_key(mac)
        keys.append(key)
        env.db.store[key] = {"ip_address": f"10.10.{index // 250}.{index % 250 + 1}"}
    original_scan = env.db.scan

    async def scan(cursor, match, count):
        if match == "dhcp_lease:*":
            return (7, []) if cursor == 0 else (0, keys)
        return await original_scan(cursor, match=match, count=count)

    env.db.scan = AsyncMock(side_effect=scan)
    env.db.mget = AsyncMock(wraps=env.db.mget)
    env.db.mget_primary = AsyncMock(wraps=env.db.mget_primary)
    env.db.get = AsyncMock(wraps=env.db.get)

    pins = await env.svc._collect_lease_pins([(MAC_A, "192.168.1.21", None)])

    assert len(pins) == 503
    assert pins["10.10.2.1"] == ("02:bb:cc:dd:01:f4", "isolation")
    assert [len(call.args[0]) for call in env.db.mget.await_args_list] == [
        100,
        100,
        100,
        100,
        100,
        1,
    ]
    assert (
        sum(
            call.args[0] == DatabaseKeys.device_info_key(MAC_A)
            for call in env.db.get.await_args_list
        )
        == 1
    )
    assert not any(call.args[0] in keys for call in env.db.get.await_args_list)
    assert [len(call.args[0]) for call in env.db.mget_primary.await_args_list] == [
        *([50] * 10),
        3,
    ]


async def test_setup_pool_pins_require_a_valid_authoritative_pair(env):
    env.db.store[DatabaseKeys.dhcp_lease_key(MAC_B)] = {"ip_address": "192.168.1.40"}

    pins = await env.svc._collect_lease_pins([("invalid-mac", "192.168.1.40", None)])

    assert pins == {"192.168.1.20": (MAC_A, "isolation")}


async def test_vlan_reconcile_keeps_admin_and_lease_input_jumps_in_order(env):
    env.db.store["system:network_topology"] = {"mode": "vlan"}
    env.cmd.on(
        "iptables",
        "-S",
        "INPUT",
        out=(
            "-P INPUT DROP\n"
            "-A INPUT -i br-admin -j ADMIN_BRIDGE_MACS_INPUT\n"
            "-A INPUT -j MAC_IP_PINNING_INPUT\n"
            "-A INPUT -p tcp --dport 8443 -j ACCEPT\n"
        ),
    )

    for _ in range(2):
        ok, detail = await env.svc.reconcile_mac_ip_pinning()
        assert ok, detail

    assert not env.cmd.find("iptables", "-D", "INPUT")
    assert not env.cmd.find("iptables", "-I", "INPUT")


async def test_cert_binding_pins_error_and_empty(env, monkeypatch):
    monkeypatch.setattr(
        "api.core.db_utils.cert_macs.newest_mac_per_cert", AsyncMock(return_value={})
    )
    assert await env.svc._cert_binding_pins(env.db) == []
    monkeypatch.setattr(
        "api.core.db_utils.cert_macs.newest_mac_per_cert",
        AsyncMock(side_effect=RuntimeError("x")),
    )
    assert await env.svc._cert_binding_pins(env.db) == []
