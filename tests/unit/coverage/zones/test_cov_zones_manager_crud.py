from __future__ import annotations

import asyncio
import importlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_zones_helpers import make_assignment, make_zone
from _cov_zones_manager_fixture import fake_dns_filter, fake_switch, mgr  # noqa: F401

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones import manager as manager_mod
from api.network.zones.models import (
    NetworkTopology,
    ZoneBackup,
    ZoneStatus,
    ZoneUpdateRequest,
)


def _custom(zone_id="lab", **kw):
    defaults = {
        "vlan_id": 42,
        "subnet": "10.42.0.0/24",
        "dhcp_range_start": "10.42.0.100",
        "dhcp_range_end": "10.42.0.200",
        "bandwidth_limit_mbps": 10,
    }
    defaults.update(kw)
    return make_zone(zone_id, **defaults)


def _flat(zone_id, start, end, **kw):
    return make_zone(
        zone_id,
        subnet="192.168.1.0/24",
        bridge_name="br-lan",
        interface_name="br-lan",
        dhcp_range_start=start,
        dhcp_range_end=end,
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
        **kw,
    )


def test_zone_bridge_name_honours_config(mgr):
    assert manager_mod.zone_bridge_name("iot") == "br-iot"
    mgr.conf["IOT_BRIDGE"] = "br-things"
    assert manager_mod.zone_bridge_name("iot") == "br-things"


def test_unknown_inter_zone_targets():
    assert manager_mod.unknown_inter_zone_targets(
        {"trusted", "internet", "lab", "nope"}, {"lab"}
    ) == {"nope"}


def test_ensure_initialized_and_get_zone(mgr):
    mgr._initialized = False
    assert mgr.is_initialized is False
    with pytest.raises(NetworkError):
        mgr._ensure_initialized()
    with pytest.raises(ValidationError):
        mgr._get_zone_or_raise("missing")
    assert mgr.firewall_service is mgr._firewall_svc
    assert mgr.device_service is mgr._device_svc


def test_symmetry_rejects_self_reference_and_missing():
    zones = {
        "a": make_zone("a", inter_zone_access={"a": True, "b": False}),
        "b": make_zone("b", inter_zone_access={"a": False}),
    }
    with pytest.raises(ValidationError, match="itself"):
        manager_mod.ZoneManager._assert_inter_zone_symmetry(zones)
    zones["a"].inter_zone_access = {"ghost": True}
    with pytest.raises(ValidationError, match="incomplete"):
        manager_mod.ZoneManager._assert_inter_zone_symmetry(zones)


async def test_create_zone_vlan_full_path(mgr, monkeypatch):
    dns = fake_dns_filter()
    switch = fake_switch()
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", dns)
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr.zones["trusted"] = make_zone("trusted", vlan_id=10, inter_zone_access={})
    mgr._interface_svc.create_vlan_interface.side_effect = RuntimeError("no 8021q")

    zone = _custom()
    assert await mgr.create_zone(zone) is True

    assert zone.status == ZoneStatus.ACTIVE
    assert zone.subnet_v6 == "fd00:0:0:3::/64"
    assert zone.inter_zone_access == {"trusted": False}
    assert mgr.zones["trusted"].inter_zone_access == {"lab": False}
    mgr._interface_svc.create_bridge.assert_awaited_once_with(zone)
    mgr._dhcp_svc.configure_dhcp.assert_awaited_once_with(
        zone, flat_mode=False, skip_restart=False
    )
    mgr._qos_svc.configure_qos.assert_awaited_once_with(zone, flat_mode=False)
    mgr._firewall_svc.ensure_ra_guard.assert_awaited_once_with("br-lab")
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_any_await(
        mgr.zones["trusted"]
    )
    dns.initialize_zone.assert_awaited_once_with("lab")
    switch.on_zone_created.assert_awaited_once_with("lab", 42, "Lab")
    mgr._notify_zone_change.assert_awaited_once_with("created", "lab", "Lab")


async def test_create_zone_hooks_failures_are_tolerated(mgr, monkeypatch):
    dns = fake_dns_filter()
    dns.initialize_zone.side_effect = RuntimeError("dns")
    switch = fake_switch()
    switch.on_zone_created.side_effect = RuntimeError("switch")
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", dns)
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()

    def boom(_zone_id):
        raise RuntimeError("no ula")

    mgr.net.get_zone_ipv6_subnet = boom
    zone = _custom()
    assert await mgr.create_zone(zone) is True
    assert zone.subnet_v6 is None


async def test_create_zone_flat_requires_range(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    with pytest.raises(ValidationError, match="flat_mode_ip_start"):
        await mgr.create_zone(_custom())


async def test_create_zone_flat_mode(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    zone = _flat("lab", "192.168.1.200", "192.168.1.210", vlan_id=42)
    assert await mgr.create_zone(zone, skip_dnsmasq_restart=True) is True
    mgr._interface_svc.configure_flat_zone.assert_awaited_once_with(zone)
    mgr._interface_svc.create_bridge.assert_not_called()


async def test_create_zone_side_effect_failure_cleans_dhcp(mgr):
    mgr.zones["trusted"] = make_zone("trusted", vlan_id=10, inter_zone_access={})
    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = RuntimeError("ipt")
    mgr._dhcp_svc.remove_zone_dhcp.side_effect = RuntimeError("rm")
    zone = _custom()
    assert await mgr.create_zone(zone) is False
    assert zone.status == ZoneStatus.ERROR
    assert "lab" not in mgr.zones["trusted"].inter_zone_access
    mgr._dhcp_svc.remove_zone_dhcp.assert_awaited_once_with("lab")
    actions = [
        c.kwargs["action"]
        for c in manager_mod.security_logger.log_admin_action.await_args_list
    ]
    assert actions == ["zone_creation_failed"]


async def test_create_zone_validation_reverts_matrix(mgr):
    mgr.zones["trusted"] = make_zone("trusted", vlan_id=10, inter_zone_access={})
    zone = _custom(inter_zone_access={"lab": True})
    with pytest.raises(ValidationError):
        await mgr.create_zone(zone)
    assert "lab" not in mgr.zones["trusted"].inter_zone_access


async def test_create_zone_persistence_failure_removes_partial_record_and_rules(mgr):
    zone = _custom()
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr._interface_svc.check_interface_exists.return_value = False
    key = f"network_zone:{zone.zone_id}"

    async def fail_publication(candidate):
        assert candidate.zone_id not in mgr.zones
        await mgr.fake_db.set(key, candidate.model_dump())
        await mgr.fake_db.sadd("index:network_zone", key)
        raise OSError("publication failed")

    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = fail_publication
    assert await mgr.create_zone(zone) is False
    assert zone.zone_id not in mgr.zones
    assert await mgr.fake_db.get(key) is None
    assert key not in await mgr.fake_db.smembers("index:network_zone")
    mgr._persistence_svc.delete_zone_config.assert_awaited_once_with(zone.zone_id)
    mgr._firewall_svc.remove_zone_firewall_rules.assert_awaited_once_with(zone)
    mgr._firewall_svc.remove_ipv6_firewall_rules.assert_awaited_once_with(zone)
    mgr._interface_svc.delete_interface.assert_awaited()


async def test_cancelled_zone_creation_cleans_resources_before_unlock(mgr):
    zone = _custom()
    installed = asyncio.Event()
    cleaning = asyncio.Event()
    release_cleanup = asyncio.Event()

    async def install(*args, **kwargs):
        installed.set()
        await asyncio.Event().wait()

    async def cleanup(*args, **kwargs):
        cleaning.set()
        await release_cleanup.wait()

    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = install
    mgr._firewall_svc.remove_zone_firewall_rules.side_effect = cleanup
    task = asyncio.create_task(mgr.create_zone(zone, skip_dnsmasq_restart=True))
    try:
        await asyncio.wait_for(installed.wait(), 2)
        task.cancel()
        await asyncio.wait_for(cleaning.wait(), 2)
        assert mgr._crud_lock.locked()
        release_cleanup.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
    finally:
        release_cleanup.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert zone.zone_id not in mgr.zones
    mgr._dhcp_svc.remove_zone_dhcp.assert_awaited_once_with(
        zone.zone_id, skip_restart=True
    )
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()


@pytest.mark.parametrize(
    ("zone_kwargs", "match"),
    [
        ({"zone_id": "averyverylongid"}, "longer than"),
        ({"vlan_id": 10}, "VLAN ID 10"),
        ({"subnet": "10.42.0.0/31"}, "too small"),
        ({"subnet": "nonsense"}, "Invalid subnet"),
        ({"dhcp_range_start": "10.43.0.1"}, "outside subnet"),
        (
            {"dhcp_range_start": "10.42.0.200", "dhcp_range_end": "10.42.0.100"},
            "Invalid DHCP range",
        ),
        ({"dhcp_range_start": "bogus"}, "Invalid DHCP range"),
        (
            {
                "dhcp_range_start": "10.20.0.150",
                "dhcp_range_end": "10.20.0.160",
                "subnet": "10.20.0.0/24",
            },
            "overlaps",
        ),
    ],
)
async def test_validate_zone_config_rejections(mgr, zone_kwargs, match):
    mgr.zones["trusted"] = make_zone("trusted", vlan_id=10)
    zone_kwargs = dict(zone_kwargs)
    zone_id = zone_kwargs.pop("zone_id", "lab")
    zone = _custom(zone_id, **zone_kwargs)
    with pytest.raises(ValidationError, match=match):
        await mgr._validate_zone_config(zone)


@pytest.mark.parametrize(
    ("start", "end", "match"),
    [
        ("192.168.2.5", "192.168.2.9", "outside subnet"),
        ("192.168.1.30", "192.168.1.20", "less than"),
        ("192.168.1.0", "192.168.1.5", "network address"),
        ("192.168.1.250", "192.168.1.255", "broadcast"),
        ("192.168.1.1", "192.168.1.5", "router IP"),
    ],
)
async def test_validate_flat_ranges(mgr, start, end, match):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    zone = _flat("lab", "192.168.1.200", "192.168.1.210")
    zone.flat_mode_ip_start = start
    zone.flat_mode_ip_end = end
    with pytest.raises(ValidationError, match=match):
        await mgr._validate_zone_config(zone)


async def test_validate_flat_range_invalid_and_missing(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    zone = _flat("lab", "192.168.1.200", "192.168.1.210")
    zone.flat_mode_ip_start = "bad"
    with pytest.raises(ValidationError, match="Invalid flat"):
        await mgr._validate_zone_config(zone)
    zone.flat_mode_ip_start = None
    await mgr._validate_zone_config(zone)
    assert zone.flat_mode_ip_start is None


async def test_flat_range_overlapping_dedicated_stage1_pool(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.net.SETUP_LAN_DHCP_START = "192.168.1.240"
    mgr.net.SETUP_LAN_DHCP_END = "192.168.1.249"
    for key in ("ISOLATION",):
        mgr.conf[f"FLAT_{key}_IP_END"] = "192.168.1.230"
    zone = _flat("lab", "192.168.1.235", "192.168.1.245")
    with pytest.raises(ValidationError, match="Stage-1"):
        await mgr._validate_zone_config(zone)


def test_stage1_pool_helpers(mgr):
    assert manager_mod.ZoneManager._stage1_pool_bounds() == (
        int(__import__("ipaddress").IPv4Address("192.168.1.11")),
        int(__import__("ipaddress").IPv4Address("192.168.1.199")),
    )
    mgr.net.SETUP_LAN_DHCP_START = "garbage"
    assert manager_mod.ZoneManager._stage1_pool_bounds() is None
    mgr.conf["FLAT_ADMIN_IP_START"] = "junk"
    assert manager_mod.ZoneManager._stage1_pool_is_dedicated((1, 2)) is True
    mgr.conf["ROUTER_IP"] = "not-an-ip"
    assert mgr._router_ip_address() is None


def test_check_ip_range_overlap_skips_incomplete(mgr):
    mgr.zones["a"] = make_zone("a", dhcp_range_start=None, dhcp_range_end=None)
    mgr.zones["b"] = make_zone("b", dhcp_range_start="x", dhcp_range_end="y")
    mgr._check_ip_range_overlap(make_zone("c"))
    mgr._check_ip_range_overlap(make_zone("c", dhcp_range_start="bad"))
    mgr._check_ip_range_overlap(make_zone("c", dhcp_range_start=None))
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.zones["d"] = _flat("d", "192.168.1.20", "192.168.1.30")
    with pytest.raises(ValidationError, match="'d'"):
        mgr._check_ip_range_overlap(_flat("c", "192.168.1.25", "192.168.1.40"))


async def test_delete_zone_with_migration(mgr, monkeypatch):
    dns = fake_dns_filter()
    switch = fake_switch()
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", dns)
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    lab = _custom(inter_zone_access={"trusted": False})
    mgr.zones["lab"] = lab
    mgr.zones["trusted"] = make_zone(
        "trusted", vlan_id=10, inter_zone_access={"lab": True}
    )
    devices = [make_assignment(zone_id="lab")]
    mgr._device_svc.get_zone_devices.return_value = devices
    mgr.fake_db.store["network_zone:lab"] = {}
    mgr.fake_db.store["zone_certificates:lab"] = ["x"]

    ok, message = await mgr.delete_zone("lab", target_zone_id="trusted")

    assert ok is True
    assert "migrated 1 devices" in message and "updated 1 zones" in message
    assert "lab" not in mgr.zones
    assert "network_zone:lab" not in mgr.fake_db.store
    assert "zone_certificates:lab" not in mgr.fake_db.store
    assert mgr.zones["trusted"].inter_zone_access == {}
    mgr._device_svc.migrate_zone_devices.assert_awaited_once_with(
        devices, "trusted", "admin", source_zone_id="lab"
    )
    mgr._interface_svc.destroy_zone_bridge.assert_awaited_once_with(lab, mgr._qos_svc)
    dns.cleanup_zone.assert_awaited_once_with("lab")
    switch.on_zone_deleted.assert_awaited_once_with("lab", 42)


async def test_delete_zone_flat_and_hook_failures(mgr, monkeypatch):
    dns = fake_dns_filter()
    dns.cleanup_zone.side_effect = RuntimeError("dns")
    switch = fake_switch()
    switch.on_zone_deleted.side_effect = RuntimeError("sw")
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", dns)
    monkeypatch.setattr("api.network.switch.orchestrator.switch_orchestrator", switch)
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.zones["lab"] = _custom()
    mgr._device_svc.get_zone_devices.return_value = []
    ok, message = await mgr.delete_zone("lab")
    assert ok is True and message == "Successfully deleted zone 'lab'"
    mgr._qos_svc.remove_zone_class.assert_awaited_once()


async def test_remove_vlan_zone_links_keeps_shared_bridge(mgr):
    zone = make_zone(
        "iot", bridge_name=mgr.base_interface, interface_name=mgr.base_interface
    )

    await mgr._remove_zone_links(zone, is_flat=False)

    mgr._interface_svc.destroy_zone_bridge.assert_not_awaited()


async def test_delete_zone_requires_target_and_rejects_default(mgr):
    mgr.zones["lab"] = _custom()
    mgr.zones["trusted"] = make_zone("trusted")
    mgr._device_svc.get_zone_devices.return_value = [make_assignment()]
    with pytest.raises(ValidationError, match="target_zone_id"):
        await mgr.delete_zone("lab")
    with pytest.raises(ValidationError, match="default zone"):
        await mgr.delete_zone("trusted")


async def test_delete_zone_failure_rolls_back(mgr):
    mgr.zones["lab"] = _custom()
    mgr._device_svc.get_zone_devices.return_value = []
    mgr._backup_svc.backup_zone_for_deletion.return_value = "backup"
    mgr._backup_svc.rollback_zone_deletion.return_value = True
    mgr._firewall_svc.remove_zone_firewall_rules.side_effect = RuntimeError("ipt")
    with pytest.raises(NetworkError, match="rolled back"):
        await mgr.delete_zone("lab")
    mgr._backup_svc.rollback_zone_deletion.assert_awaited_once_with(
        "lab", "backup", target_zone_id=None, flat_mode=False
    )

    mgr._backup_svc.rollback_zone_deletion.return_value = False
    with pytest.raises(NetworkError, match="ROLLBACK ALSO FAILED"):
        await mgr.delete_zone("lab")


async def test_delete_zone_failure_before_backup(mgr):
    mgr.zones["lab"] = _custom()
    mgr._device_svc.get_zone_devices.side_effect = RuntimeError("redis")
    with pytest.raises(NetworkError, match="during validation"):
        await mgr.delete_zone("lab")


async def test_delete_zone_requires_confirmed_record_removal(mgr):
    mgr.zones["lab"] = _custom()
    mgr._device_svc.get_zone_devices.return_value = []
    mgr._backup_svc.backup_zone_for_deletion.return_value = "backup"
    mgr._backup_svc.rollback_zone_deletion.return_value = True
    mgr.fake_db.delete_durable = AsyncMock(return_value=False)
    mgr.fake_db.store["zone_certificates:lab"] = ["certificate"]

    with pytest.raises(NetworkError, match="record deletion unconfirmed"):
        await mgr.delete_zone("lab")

    assert "lab" in mgr.zones
    assert mgr.fake_db.store["zone_certificates:lab"] == ["certificate"]
    mgr._persistence_svc.delete_zone_config.assert_not_awaited()
    mgr._interface_svc.destroy_zone_bridge.assert_not_awaited()
    mgr._backup_svc.rollback_zone_deletion.assert_awaited_once()
    mgr._notify_zone_change.assert_not_awaited()


async def test_delete_zone_keeps_firewall_if_link_removal_fails(mgr):
    mgr.zones["lab"] = _custom()
    mgr._device_svc.get_zone_devices.return_value = []
    mgr._backup_svc.backup_zone_for_deletion.return_value = "backup"
    mgr._backup_svc.rollback_zone_deletion.return_value = True
    mgr._interface_svc.destroy_zone_bridge.side_effect = NetworkError("link busy")

    with pytest.raises(NetworkError, match=r"link busy.*rolled back"):
        await mgr.delete_zone("lab")

    assert "lab" in mgr.zones
    mgr._firewall_svc.remove_zone_firewall_rules.assert_not_awaited()
    mgr._firewall_svc.remove_ipv6_firewall_rules.assert_not_awaited()
    mgr._backup_svc.rollback_zone_deletion.assert_awaited_once_with(
        "lab", "backup", target_zone_id=None, flat_mode=False
    )
    mgr._notify_zone_change.assert_not_awaited()


async def test_cancelled_zone_deletion_waits_for_rollback(mgr):
    mgr.zones["lab"] = _custom()
    mgr.zones["trusted"] = make_zone("trusted")
    mgr._device_svc.get_zone_devices.return_value = [make_assignment(zone_id="lab")]
    mgr._backup_svc.backup_zone_for_deletion.return_value = "backup"
    migrating = asyncio.Event()
    restoring = asyncio.Event()
    finish_restore = asyncio.Event()

    async def migrate(*args, **kwargs):
        migrating.set()
        await asyncio.Event().wait()

    async def rollback(*args, **kwargs):
        restoring.set()
        await finish_restore.wait()
        return True

    mgr._device_svc.migrate_zone_devices.side_effect = migrate
    mgr._backup_svc.rollback_zone_deletion.side_effect = rollback
    task = asyncio.create_task(mgr.delete_zone("lab", target_zone_id="trusted"))
    try:
        await asyncio.wait_for(migrating.wait(), 2)
        task.cancel()
        await asyncio.wait_for(restoring.wait(), 2)
        task.cancel()
        assert mgr._crud_lock.locked()
        finish_restore.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
    finally:
        finish_restore.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert not mgr._crud_lock.locked()
    mgr._backup_svc.rollback_zone_deletion.assert_awaited_once_with(
        "lab", "backup", target_zone_id="trusted", flat_mode=False
    )


async def test_remove_inter_zone_references_error(mgr):
    mgr.zones["lab"] = _custom()
    mgr.zones["trusted"] = make_zone("trusted", inter_zone_access={"lab": True})
    mgr.zones["guest"] = make_zone("guest", inter_zone_access={})
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = RuntimeError("io")
    with pytest.raises(NetworkError, match="inter-zone"):
        await mgr._remove_inter_zone_references("lab")
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = None
    assert await mgr._remove_inter_zone_references("lab") == []


async def test_persist_inter_zone_references_best_effort(mgr):
    mgr.zones["trusted"] = make_zone("trusted")
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = RuntimeError("x")
    await mgr._persist_inter_zone_references(["trusted", "gone"], False)
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_called()


async def test_update_zone_full_vlan(mgr):
    zone = _custom()
    mgr.zones["lab"] = zone
    mgr._interface_svc.remove_bridge_ip = AsyncMock()
    mgr._interface_svc.add_bridge_ip = AsyncMock()
    req = ZoneUpdateRequest(
        subnet="10.43.0.0/24",
        dhcp_range_start="10.43.0.100",
        dhcp_range_end="10.43.0.200",
        bandwidth_limit_mbps=20,
        subnet_v6="fd00:43::/64",
        dhcp_lease_time="24h",
        dhcp_domain_name="home.lan",
        dns_servers=["10.43.0.1"],
    )
    assert await mgr.update_zone("lab", req) is True
    assert zone.subnet == "10.43.0.0/24"
    assert zone.default_gateway == "10.43.0.1"
    assert zone.bandwidth_limit_mbps == 20
    mgr._backup_svc.backup_zone_state.assert_awaited_once_with(
        "lab", capture_bridge=True, capture_dhcp=True
    )
    mgr._interface_svc.remove_bridge_ip.assert_awaited_once_with(
        "br-lab", "10.42.0.1/24"
    )
    mgr._interface_svc.add_bridge_ip.assert_awaited_once_with("br-lab", "10.43.0.1/24")
    mgr._qos_svc.update_bandwidth_limit.assert_awaited_once_with(
        zone, 10, flat_mode=False
    )
    mgr._dhcp_svc.update_zone_dhcp.assert_awaited_once()
    mgr._firewall_svc.remove_ipv6_firewall_rules.assert_awaited_once()


async def test_update_zone_flat_range_change(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    lab = _flat("lab", "192.168.1.200", "192.168.1.210", bandwidth_limit_mbps=5)
    peer = _flat(
        "peer", "192.168.1.20", "192.168.1.30", inter_zone_access={"lab": True}
    )
    lab.inter_zone_access = {"peer": False}
    mgr.zones.update({"lab": lab, "peer": peer})
    assert await mgr.update_zone(
        "lab",
        {"flat_mode_ip_start": "192.168.1.211", "flat_mode_ip_end": "192.168.1.220"},
    )
    mgr._backup_svc.backup_zone_state.assert_awaited_once_with(
        "lab", capture_bridge=False, capture_dhcp=True
    )
    mgr._firewall_svc.remove_zone_firewall_rules.assert_awaited_once()
    created_for = [
        c.args[0].zone_id
        for c in mgr._firewall_svc.create_firewall_rules_for_zone.await_args_list
    ]
    assert created_for == ["lab", "peer"]
    mgr._qos_svc.configure_qos.assert_awaited_once_with(
        lab, flat_mode=True, strict=False
    )


async def test_update_zone_policy_requests_no_runtime_snapshot(mgr):
    mgr.zones["lab"] = _custom()

    assert await mgr.update_zone("lab", {"internet_access": False})

    mgr._backup_svc.backup_zone_state.assert_awaited_once_with(
        "lab", capture_bridge=False, capture_dhcp=False
    )


@pytest.mark.parametrize(
    ("updates", "match"),
    [
        ({"bogus": 1}, "Unsupported"),
        ({"zone_type": "iot"}, "cannot be changed"),
        ({"dhcp_lease_time": " 12h"}, "lease time"),
        ({"dhcp_domain_name": "bad domain"}, "hostname"),
        ({"dns_servers": "1.1.1.1"}, "must be a list"),
        ({"dns_servers": ["x"]}, "Invalid DNS"),
        ({"subnet_v6": "nope"}, "IPv6 subnet"),
        ({"gateway_v6": "nope"}, "IPv6 gateway"),
        ({"dhcp_range_start": None}, "set together"),
        ({"flat_mode_ip_start": "10.42.0.5"}, "set together"),
        ({"inter_zone_access": {}}, "incomplete"),
    ],
)
async def test_update_zone_plan_rejections(mgr, updates, match):
    mgr.zones["lab"] = _custom(inter_zone_access={"trusted": False})
    mgr.zones["trusted"] = make_zone(
        "trusted", vlan_id=10, inter_zone_access={"lab": False}
    )
    with pytest.raises(ValidationError, match=match):
        await mgr.update_zone("lab", updates)
    mgr._backup_svc.backup_zone_state.assert_not_called()


async def test_update_zone_flat_subnet_change_refused(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.zones["lab"] = _flat("lab", "192.168.1.200", "192.168.1.210")
    with pytest.raises(ValidationError, match="flat network mode"):
        await mgr.update_zone("lab", {"subnet": "10.0.0.0/24"})


async def test_update_zone_rollback_on_failure(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    lab = _flat("lab", "192.168.1.200", "192.168.1.210")
    mgr.zones["lab"] = lab
    mgr._backup_svc.backup_zone_state.return_value = "snap"
    mgr._backup_svc.rollback_zone_state.return_value = False
    mgr._dhcp_svc.update_zone_dhcp.side_effect = RuntimeError("dnsmasq")
    with pytest.raises(NetworkError, match=r"dnsmasq\. Rollback incomplete"):
        await mgr.update_zone(
            "lab",
            {
                "flat_mode_ip_start": "192.168.1.211",
                "flat_mode_ip_end": "192.168.1.220",
            },
        )
    mgr._backup_svc.rollback_zone_state.assert_awaited_once_with(
        "lab", "snap", restore_bridge_ips=False, restore_dhcp=True
    )
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_awaited()


async def test_update_zone_rollback_failure_and_validation_reraise(mgr):
    mgr.zones["lab"] = _custom()
    previous = mgr.zones["lab"].model_copy(deep=True)
    mgr._backup_svc.rollback_zone_state.side_effect = RuntimeError("rb")
    mgr._persistence_svc.sync_zone_to_file_and_redis.side_effect = ValidationError("v")
    with pytest.raises(ValidationError):
        await mgr.update_zone("lab", {"internet_access": False})
    assert (
        mgr._backup_svc.rollback_zone_state.await_args.kwargs["restore_dhcp"] is False
    )
    assert mgr.zones["lab"] == previous
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_awaited_with(
        previous, flat_mode=False
    )


async def test_rollback_attempts_both_firewall_families_for_every_affected_zone(mgr):
    previous = _custom()
    mgr.zones["lab"] = previous.model_copy(update={"internet_access": False})
    first = _custom("first", inter_zone_access={"lab": False})
    second = _custom("second", inter_zone_access={"lab": True})
    mgr.zones.update(first=first, second=second, unrelated=_custom("unrelated"))
    backup = ZoneBackup(zone_data=previous.model_dump())
    mgr._backup_svc.rollback_zone_state.side_effect = OSError("Redis unavailable")
    attempts = []

    async def rebuild(zone, *, flat_mode):
        assert mgr.zones["lab"] == previous
        attempts.append(("v4", zone.zone_id))
        if zone.zone_id == "lab":
            raise NetworkError("Zone policy restore failed")

    async def rebuild_ipv6(zone, *, flat_mode):
        attempts.append(("v6", zone.zone_id))
        if zone.zone_id == "first":
            raise NetworkError("IPv6 policy restore failed")

    mgr._firewall_svc.create_firewall_rules_for_zone.side_effect = rebuild
    mgr._firewall_svc.create_ipv6_firewall_rules_for_zone.side_effect = rebuild_ipv6
    async with mgr._crud_lock:
        result = await mgr._rollback_zone_update(
            previous,
            backup,
            restore_bridge_ips=False,
            restore_dhcp=False,
            restore_firewall=True,
            restore_peers=True,
            is_flat=False,
            restore_qos=True,
        )

    assert result is False
    assert attempts == [
        ("v4", "lab"),
        ("v6", "lab"),
        ("v4", "first"),
        ("v6", "first"),
        ("v4", "second"),
        ("v6", "second"),
    ]
    mgr._qos_svc.configure_qos.assert_awaited_once_with(
        previous, flat_mode=False, strict=True
    )


async def test_update_zone_subnet_validation(mgr):
    zone = _custom()
    with pytest.raises(ValidationError, match="too small"):
        await mgr._update_zone_subnet(zone, "10.0.0.0/31")
    with pytest.raises(ValidationError, match="Invalid subnet"):
        await mgr._update_zone_subnet(zone, "nope")


async def test_update_zone_subnet_reads_only_first_host(mgr, monkeypatch):
    zone = _custom(subnet="10.0.0.0/8")

    def hosts(network):
        yield network.network_address + 1
        pytest.fail("Gateway calculation should only read the first host")

    monkeypatch.setattr(manager_mod.ipaddress.IPv4Network, "hosts", hosts)
    await mgr._update_zone_subnet(zone, "11.0.0.0/8")

    mgr._interface_svc.remove_bridge_ip.assert_awaited_once_with("br-lab", "10.0.0.1/8")
    mgr._interface_svc.add_bridge_ip.assert_awaited_once_with("br-lab", "11.0.0.1/8")
    assert zone.default_gateway == "11.0.0.1"


async def test_subnet_update_rolls_back_before_publication_when_address_removal_fails(
    mgr,
):
    zone = _custom()
    mgr.zones[zone.zone_id] = zone
    mgr._plan_zone_update = AsyncMock(return_value=zone.model_copy(deep=True))
    backup = ZoneBackup(zone_data=zone.model_dump(), bridge_ips=["10.42.0.1/24"])
    mgr._backup_svc.backup_zone_state.return_value = backup
    mgr._backup_svc.rollback_zone_state.return_value = True
    mgr._interface_svc.remove_bridge_ip.side_effect = NetworkError("address busy")

    with pytest.raises(NetworkError, match="address busy"):
        await mgr.update_zone(zone.zone_id, {"subnet": "10.43.0.0/24"})

    mgr._interface_svc.add_bridge_ip.assert_not_awaited()
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()
    mgr._backup_svc.rollback_zone_state.assert_awaited_once_with(
        zone.zone_id, backup, restore_bridge_ips=True, restore_dhcp=False
    )
    assert mgr.zones[zone.zone_id].subnet == "10.42.0.0/24"


async def test_cancelled_subnet_update_waits_for_address_write_before_rollback(mgr):
    zone = _custom()
    mgr.zones[zone.zone_id] = zone
    mgr._plan_zone_update = AsyncMock(return_value=zone.model_copy(deep=True))
    backup = ZoneBackup(zone_data=zone.model_dump(), bridge_ips=["10.42.0.1/24"])
    mgr._backup_svc.backup_zone_state.return_value = backup
    mgr._backup_svc.rollback_zone_state.return_value = True
    writing = asyncio.Event()
    finish = asyncio.Event()

    async def add_bridge_ip(*args):
        writing.set()
        await finish.wait()

    mgr._interface_svc.add_bridge_ip.side_effect = add_bridge_ip
    update = asyncio.create_task(
        mgr.update_zone(zone.zone_id, {"subnet": "10.43.0.0/24"})
    )
    try:
        await asyncio.wait_for(writing.wait(), timeout=2)
        update.cancel()
        await asyncio.sleep(0)
        mgr._backup_svc.rollback_zone_state.assert_not_awaited()
        assert mgr._crud_lock.locked()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(update, timeout=2)
    finally:
        finish.set()
        await asyncio.gather(update, return_exceptions=True)

    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_not_awaited()
    mgr._backup_svc.rollback_zone_state.assert_awaited_once_with(
        zone.zone_id, backup, restore_bridge_ips=True, restore_dhcp=False
    )
    assert mgr.zones[zone.zone_id].subnet == "10.42.0.0/24"


async def test_subnet_update_requires_restorable_bridge_snapshot(mgr):
    zone = _custom()
    mgr.zones[zone.zone_id] = zone
    mgr._plan_zone_update = AsyncMock(return_value=zone.model_copy(deep=True))
    mgr._backup_svc.backup_zone_state.return_value = ZoneBackup(
        zone_data=zone.model_dump()
    )
    mgr._update_zone_subnet = AsyncMock()

    with pytest.raises(NetworkError, match="without a bridge address snapshot"):
        await mgr.update_zone(zone.zone_id, {"subnet": "10.43.0.0/24"})

    mgr._update_zone_subnet.assert_not_awaited()
    mgr._firewall_svc.create_firewall_rules_for_zone.assert_not_awaited()
    assert mgr.zones[zone.zone_id].subnet == "10.42.0.0/24"


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"ipv6_prefixes": ["bad-prefix"]}, "Invalid IPv6 prefix set"),
        ({"ipv6_prefixes": ["fd00:42::/56"]}, "CE prefixes must be /64"),
        ({"ipv6_hosts": [1]}, "Invalid IPv6 host set"),
        ({"ipv6_hosts": ["bad-host"]}, "Invalid IPv6 host set"),
        ({"ipv6_macs": None}, "Invalid IPv6 MAC set"),
        ({"ipv6_macs": ["invalid"]}, "Invalid IPv6 MAC set"),
    ],
)
async def test_invalid_ipv6_update_fails_before_backup(mgr, updates, message):
    zone = _custom()
    mgr.zones[zone.zone_id] = zone

    with pytest.raises(ValidationError, match=message):
        await mgr.update_zone(zone.zone_id, updates)

    mgr._backup_svc.backup_zone_state.assert_not_awaited()
    mgr._firewall_svc.create_ipv6_firewall_rules_for_zone.assert_not_awaited()


async def test_device_delegations(mgr):
    mgr._device_svc.assign_device_to_zone.return_value = "assigned"
    assert await mgr.assign_device_to_zone("aa", "n", "trusted", "admin") == "assigned"
    mgr._device_svc.begin_zone_change.return_value = ("a", ["iso"])
    assert await mgr.begin_zone_change("aa", "n", "trusted", "admin") == ("a", ["iso"])
    await mgr.apply_zone_network_effects("aa", "n", "trusted", "admin", ["iso"])
    assert mgr._device_svc.apply_zone_network_effects.await_args.kwargs[
        "old_zone_ids"
    ] == ["iso"]
    mgr._device_svc.assign_device_by_certificate.return_value = {"ok": True}
    assert await mgr.assign_device_by_certificate("s", "trusted", "n", "admin") == {
        "ok": True
    }
    mgr._device_svc.get_zone_by_certificate.return_value = "trusted"
    assert await mgr.get_zone_by_certificate("s") == "trusted"
    mgr._device_svc.get_zone_devices.return_value = []
    assert await mgr.get_zone_devices("trusted") == []
    mgr._device_svc.get_device_zone.return_value = "iot"
    assert await mgr.get_device_zone("aa") == "iot"
    mgr._device_svc.move_device_to_zone.return_value = {"moved": True}
    assert await mgr.move_device_to_zone("aa", "iot", "admin") == {"moved": True}


async def test_persistence_and_interface_delegations(mgr):
    zone = make_zone("lab")
    await mgr.save_zone_config(zone)
    mgr._persistence_svc.save_zone_config.assert_awaited_once_with(zone)
    mgr._persistence_svc.load_zone_configs.return_value = {"lab": zone}
    assert await mgr.load_zone_configs() == {"lab": zone}
    await mgr.delete_zone_config("lab")
    mgr._persistence_svc.delete_zone_config.assert_awaited_once_with("lab")
    await mgr.sync_zone_to_file_and_redis(zone)
    mgr._interface_svc.ensure_base_interface.return_value = True
    assert await mgr.ensure_base_interface() is True
    assert mgr.topology == NetworkTopology.VLAN_MANAGED


async def test_get_zone_info_and_statistics(mgr):
    mgr.zones["trusted"] = make_zone("trusted", status=ZoneStatus.ACTIVE)
    mgr.zones["iot"] = make_zone("iot")
    mgr._device_svc.get_zone_device_count.return_value = 4
    info = await mgr.get_zone_info("trusted")
    assert info.device_count == 4
    assert await mgr.get_zone_info("nope") is None

    mgr.fake_db.store["zone:assignment_count:trusted"] = "3"
    mgr.fake_db.store["zone:assignment_count:iot"] = "junk"
    stats = await mgr.get_zone_statistics()
    assert stats["total_zones"] == 2
    assert stats["active_zones"] == 1
    assert stats["zone_details"]["iot"]["device_count"] == 0
    assert stats["zones_by_type"] == {"trusted": 1, "iot": 1}

    mgr.list_zones = AsyncMock(side_effect=RuntimeError("x"))
    assert await mgr.get_zone_statistics() == {}


async def test_list_zones_mget_failure(mgr):
    mgr.zones["trusted"] = make_zone("trusted")
    mgr.fake_db.mget = AsyncMock(side_effect=RuntimeError("redis"))
    zones = await mgr.list_zones()
    assert zones[0].device_count == 0


async def test_get_zone_for_ip(mgr):
    mgr.zones["trusted"] = make_zone("trusted", subnet_v6="fd00:20::/64")
    mgr.zones["bad"] = make_zone("bad", subnet="nonsense", subnet_v6=None)
    with patch.object(mgr, "_is_flat_mode", return_value=False):
        assert await mgr.get_zone_for_ip("10.20.0.5") == "trusted"
        assert await mgr.get_zone_for_ip("fd00:20::5") == "trusted"
        assert await mgr.get_zone_for_ip("172.16.0.1") is None
        assert await mgr.get_zone_for_ip("not-an-ip") is None
    mgr.zones.clear()
    mgr.zones["iot"] = _flat("iot", "192.168.1.101", "192.168.1.150")
    mgr.zones["junk"] = _flat("junk", "192.168.1.160", "192.168.1.170")
    mgr.zones["junk"].flat_mode_ip_start = "x"
    with patch.object(mgr, "_is_flat_mode", return_value=True):
        assert await mgr.get_zone_for_ip("192.168.1.120") == "iot"
        assert await mgr.get_zone_for_ip("192.168.1.165") is None


def test_is_flat_mode(mgr):
    mgr.conf["NETWORK_MODE"] = "flat"
    assert mgr._is_flat_mode() is True
    mgr.conf["NETWORK_MODE"] = "vlan"
    assert mgr._is_flat_mode() is False
    mgr.conf["NETWORK_MODE"] = "auto"
    with patch(
        "api.network.firewall.read_persisted_topology_verdict", return_value="flat"
    ):
        assert mgr._is_flat_mode() is True
    with (
        patch(
            "api.network.firewall.read_persisted_topology_verdict", return_value=None
        ),
        patch.object(manager_mod.os.path, "exists", return_value=False),
    ):
        assert mgr._is_flat_mode() is False


async def test_read_only_refresh(mgr):
    mgr._read_only = True
    mgr._load_zones = AsyncMock(side_effect=RuntimeError("redis"))
    assert await mgr.list_zones() == []
    mgr._load_zones.assert_awaited_once()


async def test_verify_zones_vlan_and_flat(mgr):
    a = make_zone("trusted")
    b = make_zone("iot", interface_name="eth0.30", bridge_name="br-iot")
    mgr.zones.update({"trusted": a, "iot": b})
    mgr._interface_svc.check_interface_exists.side_effect = lambda n: n != "br-iot"
    mgr._device_svc.get_zone_device_count.return_value = 2
    await mgr._verify_zones()
    assert a.status == ZoneStatus.ACTIVE and b.status == ZoneStatus.ERROR
    assert mgr.fake_db.store["network_zone:trusted"]["device_count"] == 2

    mgr._topology = NetworkTopology.FLAT_NETWORK
    c = _flat("guest", "192.168.1.51", "192.168.1.100")
    a.flat_mode_ip_start = None
    mgr.zones["guest"] = c
    mgr._interface_svc.check_interface_exists.side_effect = None
    mgr._interface_svc.check_interface_exists.return_value = True
    await mgr._verify_zones()
    assert c.status == ZoneStatus.ACTIVE and a.status == ZoneStatus.ERROR
    mgr._interface_svc.check_interface_exists.return_value = False
    await mgr._verify_zones()
    assert c.status == ZoneStatus.ERROR

    mgr._device_svc.get_zone_device_count.side_effect = RuntimeError("x")
    await mgr._verify_zones()
    assert c.status == ZoneStatus.ERROR


async def test_verify_zones_keeps_pending_default_and_checks_flat_bridge_once(mgr):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    pending = _flat("guest", "192.168.1.51", "192.168.1.100")
    pending.status = ZoneStatus.PENDING
    trusted = _flat("trusted", "192.168.1.11", "192.168.1.50")
    mgr.zones.update(guest=pending, trusted=trusted)
    mgr._interface_svc.check_interface_exists.return_value = True
    mgr._device_svc.get_zone_device_count.return_value = 0

    assert await mgr._verify_zones() is False
    assert pending.status is ZoneStatus.PENDING
    assert trusted.status is ZoneStatus.ACTIVE
    mgr._interface_svc.check_interface_exists.assert_awaited_once_with(
        mgr.base_interface
    )


async def test_verify_gateway_ip(mgr):
    run = AsyncMock(return_value=(0, "inet 10.20.0.1/24", ""))
    zone = make_zone("trusted", default_gateway="10.20.0.1")
    with patch("api.network.zones.utils._execute_validated_command", run):
        await mgr._verify_gateway_ip(zone)
        assert run.await_count == 1
        run.return_value = (0, "", "")
        await mgr._verify_gateway_ip(zone)
        run.assert_awaited_with(
            ["ip", "addr", "add", "10.20.0.1/24", "dev", "br-trusted"],
            ignore_errors=True,
        )
        run.reset_mock()
        run.return_value = (1, "", "")
        await mgr._verify_gateway_ip(zone)
        assert run.await_count == 1
        run.side_effect = RuntimeError("boom")
        await mgr._verify_gateway_ip(zone)
        run.reset_mock()
        await mgr._verify_gateway_ip(make_zone("x"))
        run.assert_not_called()


async def test_verify_gateway_ipv6(mgr):
    run = AsyncMock(return_value=(0, "", ""))
    zone = make_zone("trusted", gateway_v6="fd00:20::1")
    with patch("api.network.zones.utils._execute_validated_command", run):
        await mgr._verify_gateway_ipv6(zone)
        run.assert_awaited_with(
            ["ip", "-6", "addr", "add", "fd00:20::1/64", "dev", "br-trusted"],
            ignore_errors=True,
        )
        run.reset_mock()
        run.return_value = (0, "inet6 fd00:20::1/64", "")
        await mgr._verify_gateway_ipv6(zone)
        assert run.await_count == 1
        run.return_value = (2, "", "")
        await mgr._verify_gateway_ipv6(zone)
        run.side_effect = RuntimeError("x")
        await mgr._verify_gateway_ipv6(zone)
        run.reset_mock()
        await mgr._verify_gateway_ipv6(make_zone("x"))
        run.assert_not_called()


async def test_notify_and_invalidate_are_best_effort(monkeypatch):
    m = manager_mod.ZoneManager()
    notify = AsyncMock()
    cache = MagicMock(invalidate_by_tags=AsyncMock(side_effect=RuntimeError("c")))
    monkeypatch.setattr("api.admin.routes.websocket.notify_zone_change", notify)
    monkeypatch.setattr(
        importlib.import_module("api.cache.advanced_cache"), "advanced_cache", cache
    )
    await m._notify_zone_change("created", "lab", "Lab")
    notify.assert_awaited_once_with(
        "zone_changed", {"action": "created", "zone_id": "lab", "zone_name": "Lab"}
    )
    notify.side_effect = RuntimeError("ws")
    cache.invalidate_by_tags = AsyncMock()
    await m._notify_zone_change("deleted", "lab")
    cache.invalidate_by_tags.assert_awaited_once_with(["config", "ui"])

    fw = MagicMock()
    monkeypatch.setattr("api.network.firewall.firewall_manager", fw)
    m._invalidate_firewall_zone_cache()
    fw.refresh_zones.assert_called_once_with()
    fw.refresh_zones.side_effect = RuntimeError("x")
    m._invalidate_firewall_zone_cache()
    assert fw.refresh_zones.call_count == 2
