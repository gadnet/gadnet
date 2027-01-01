from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_zones_helpers import FakeCmd, ScanDb, make_assignment, make_zone

from api.core.exceptions import NetworkError, ValidationError
from api.network.zones.models import ZoneBackup, ZoneDeletionBackup
from api.network.zones.services import backup_service as bs
from api.network.zones.services.dhcp_service import DHCPService

IP = bs.IP_COMMAND_PATH
MAC = "aa:bb:cc:dd:ee:01"


@pytest.fixture
def env(monkeypatch):
    db = ScanDb()
    cmd = FakeCmd()
    monkeypatch.setattr(bs, "db", db)
    monkeypatch.setattr(bs, "_execute_validated_command", cmd)
    zones = {"iot": make_zone("iot"), "trusted": make_zone("trusted")}
    persistence = MagicMock(
        save_zone_config=AsyncMock(), sync_zone_to_file_and_redis=AsyncMock()
    )
    dhcp = MagicMock(
        read_zone_dhcp_config=AsyncMock(return_value=None),
        restore_dhcp_config=AsyncMock(),
    )
    fw = MagicMock(
        create_firewall_rules_for_zone=AsyncMock(),
        create_ipv6_firewall_rules_for_zone=AsyncMock(),
    )
    svc = bs.BackupService(zones, persistence, dhcp, firewall_svc=fw)
    svc.db, svc.cmd, svc.fw, svc.dhcp, svc.persistence = db, cmd, fw, dhcp, persistence
    return svc


def test_parse_bridge_addresses():
    out = (
        "4: br-iot: <UP>\n"
        "    inet 10.30.0.1/24 brd 10.30.0.255 scope global br-iot\n"
        "    inet6 fe80::1/64 scope link\n"
        "    inet6 fd00:30::1/64 scope global\n"
        "    inet6 zz::/64 scope global\n"
        "    inet 10.31.0.1/24 brd\n"
    )
    assert bs.parse_bridge_addresses(out) == [
        "10.30.0.1/24 brd 10.30.0.255",
        "fd00:30::1/64",
        "10.31.0.1/24",
    ]


async def test_backup_zone_state(env):
    env.cmd.on(IP, "addr", "show", out="inet 10.20.0.1/24 brd 10.20.0.255\n")
    env.dhcp.read_zone_dhcp_config.return_value = "interface=br-iot\n"
    backup = await env.backup_zone_state("iot")
    env.dhcp.read_zone_dhcp_config.assert_awaited_once_with("iot")
    assert backup.bridge_ips == ["10.20.0.1/24 brd 10.20.0.255"]
    assert backup.dhcp_config == "interface=br-iot\n"
    with pytest.raises(ValidationError):
        await env.backup_zone_state("missing")


async def test_backup_zone_state_skips_unused_runtime_reads(env):
    backup = await env.backup_zone_state(
        "iot", capture_bridge=False, capture_dhcp=False
    )

    assert backup.zone_data == env._zones["iot"].model_dump()
    assert backup.bridge_ips is None and backup.dhcp_config is None
    assert not env.cmd.calls
    env.dhcp.read_zone_dhcp_config.assert_not_awaited()


async def test_restore_bridge_addresses_diff(env):
    env.cmd.on(IP, "addr", "show", out="inet 10.9.0.1/24\ninet 10.20.0.1/24\n")
    assert await env.restore_bridge_addresses(
        "br-iot", ["10.20.0.1/24", "10.21.0.1/24 brd 10.21.0.255"]
    )
    assert [IP, "addr", "del", "10.9.0.1/24", "dev", "br-iot"] in env.cmd.calls
    assert [
        IP,
        "addr",
        "add",
        "10.21.0.1/24",
        "brd",
        "10.21.0.255",
        "dev",
        "br-iot",
    ] in env.cmd.calls
    env.cmd.calls.clear()
    env.cmd.on(IP, "addr", "show", rc=1)
    assert await env.restore_bridge_addresses("br-iot", ["10.20.0.1/24"]) is False
    assert len(env.cmd.calls) == 1


async def test_rollback_zone_state(env):
    old = make_zone("iot", subnet="10.30.0.0/24").model_dump()
    backup = ZoneBackup(zone_data=old, bridge_ips=[], dhcp_config="cfg")
    env.persistence.save_zone_config.side_effect = OSError("ro")
    env.restore_bridge_addresses = AsyncMock()
    assert (
        await env.rollback_zone_state("iot", backup, restore_bridge_ips=True) is False
    )
    env.restore_bridge_addresses.assert_awaited_once_with("br-iot", [])
    env.dhcp.restore_dhcp_config.assert_awaited_once_with("iot", "cfg")
    assert env._zones["iot"].subnet == "10.30.0.0/24"
    assert env.db.store["network_zone:iot"]["subnet"] == "10.30.0.0/24"

    assert await env.rollback_zone_state("gone", backup) is False
    env.persistence.save_zone_config.side_effect = None
    env.dhcp.restore_dhcp_config.side_effect = RuntimeError("x")
    env._zones["iot"].subnet = "10.40.0.0/24"
    assert await env.rollback_zone_state("iot", backup) is False
    assert env.dhcp.restore_dhcp_config.await_count == 2
    assert env._zones["iot"].subnet == "10.30.0.0/24"
    env.persistence.save_zone_config.assert_awaited()

    env.db.set = AsyncMock(return_value=False)
    assert await env.rollback_zone_state("iot", backup, restore_dhcp=False) is False


async def test_failed_bridge_snapshot_is_not_an_empty_address_list(env):
    env.cmd.on(IP, "addr", "show", rc=1)
    snapshot = await env.backup_zone_state("iot")
    assert snapshot.bridge_ips is None
    env.restore_bridge_addresses = AsyncMock()

    assert (
        await env.rollback_zone_state("iot", snapshot, restore_bridge_ips=True) is False
    )
    env.restore_bridge_addresses.assert_not_awaited()


@pytest.mark.parametrize("failure", ["bridge", "redis"])
async def test_rollback_recovers_live_zone_when_a_resource_fails(env, failure):
    before = env._zones["iot"].model_dump()
    env._zones["iot"].subnet = "10.40.0.0/24"
    backup = ZoneBackup(zone_data=before, bridge_ips=[], dhcp_config="original")
    env.restore_bridge_addresses = AsyncMock(return_value=True)
    if failure == "bridge":
        env.restore_bridge_addresses.side_effect = OSError("address update failed")
    else:
        env.db.set = AsyncMock(side_effect=OSError("Redis unavailable"))

    assert (
        await env.rollback_zone_state("iot", backup, restore_bridge_ips=True) is False
    )
    assert env._zones["iot"].model_dump() == before
    env.dhcp.restore_dhcp_config.assert_awaited_once_with("iot", "original")
    env.persistence.save_zone_config.assert_awaited_once_with(env._zones["iot"])


@pytest.mark.parametrize("original", [None, ""])
async def test_rollback_restores_absent_or_empty_dhcp_file(env, tmp_path, original):
    service = DHCPService()
    service.DHCP_CONFIG_DIR = str(tmp_path)
    service.restart_dnsmasq = AsyncMock(side_effect=[False, True])
    env._dhcp_svc = service
    path = tmp_path / "iot.conf"
    if original is not None:
        path.write_text(original, encoding="utf-8")
    backup = await env.backup_zone_state("iot")
    assert backup.dhcp_config == original

    path.write_text("interface=br-iot\n", encoding="utf-8")
    assert await env.rollback_zone_state("iot", backup, restore_dhcp=False) is True
    assert path.exists()
    service.restart_dnsmasq.assert_not_awaited()

    assert await env.rollback_zone_state("iot", backup) is False
    assert await service.read_zone_dhcp_config("iot") == original
    assert await env.rollback_zone_state("iot", backup) is True
    assert await service.read_zone_dhcp_config("iot") == original
    assert service.restart_dnsmasq.await_count == 2


async def test_backup_zone_for_deletion(env, monkeypatch):
    zone = env._zones["iot"]
    backup = await env.backup_zone_for_deletion(
        zone, [make_assignment(MAC)], {"trusted": env._zones["trusted"]}
    )
    assert '"backend": "nftables"' in backup.firewall_rules
    assert backup.device_assignments[0]["device_mac"] == MAC
    assert set(backup.affected_zones) == {"trusted"}

    monkeypatch.setattr(
        "api.network.zones.services.firewall_service.FirewallService.nft_snapshot_text",
        AsyncMock(return_value='{"backend": "nftables"}'),
    )
    env.dhcp.read_zone_dhcp_config.return_value = "dhcp"
    backup = await env.backup_zone_for_deletion(zone, [], {})
    assert backup.firewall_rules == '{"backend": "nftables"}'
    assert backup.dhcp_config == "dhcp"

    with pytest.raises(NetworkError):
        await env.backup_zone_for_deletion(zone, [object()], {})


async def test_restore_device_assignments(env):
    mac_dev = make_assignment(MAC, zone_id="lab", assignment_id="aabbccddee01_lab")
    cert_dev = make_assignment(
        None, zone_id="lab", certificate_serial="S1", assignment_type="certificate"
    )
    env.db.store["zone_assignment:aabbccddee01_iot"] = {"zone_id": "iot"}
    env.db.store["zone_assignment:cert:S1"] = {"zone_id": "iot"}
    env.db.store["zone_certificates:iot"] = ["S1"]
    env.db.store["zone:assignment_count:iot"] = 5
    from api.core.database_keys import DatabaseKeys

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"zone": "iot"}
    assert (
        await env._restore_device_assignments(
            "lab",
            [mac_dev.model_dump(), cert_dev.model_dump(), {"bogus": True}],
            "iot",
        )
        is False
    )
    assert "zone_assignment:aabbccddee01_iot" not in env.db.store
    assert env.db.store["zone_assignment:aabbccddee01_lab"]["zone_id"] == "lab"
    assert env.db.store["zone_assignment:cert:S1"]["zone_id"] == "lab"
    assert env.db.store["zone_certificates:iot"] == []
    assert env.db.store["zone:assignment_count:lab"] == 2
    assert env.db.store["zone:assignment_count:iot"] == 3
    assert env.db.store[DatabaseKeys.device_info_key(MAC)]["zone"] == "lab"

    env.db.set = AsyncMock(side_effect=RuntimeError("redis"))
    assert await env._restore_device_assignments("lab", [], None) is False


async def test_restore_device_keeps_migrated_assignment_if_original_write_fails(env):
    device = make_assignment(MAC, zone_id="lab", assignment_id="aabbccddee01_lab")
    migrated_key = "zone_assignment:aabbccddee01_iot"
    env.db.store[migrated_key] = {"zone_id": "iot"}
    env.db.set = AsyncMock(side_effect=[False, True])
    env.db.delete = AsyncMock()

    assert (
        await env._restore_device_assignments("lab", [device.model_dump()], "iot")
        is False
    )
    env.db.delete.assert_not_awaited()
    assert env.db.store[migrated_key]["zone_id"] == "iot"


async def test_rollback_zone_deletion(env):
    lab = make_zone("lab")
    backup = ZoneDeletionBackup(
        zone_data=lab.model_dump(),
        affected_zones={
            "trusted": make_zone("trusted").model_dump(),
            "broken": {"zone_id": "broken"},
        },
        dhcp_config="cfg",
    )
    env.fw.create_firewall_rules_for_zone.side_effect = [None, RuntimeError("x")]
    env.dhcp.restore_dhcp_config.side_effect = RuntimeError("dhcp")
    env._restore_device_assignments = AsyncMock()
    assert (
        await env.rollback_zone_deletion("lab", backup, target_zone_id="iot") is False
    )
    assert "lab" in env._zones
    assert env.fw.create_firewall_rules_for_zone.await_count == 2
    env._restore_device_assignments.assert_awaited_once_with("lab", [], "iot")

    env._firewall_svc = None
    await env.rollback_zone_deletion(
        "lab", ZoneDeletionBackup(zone_data=lab.model_dump())
    )
    await env.rollback_zone_deletion("lab", ZoneDeletionBackup(zone_data={}))
    assert env._restore_device_assignments.await_count == 2


@pytest.mark.parametrize("flat_mode", [False, True])
async def test_rollback_restores_remaining_resources_after_write_failure(
    env, flat_mode
):
    lab = make_zone("lab")
    lab.bandwidth_limit_mbps = 20
    peer = env._zones["trusted"].model_copy(deep=True)
    peer.inter_zone_access["lab"] = True
    backup = ZoneDeletionBackup(
        zone_data=lab.model_dump(),
        affected_zones={"trusted": peer.model_dump()},
        dhcp_config="cfg",
    )
    steps = MagicMock()
    env._interface_svc = SimpleNamespace(
        base_interface="br-lan",
        check_interface_exists=AsyncMock(return_value=False),
        create_vlan_interface=AsyncMock(),
        create_bridge=AsyncMock(),
    )
    steps.attach_mock(env._interface_svc.create_vlan_interface, "vlan")
    steps.attach_mock(env._interface_svc.create_bridge, "bridge")
    steps.attach_mock(env.fw.create_firewall_rules_for_zone, "firewall")
    env._qos_svc = SimpleNamespace(configure_qos=AsyncMock())
    env._restore_device_assignments = AsyncMock(return_value=True)
    env.fw.create_firewall_rules_for_zone.side_effect = [RuntimeError("ipv4"), None]

    async def persist(zone):
        assert env._zones["lab"] == lab
        assert env._zones["trusted"].inter_zone_access["lab"]
        if zone.zone_id == "lab":
            raise OSError("read-only storage")

    env.persistence.sync_zone_to_file_and_redis.side_effect = persist

    assert await env.rollback_zone_deletion("lab", backup, flat_mode=flat_mode) is False
    expected = [] if flat_mode else ["vlan", "bridge"]
    assert [call[0] for call in steps.mock_calls] == [*expected, "firewall", "firewall"]
    assert env.persistence.sync_zone_to_file_and_redis.await_count == 2
    assert env.fw.create_ipv6_firewall_rules_for_zone.await_count == 2
    env.dhcp.restore_dhcp_config.assert_awaited_once_with("lab", "cfg")
    env._qos_svc.configure_qos.assert_awaited_once_with(
        lab, flat_mode=flat_mode, strict=True
    )
    env._restore_device_assignments.assert_awaited_once_with("lab", [], None)


async def test_rollback_repairs_existing_links_and_reports_bridge_failure(env):
    zone = make_zone("lab")
    env._interface_svc = SimpleNamespace(
        base_interface="br-lan",
        check_interface_exists=AsyncMock(return_value=True),
        create_vlan_interface=AsyncMock(),
        create_bridge=AsyncMock(side_effect=NetworkError("VLAN attachment failed")),
    )
    backup = ZoneDeletionBackup(zone_data=zone.model_dump())

    assert await env.rollback_zone_deletion("lab", backup) is False
    env._interface_svc.create_vlan_interface.assert_not_awaited()
    env._interface_svc.create_bridge.assert_awaited_once_with(zone, strict=True)
    env.fw.create_firewall_rules_for_zone.assert_awaited_once_with(
        zone, flat_mode=False
    )
