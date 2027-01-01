from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_zones_helpers import ScanDb, make_assignment, make_zone
from _cov_zones_manager_fixture import fake_dns_filter, fake_switch, mgr  # noqa: F401

from api.core.exceptions import ValidationError
from api.network.zones import bridge_zone
from api.network.zones.models import NetworkTopology
from api.network.zones.services import device_service as dsvc

ENX = "enx001122334455"

async def test_zone_create_names_the_subinterface_within_ifnamsiz(monkeypatch):
    from api.admin.models.requests import ZoneCreateRequest
    from api.admin.routes import zones as zones_route

    created = {}

    async def create_zone(zone, check_subnet_overlap=False):
        created["zone"] = zone
        return True

    manager = SimpleNamespace(
        get_zone_info=AsyncMock(return_value=None),
        list_zones=AsyncMock(return_value=[]),
        topology=NetworkTopology.VLAN_MANAGED,
        create_zone=create_zone,
    )
    monkeypatch.setattr(zones_route, "zone_manager", manager)
    monkeypatch.setattr(
        zones_route,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(VLAN_BASE_INTERFACE=ENX, ROUTER_INTERFACE="br-lan")
        ),
    )
    monkeypatch.setattr(zones_route.db, "get", AsyncMock(return_value=None))

    zone, _ = await zones_route.create_zone_from_request(
        ZoneCreateRequest(
            zone_id="lab",
            zone_name="Lab",
            vlan_id=40,
            subnet="192.168.40.0/24",
            dhcp_range_start="192.168.40.100",
            dhcp_range_end="192.168.40.200",
        )
    )
    assert zone.interface_name == "enx001122334.40"
    assert len(zone.interface_name) <= 15
    assert created["zone"] is zone
    assert zone.bridge_name == "br-lab"


async def test_interface_manager_default_vlan_name_fits(monkeypatch):
    from api.core.config import vlan_subif_name

    assert vlan_subif_name(ENX, 4094) == "enx0011223.4094"
    assert vlan_subif_name("eth1", 40) == "eth1.40"


def _base(monkeypatch, name: str) -> None:
    monkeypatch.setattr(
        "api.core.config.resolve_vlan_base_interface", lambda **_kw: name
    )


async def test_renamed_vlan_base_rewrites_the_zone_interface(mgr, monkeypatch):
    mgr.zones = {
        "lab": make_zone("lab", vlan_id=40, interface_name="eth1.40"),
        "iot": make_zone("iot", vlan_id=30, interface_name="enx001122334.30"),
    }
    mgr._interface_svc = SimpleNamespace(vlan_base_interface="eth1")
    _base(monkeypatch, ENX)

    changed = await mgr.reconcile_vlan_base_names()

    assert changed == ["lab"]
    assert mgr.zones["lab"].interface_name == "enx001122334.40"
    assert mgr.vlan_base_interface == ENX
    assert mgr._interface_svc.vlan_base_interface == ENX
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_awaited_once_with(
        mgr.zones["lab"]
    )


async def test_vlan_base_names_leave_other_shapes_alone(mgr, monkeypatch):
    mgr.zones = {
        "trunk": make_zone("trunk", vlan_id=40, interface_name="p334455.40"),
        "odd": make_zone("odd", vlan_id=41, interface_name="br-odd"),
    }
    _base(monkeypatch, ENX)
    assert await mgr.reconcile_vlan_base_names() == []
    assert mgr.zones["trunk"].interface_name == "p334455.40"


async def test_vlan_base_unreadable_keeps_the_known_name(mgr, monkeypatch):
    mgr.zones = {"lab": make_zone("lab", vlan_id=40, interface_name="eth1.40")}
    _base(monkeypatch, "")
    assert await mgr.reconcile_vlan_base_names() == []
    assert mgr.vlan_base_interface == "eth1"


async def test_flat_mode_never_renames(mgr, monkeypatch):
    mgr._topology = NetworkTopology.FLAT_NETWORK
    mgr.zones = {"lab": make_zone("lab", vlan_id=40, interface_name="eth1.40")}
    _base(monkeypatch, ENX)
    assert await mgr.reconcile_vlan_base_names() == []


async def test_loading_zones_in_vlan_mode_repairs_a_renamed_base(mgr, monkeypatch):
    mgr.zones = {"lab": make_zone("lab", vlan_id=40, interface_name="eth1.40")}
    _base(monkeypatch, ENX)
    await mgr._adapt_zones_to_topology()
    assert mgr.zones["lab"].interface_name == "enx001122334.40"
    mgr._persistence_svc.sync_zone_to_file_and_redis.assert_awaited()


async def test_trunk_vlan_id_of_another_zone_is_taken(mgr):
    mgr.conf["PORT_TRUNK_CONFIG"] = "aa:bb:cc:dd:ee:ff=native:lan;tagged:iot/40"
    zone = make_zone(
        "lab",
        vlan_id=40,
        subnet="10.40.0.0/24",
        dhcp_range_start="10.40.0.100",
        dhcp_range_end="10.40.0.200",
    )
    with pytest.raises(ValidationError, match="trunk port aa:bb:cc:dd:ee:ff"):
        await mgr._validate_zone_config(
            zone, check_subnet_overlap=False, check_trunk_vlans=True
        )
    await mgr._validate_zone_config(zone, check_subnet_overlap=False)
    mgr.conf["PORT_TRUNK_CONFIG"] = "aa:bb:cc:dd:ee:ff=native:lan;tagged:lab/40"
    await mgr._validate_zone_config(
        zone, check_subnet_overlap=False, check_trunk_vlans=True
    )


async def test_admin_create_checks_trunk_vlan_ids(mgr):
    mgr.conf["PORT_TRUNK_CONFIG"] = "aa:bb:cc:dd:ee:ff=native:lan;tagged:iot/42"
    zone = make_zone(
        "lab",
        vlan_id=42,
        subnet="10.42.0.0/24",
        dhcp_range_start="10.42.0.100",
        dhcp_range_end="10.42.0.200",
    )
    with pytest.raises(ValidationError, match="VLAN ID 42"):
        await mgr.create_zone(zone, check_subnet_overlap=True)
    mgr._interface_svc.create_bridge.assert_not_awaited()


@pytest.fixture
def consumers(monkeypatch):
    fw = SimpleNamespace(
        enabled=True,
        refresh_household_zone_inputs=AsyncMock(),
        refresh_dns_zone_inputs=AsyncMock(),
    )
    reapply = MagicMock()
    monkeypatch.setattr("api.network.firewall.firewall_manager", fw)
    monkeypatch.setattr("api.auth.roles.store.schedule_dns_reapply", reapply)
    return SimpleNamespace(fw=fw, reapply=reapply)


async def test_runtime_zone_create_refreshes_household_ports_and_dns(
    mgr, monkeypatch, consumers
):
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", fake_dns_filter())
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator", fake_switch()
    )
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    mgr._zone_set_live = True
    zone = make_zone(
        "lab",
        vlan_id=42,
        subnet="10.42.0.0/24",
        dhcp_range_start="10.42.0.100",
        dhcp_range_end="10.42.0.200",
    )

    assert await mgr.create_zone(zone) is True

    consumers.fw.refresh_household_zone_inputs.assert_awaited_once()
    consumers.fw.refresh_dns_zone_inputs.assert_awaited_once()
    consumers.reapply.assert_called_once_with("zone-created:lab")


async def test_boot_zone_create_leaves_it_to_the_full_apply(
    mgr, monkeypatch, consumers
):
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", fake_dns_filter())
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator", fake_switch()
    )
    mgr._verify_gateway_ip = AsyncMock()
    mgr._verify_gateway_ipv6 = AsyncMock()
    zone = make_zone(
        "lab",
        vlan_id=42,
        subnet="10.42.0.0/24",
        dhcp_range_start="10.42.0.100",
        dhcp_range_end="10.42.0.200",
    )
    assert await mgr.create_zone(zone) is True
    consumers.fw.refresh_household_zone_inputs.assert_not_awaited()
    consumers.fw.refresh_dns_zone_inputs.assert_not_awaited()
    consumers.reapply.assert_not_called()


async def test_runtime_zone_delete_refreshes_too(mgr, monkeypatch, consumers):
    monkeypatch.setattr("api.network.dns_filter.dns_filter_manager", fake_dns_filter())
    monkeypatch.setattr(
        "api.network.switch.orchestrator.switch_orchestrator", fake_switch()
    )
    monkeypatch.setattr("api.network.ports.zones.ports_using_zone", lambda zone_id: [])
    mgr._zone_set_live = True
    mgr.zones["lab"] = make_zone("lab", vlan_id=42, inter_zone_access={})
    mgr._device_svc.get_zone_devices = AsyncMock(return_value=[])

    ok, _ = await mgr.delete_zone("lab")

    assert ok is True
    consumers.fw.refresh_household_zone_inputs.assert_awaited_once()
    consumers.fw.refresh_dns_zone_inputs.assert_awaited_once()
    consumers.reapply.assert_called_once_with("zone-deleted:lab")


async def test_consumer_failures_never_fail_the_zone(mgr, monkeypatch):
    fw = SimpleNamespace(
        enabled=True,
        refresh_household_zone_inputs=AsyncMock(side_effect=RuntimeError("fw")),
    )
    monkeypatch.setattr("api.network.firewall.firewall_manager", fw)
    monkeypatch.setattr(
        "api.auth.roles.store.schedule_dns_reapply",
        MagicMock(side_effect=RuntimeError("dns")),
    )
    mgr._zone_set_live = True
    await mgr._refresh_zone_set_consumers("zone-created:x")
    fw.refresh_household_zone_inputs.assert_awaited_once()


def test_schedule_tick_hashes_the_zone_set(monkeypatch):
    se = importlib.import_module("api.network.dns_filter.schedule_evaluator")

    zm = SimpleNamespace(zones={"trusted": make_zone("trusted")})
    monkeypatch.setattr("api.network.zones.manager.zone_manager", zm)
    before = se.hash_active_set(se.zone_set_signature())
    zm.zones["lab"] = make_zone("lab", vlan_id=42, subnet="10.42.0.0/24")
    after = se.hash_active_set(se.zone_set_signature())
    assert before != after
    zm.zones["lab"].subnet = "10.43.0.0/24"
    assert se.hash_active_set(se.zone_set_signature()) != after


def test_schedule_tick_without_a_zone_manager_adds_nothing(monkeypatch):
    se = importlib.import_module("api.network.dns_filter.schedule_evaluator")

    monkeypatch.setattr("api.network.zones.manager.zone_manager", None)
    assert se.zone_set_signature() == set()


@pytest.fixture
def fixed(monkeypatch):
    table: dict[str, tuple[str, str]] = {}

    async def port_fixed_zone(mac):
        return table.get(mac)

    monkeypatch.setattr(bridge_zone, "port_fixed_zone", port_fixed_zone)
    return table


async def test_the_deleted_zone_no_longer_fixes_its_devices(fixed):
    fixed["aa:bb:cc:dd:ee:01"] = ("lab", "br-lab")
    with pytest.raises(bridge_zone.PortFixedZoneError):
        await bridge_zone.check_zone_allowed("aa:bb:cc:dd:ee:01", "trusted")
    await bridge_zone.check_zone_allowed(
        "aa:bb:cc:dd:ee:01", "trusted", departing_zone="lab"
    )
    fixed["aa:bb:cc:dd:ee:01"] = ("iot", "br-iot")
    with pytest.raises(bridge_zone.PortFixedZoneError):
        await bridge_zone.check_zone_allowed(
            "aa:bb:cc:dd:ee:01", "trusted", departing_zone="lab"
        )


@pytest.fixture
def svc(monkeypatch):
    monkeypatch.setattr(dsvc, "db", ScanDb())
    monkeypatch.setattr(dsvc, "audit_logger", MagicMock(log_security_event=AsyncMock()))
    zones = {z: make_zone(z) for z in ("trusted", "iot", "isolation", "lab")}
    service = dsvc.DeviceService(zones, firewall_svc=MagicMock())
    service.assign_device_to_zone = AsyncMock()
    service.assign_device_by_certificate = AsyncMock()
    return service


async def test_migration_passes_the_departing_zone(svc, fixed):
    fixed["aa:bb:cc:dd:ee:01"] = ("lab", "br-lab")
    devices = [make_assignment("aa:bb:cc:dd:ee:01", zone_id="lab")]
    await svc.migrate_zone_devices(devices, "trusted", "admin", source_zone_id="lab")
    svc.assign_device_to_zone.assert_awaited_once()
    assert svc.assign_device_to_zone.await_args.kwargs["departing_zone"] == "lab"


async def test_migration_refuses_before_moving_anyone(svc, fixed):
    fixed["aa:bb:cc:dd:ee:02"] = ("iot", "br-iot")
    devices = [
        make_assignment("aa:bb:cc:dd:ee:01", zone_id="lab"),
        make_assignment("aa:bb:cc:dd:ee:02", zone_id="lab"),
    ]
    with pytest.raises(ValidationError):
        await svc.migrate_zone_devices(
            devices, "trusted", "admin", source_zone_id="lab"
        )
    svc.assign_device_to_zone.assert_not_awaited()


async def test_zone_delete_with_a_refused_device_changes_nothing(mgr, monkeypatch):
    monkeypatch.setattr("api.network.ports.zones.ports_using_zone", lambda zone_id: [])
    mgr.zones["lab"] = make_zone("lab", vlan_id=42, inter_zone_access={})
    mgr._device_svc.get_zone_devices = AsyncMock(
        return_value=[make_assignment("aa:bb:cc:dd:ee:02", zone_id="lab")]
    )
    mgr._device_svc.migrate_zone_devices = AsyncMock(
        side_effect=bridge_zone.PortFixedZoneError(
            "aa:bb:cc:dd:ee:02", "trusted", "iot", "br-iot"
        )
    )
    with pytest.raises(ValidationError):
        await mgr.delete_zone("lab", target_zone_id="trusted")
    assert "lab" in mgr.zones
    mgr._firewall_svc.remove_zone_firewall_rules.assert_not_awaited()
    mgr._backup_svc.rollback_zone_deletion.assert_not_awaited()
