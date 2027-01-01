from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import Any

import pytest

from api.core.exceptions import ValidationError
from api.network.ports import service, store
from api.network.ports import zones as zones_mod
from api.network.ports.inventory import Port

MAC = "00:e0:4c:68:00:01"
ZONES = {
    "iot": {"id": "iot", "name": "IoT", "bridge": "br-iot", "vlan_id": 30},
    "guest": {"id": "guest", "name": "Guest", "bridge": "br-guest", "vlan_id": 20},
}


@pytest.fixture
def svc(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {
        "pins": {},
        "trunk": "",
        "roles": {"WAN_IFACE": "eth0"},
        "base": "",
    }
    port = Port(name="eth2", mac=MAC, bus="usb", carrier=True, master="br-lan")

    async def snapshot() -> Any:
        return [port], dict(state["roles"]), dict(state["pins"])

    async def write_pins(pins: dict[str, str]) -> None:
        state["pins"] = pins

    async def write_conf(key: str, value: str) -> None:
        state["trunk"] = value

    def write_config_batch(values: dict[str, str]) -> None:
        state["trunk"] = values[zones_mod.TRUNK_KEY]
        state["pins"] = store.parse_pins(values[store.PINS_KEY])

    async def nothing(*_a: Any, **_k: Any) -> Any:
        return None

    async def reconcile() -> list[str]:
        return []

    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(store, "write_pins", write_pins)
    monkeypatch.setattr(store, "read_pins", lambda: dict(state["pins"]))
    monkeypatch.setattr(store, "write_conf", write_conf)
    monkeypatch.setattr(store, "_set_system_values", write_config_batch)
    monkeypatch.setattr(store, "read_conf", lambda key: state["trunk"])
    monkeypatch.setattr(store, "forget", nothing)
    monkeypatch.setattr(service, "admin_attachment", nothing)
    monkeypatch.setattr(service, "reconcile_layout", reconcile)
    monkeypatch.setattr(zones_mod, "vlan_mode", lambda: True)
    monkeypatch.setattr(zones_mod, "zones", lambda: dict(ZONES))
    monkeypatch.setattr(service, "resolve_vlan_base_interface", lambda: state["base"])
    monkeypatch.setattr(
        service,
        "_get_system_value",
        lambda key, default=None: state.get(key, default),
    )
    state["port"] = port
    return state


@pytest.mark.asyncio
async def test_second_vlan_base_is_refused(svc: dict[str, Any]) -> None:
    svc["roles"]["TRUNK_INTERFACE"] = "eth1"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(MAC, "trunk")
    assert err.value.code == "ports.error.trunk_base_taken"


@pytest.mark.asyncio
async def test_pinned_vlan_base_elsewhere_refuses_a_second(svc: dict[str, Any]) -> None:
    svc["VLAN_BASE_INTERFACE"] = "eth1"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(MAC, "trunk")
    assert err.value.code == "ports.error.trunk_base_taken"


@pytest.mark.asyncio
async def test_first_vlan_base_is_accepted(svc: dict[str, Any]) -> None:
    result = await service.set_role(MAC, "trunk")
    assert svc["pins"] == {MAC: "trunk"} and result["restart_required"]


@pytest.mark.asyncio
async def test_trunk_layout_on_the_vlan_base_port_is_refused(
    svc: dict[str, Any],
) -> None:
    svc["base"] = "eth2"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_trunk(MAC, native="lan", tagged={"iot": None})
    assert err.value.code == "ports.error.vlan_base_port"


@pytest.mark.asyncio
async def test_new_zone_tagged_on_a_lan_port_keeps_the_lan_untagged(
    svc: dict[str, Any],
) -> None:
    svc["pins"] = {MAC: "lan"}
    result = await service.add_tagged_zone(MAC, "iot")
    assert result["trunk"] == {"native": "lan", "tagged": [{"zone": "iot", "vid": 30}]}


@pytest.mark.asyncio
async def test_new_zone_tagged_on_a_new_port_opens_no_lan(svc: dict[str, Any]) -> None:
    result = await service.add_tagged_zone(MAC, "iot")
    assert result["trunk"]["native"] == "none"


@pytest.mark.asyncio
async def test_new_zone_tagged_keeps_the_existing_layout(
    svc: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    svc["pins"] = {MAC: "trunk"}
    svc["trunk"] = f"{MAC}=native:guest;tagged:iot/31"
    zones = dict(ZONES)
    zones["cam"] = {"id": "cam", "name": "Cam", "bridge": "br-cam", "vlan_id": 40}
    monkeypatch.setattr(zones_mod, "zones", lambda: zones)
    result = await service.add_tagged_zone(MAC, "cam")
    assert result["trunk"] == {
        "native": "guest",
        "tagged": [{"zone": "cam", "vid": 40}, {"zone": "iot", "vid": 31}],
    }


def test_ports_using_zone_reads_pins_and_trunks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        store,
        "read_pins",
        lambda: {"aa:aa:aa:aa:aa:01": "zone:iot", "aa:aa:aa:aa:aa:02": "lan"},
    )
    monkeypatch.setattr(
        store,
        "read_conf",
        lambda key: "aa:aa:aa:aa:aa:03=native:none;tagged:iot/30 "
        "aa:aa:aa:aa:aa:04=native:iot;tagged:guest/20 "
        "aa:aa:aa:aa:aa:05=native:lan;tagged:guest/20",
    )
    assert zones_mod.ports_using_zone("iot") == [
        "aa:aa:aa:aa:aa:01",
        "aa:aa:aa:aa:aa:03",
        "aa:aa:aa:aa:aa:04",
    ]
    assert zones_mod.ports_using_zone("cam") == []


async def test_suggestion_skips_used_vlans_and_subnets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.core import config
    from api.network.zones import manager

    known = {
        "a": {"id": "a", "vlan_id": 2, "subnet": "192.168.3.0/24"},
        "b": {"id": "b", "vlan_id": 3, "subnet": "192.168.2.0/24"},
    }
    monkeypatch.setattr(zones_mod, "zones", lambda: known)
    monkeypatch.setattr(store, "read_conf", lambda key: f"{MAC}=native:none;tagged:a/4")
    monkeypatch.setattr(manager, "_wan_ipv4_networks", lambda: ["192.168.5.7/24"])
    monkeypatch.setattr(
        config,
        "_get_system_value",
        lambda key, default=None: {
            "ROUTER_SUBNET": "192.168.0.0/23",
            "SETUP_AP_SUBNET": "192.168.100.0/24",
        }.get(key, default),
    )
    s = await zones_mod.suggest_segment()
    assert s["vlan_id"] == 5
    assert s["subnet"] == "192.168.4.0/24"
    assert s["gateway"] == "192.168.4.1"
    assert (s["dhcp_range_start"], s["dhcp_range_end"]) == (
        "192.168.4.100",
        "192.168.4.200",
    )


async def test_suggestion_subnet_follows_a_free_vlan_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.core import config
    from api.network.zones import manager

    known = {
        f"z{v}": {"id": f"z{v}", "vlan_id": v, "subnet": None} for v in range(2, 40)
    }
    monkeypatch.setattr(zones_mod, "zones", lambda: known)
    monkeypatch.setattr(store, "read_conf", lambda key: "")
    monkeypatch.setattr(manager, "_wan_ipv4_networks", list)
    monkeypatch.setattr(config, "_get_system_value", lambda key, default=None: "")
    s = await zones_mod.suggest_segment()
    assert (s["vlan_id"], s["subnet"]) == (40, "192.168.40.0/24")


async def test_suggestion_route_snapshots_config_before_worker_read(monkeypatch):
    from api.admin.routes import ports
    from api.core import config
    from api.network.zones import manager

    event_loop_thread = threading.get_ident()
    reads = []

    def snapshot_zones():
        assert threading.get_ident() == event_loop_thread
        reads.append("zones")
        return {"iot": {"vlan_id": 2, "subnet": "192.168.3.0/24"}}

    def read_trunks(key):
        assert key == zones_mod.TRUNK_KEY
        assert threading.get_ident() == event_loop_thread
        reads.append("trunks")
        return ""

    def read_wan():
        assert threading.get_ident() != event_loop_thread
        reads.append("WAN")
        return ["192.168.4.9/24"]

    monkeypatch.setattr(zones_mod, "zones", snapshot_zones)
    monkeypatch.setattr(store, "read_conf", read_trunks)
    monkeypatch.setattr(manager, "_wan_ipv4_networks", read_wan)
    monkeypatch.setattr(config, "_get_system_value", lambda key, default=None: "")

    suggestion = await ports.suggest_segment()

    assert reads == ["zones", "trunks", "WAN"]
    assert suggestion.vlan_id == 3
    assert suggestion.subnet == "192.168.2.0/24"


def _manager(monkeypatch: pytest.MonkeyPatch, flat: bool = False) -> Any:
    from api.network.zones import manager as manager_mod
    from api.network.zones.models import NetworkTopology

    mgr = manager_mod.ZoneManager.__new__(manager_mod.ZoneManager)
    mgr._topology = (
        NetworkTopology.FLAT_NETWORK if flat else NetworkTopology.VLAN_MANAGED
    )
    mgr.zones = {
        "iot": SimpleNamespace(zone_id="iot", subnet="192.168.30.0/24"),
    }
    monkeypatch.setattr(
        manager_mod,
        "_get_system_value",
        lambda key, default=None: {
            "ROUTER_SUBNET": "192.168.1.0/24",
            "SETUP_AP_SUBNET": "192.168.100.0/24",
        }.get(key, default),
    )
    monkeypatch.setattr(
        manager_mod, "_wan_ipv4_networks", lambda: ["10.0.0.5/255.0.0.0"]
    )
    return mgr


@pytest.mark.parametrize(
    ("subnet", "hit"),
    [
        ("192.168.30.128/25", "zone 'iot'"),
        ("192.168.0.0/16", "zone 'iot'"),
        ("192.168.1.0/24", "the LAN"),
        ("192.168.100.0/24", "the Setup AP"),
        ("10.20.0.0/16", "the WAN"),
    ],
)
async def test_overlapping_subnet_is_refused(
    monkeypatch: pytest.MonkeyPatch, subnet: str, hit: str
) -> None:
    mgr = _manager(monkeypatch)
    zone = SimpleNamespace(zone_id="cam", subnet=subnet)
    with pytest.raises(ValidationError) as err:
        await mgr._check_subnet_overlap(zone)
    assert hit in str(err.value)


async def test_free_subnet_and_flat_mode_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    await _manager(monkeypatch)._check_subnet_overlap(
        SimpleNamespace(zone_id="cam", subnet="192.168.40.0/24")
    )
    await _manager(monkeypatch)._check_subnet_overlap(
        SimpleNamespace(zone_id="iot", subnet="192.168.30.0/24")
    )
    await _manager(monkeypatch, flat=True)._check_subnet_overlap(
        SimpleNamespace(zone_id="cam", subnet="192.168.1.0/24")
    )


async def test_wan_overlap_checks_addresses_in_worker_thread(monkeypatch):
    from api.network.zones import manager as manager_mod

    mgr = _manager(monkeypatch)
    main_thread = threading.get_ident()
    threads = []

    def read_wan_networks():
        threads.append(threading.get_ident())
        return ["10.0.0.5/255.0.0.0"]

    monkeypatch.setattr(manager_mod, "_wan_ipv4_networks", read_wan_networks)
    with pytest.raises(ValidationError, match="overlaps the WAN"):
        await mgr._check_subnet_overlap(
            SimpleNamespace(zone_id="cam", subnet="10.20.0.0/16")
        )
    assert len(threads) == 1 and threads[0] != main_thread


async def test_local_subnet_overlap_skips_wan_read(monkeypatch):
    from api.network.zones import manager as manager_mod

    mgr = _manager(monkeypatch)

    def read_wan_networks():
        pytest.fail("Local overlap is sufficient to reject the subnet")

    monkeypatch.setattr(manager_mod, "_wan_ipv4_networks", read_wan_networks)
    with pytest.raises(ValidationError, match="overlaps the LAN"):
        await mgr._check_subnet_overlap(
            SimpleNamespace(zone_id="cam", subnet="192.168.1.0/24")
        )


@pytest.mark.asyncio
async def test_zone_with_ports_cannot_be_deleted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mgr = _manager(monkeypatch)
    mgr.DEFAULT_ZONE_IDS = ()
    mgr._get_zone_or_raise = lambda zone_id: mgr.zones[zone_id]
    monkeypatch.setattr(zones_mod, "ports_using_zone", lambda zone_id: [MAC])
    with pytest.raises(ValidationError) as err:
        await mgr._validate_zone_deletion("iot")
    assert MAC in str(err.value)
    monkeypatch.setattr(zones_mod, "ports_using_zone", lambda zone_id: [])
    await mgr._validate_zone_deletion("iot")


class _FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.data[key] = value
        return True


@pytest.fixture
def bridges(monkeypatch: pytest.MonkeyPatch) -> _FakeDB:
    from api.network.zones import bridge_zone
    from api.network.zones import manager as manager_mod

    fake = _FakeDB()
    monkeypatch.setattr(bridge_zone, "db", fake)
    zm = SimpleNamespace(
        _is_flat_mode=lambda: False,
        zones={
            "iot": SimpleNamespace(bridge_name="br-iot"),
            "isolation": SimpleNamespace(bridge_name="br-isolation"),
        },
    )
    monkeypatch.setattr(manager_mod, "zone_manager", zm)
    monkeypatch.setattr(
        bridge_zone, "_get_system_value", lambda key, default=None: "br-lan"
    )
    return fake


@pytest.mark.asyncio
async def test_lease_on_a_zone_bridge_fixes_the_zone(bridges: _FakeDB) -> None:
    from api.network.zones import bridge_zone

    await bridge_zone.record_lease_interface("AA:BB:CC:00:00:01", "br-iot")
    assert await bridge_zone.port_fixed_zone("aa:bb:cc:00:00:01") == ("iot", "br-iot")
    await bridge_zone.check_zone_allowed("aa:bb:cc:00:00:01", "isolation")
    await bridge_zone.check_zone_allowed("aa:bb:cc:00:00:01", "iot")
    with pytest.raises(bridge_zone.PortFixedZoneError) as err:
        await bridge_zone.check_zone_allowed("aa:bb:cc:00:00:01", "trusted")
    assert (err.value.fixed_zone, err.value.bridge) == ("iot", "br-iot")


@pytest.mark.asyncio
async def test_lan_bridge_and_unknown_interfaces_fix_nothing(bridges: _FakeDB) -> None:
    from api.network.zones import bridge_zone

    for iface in ("br-lan", "unknown", "", None, "bad name;rm"):
        await bridge_zone.record_lease_interface("aa:bb:cc:00:00:02", iface)
        await bridge_zone.check_zone_allowed("aa:bb:cc:00:00:02", "trusted")
    assert await bridge_zone.port_fixed_zone("aa:bb:cc:00:00:02") is None


@pytest.mark.asyncio
async def test_flat_mode_fixes_nothing(
    bridges: _FakeDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.network.zones import bridge_zone
    from api.network.zones import manager as manager_mod

    manager_mod.zone_manager._is_flat_mode = lambda: True
    await bridge_zone.record_lease_interface("aa:bb:cc:00:00:03", "br-iot")
    assert await bridge_zone.port_fixed_zone("aa:bb:cc:00:00:03") is None


@pytest.mark.asyncio
async def test_isolated_device_behind_a_zone_bridge_is_not_released(
    bridges: _FakeDB, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.network.infrastructure import dhcp_events
    from api.network.zones import bridge_zone

    await bridge_zone.record_lease_interface("aa:bb:cc:00:00:04", "br-iot")
    handler = dhcp_events.DHCPEventHandler.__new__(dhcp_events.DHCPEventHandler)
    monkeypatch.setattr(dhcp_events, "db", bridges)
    released: list[str] = []

    async def release(mac: str, ip: str, zone: str) -> None:
        released.append(mac)

    async def find_zone(mac: str) -> str:
        return "isolation"

    async def in_range(ip: str, zone: str) -> bool:
        return False

    async def admin_configured() -> bool:
        return True

    from api.core import admin_state

    monkeypatch.setattr(admin_state, "is_admin_configured", admin_configured)
    monkeypatch.setattr(handler, "_trigger_wrong_ip_release", release, raising=False)
    monkeypatch.setattr(handler, "_find_zone_for_mac", find_zone, raising=False)
    monkeypatch.setattr(handler, "_is_ip_in_zone_range", in_range, raising=False)
    await handler._auto_isolate_device("aa:bb:cc:00:00:04", "192.168.30.120", None)
    assert released == []

    await bridge_zone.record_lease_interface("aa:bb:cc:00:00:04", "br-lan")

    async def not_in_lease(*_a: Any) -> bool:
        return False

    monkeypatch.setattr(
        handler, "_lease_already_in_zone_range", not_in_lease, raising=False
    )
    await handler._auto_isolate_device("aa:bb:cc:00:00:04", "192.168.1.120", None)
    assert released == ["aa:bb:cc:00:00:04"]


@pytest.mark.asyncio
async def test_vlan_base_cannot_become_an_access_port(svc: dict[str, Any]) -> None:
    svc["base"] = "eth2"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(MAC, "zone", zone_id="iot")
    assert err.value.code == "ports.error.vlan_base_port"
    assert svc["pins"] == {}
