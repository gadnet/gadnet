from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from api.admin.routes import switch as switch_routes
from api.network.ports import service as port_service
from api.network.ports import zones as zones_mod
from api.network.switch import orchestrator as orch_mod
from api.network.switch import overview as ov
from api.network.switch.models import SwitchInfo, SwitchVlan, VlanAssignment

pytestmark = pytest.mark.asyncio

SWITCH_MAC = "AA:BB:CC:00:00:01"


class _NoDb:
    async def get(self, _key):
        return None

    async def set(self, *_a, **_k):
        return True


def _port(name: str, mac: str) -> SimpleNamespace:
    return SimpleNamespace(name=name, mac=mac, master="br-lan")


@pytest.fixture
def router(monkeypatch):
    state = SimpleNamespace(port="eth1", vid=None)
    ports = [
        _port("eth1", "02:00:00:00:00:01"),
        _port("eth2", "02:00:00:00:00:02"),
        _port("eth3", "02:00:00:00:00:03"),
    ]

    async def attachment(ip):
        if state.port is None:
            return None
        return port_service.AdminAttachment(state.port, "br-lan", state.vid)

    async def snapshot():
        return ports, {"WAN_IFACE": "eth0"}, {}

    monkeypatch.setattr(port_service, "admin_attachment", attachment)
    monkeypatch.setattr(port_service, "snapshot", snapshot)
    monkeypatch.setattr(
        port_service, "effective_role", lambda port, **_k: f"role-of-{port.name}"
    )
    monkeypatch.setattr(
        zones_mod,
        "parse_all",
        lambda _raw: {"02:00:00:00:00:02": zones_mod.TrunkConfig(tagged={"iot": 10})},
    )
    monkeypatch.setattr("api.network.ports.store.read_conf", lambda _key: "")
    monkeypatch.setattr(
        "api.core.config.resolve_vlan_base_interface", lambda **_k: "eth1"
    )
    return state


async def test_base_trunk_carries_every_zone_vlan(router) -> None:
    found = await ov.router_port_of("192.168.1.2", {10, 20}, True)
    assert found["uplink"] == "trunk"
    assert found["carried_vlans"] == [10, 20]
    assert found["missing_vlans"] == []


async def test_per_port_trunk_missing_a_zone_is_partial(router) -> None:
    router.port = "eth2"
    found = await ov.router_port_of("192.168.1.2", {10, 20}, True)
    assert found["uplink"] == "partial"
    assert found["missing_vlans"] == [20]


async def test_plain_lan_port_is_not_a_trunk(router) -> None:
    router.port = "eth3"
    found = await ov.router_port_of("192.168.1.2", {10, 20}, True)
    assert found["uplink"] == "not_trunk"
    assert found["role"] == "role-of-eth3"


async def test_flat_mode_and_tagged_management_and_unseen(router) -> None:
    router.port = "eth3"
    assert (await ov.router_port_of("192.168.1.2", {10}, False))["uplink"] == "flat"
    router.vid = 99
    assert (await ov.router_port_of("192.168.1.2", {10}, True))["uplink"] == "tagged"
    router.port = None
    assert await ov.router_port_of("192.168.1.2", {10}, True) is None
    assert await ov.router_port_of(None, {10}, True) is None


async def test_overview_lists_switch_with_router_side(router, monkeypatch) -> None:
    info = SwitchInfo(ip="192.168.1.2", mac=SWITCH_MAC, model="GS108", ports=8)
    orchestrator = orch_mod.SwitchOrchestrator()
    orchestrator._switches[SWITCH_MAC] = info
    orchestrator._drivers[SWITCH_MAC] = object()  # type: ignore[assignment]
    monkeypatch.setattr(ov, "switch_orchestrator", orchestrator)
    monkeypatch.setattr(ov, "_vlan_mode", lambda: True)
    monkeypatch.setattr(
        ov, "zone_vlan_map", lambda: {"iot": {"vlan_id": 10, "name": "IoT"}}
    )

    async def own_map(_ip):
        return {"iot": {"vlan_id": 110, "name": "IoT"}}

    monkeypatch.setattr(ov, "switch_vlan_map", own_map)
    monkeypatch.setattr(ov, "auto_sync_allowed", lambda: False)

    async def uplink(mac):
        return orch_mod.UplinkState(detected=3, override=1)

    monkeypatch.setattr(orchestrator, "resolve_uplink", uplink)

    async def registered():
        return {SWITCH_MAC}

    monkeypatch.setattr(ov, "_registered_macs", registered)
    scan_started = asyncio.Event()
    finish_scan = asyncio.Event()

    async def scan():
        scan_started.set()
        await finish_scan.wait()
        return []

    monkeypatch.setattr(orch_mod.SwitchDiscovery, "scan", scan)
    orchestrator._initialized = True

    try:
        data = await asyncio.wait_for(ov.overview(), timeout=1)
        await asyncio.wait_for(scan_started.wait(), timeout=1)
        assert data["reconnecting"] is True
        task = orchestrator._reconnect_task
        assert task is not None and not task.done()
        assert orchestrator.refresh_connections_in_background() is True
        assert orchestrator._reconnect_task is task
        finish_scan.set()
        await asyncio.wait_for(task, timeout=1)
        assert (await ov.overview())["reconnecting"] is False
    finally:
        await orchestrator.shutdown()
    assert data["zones"] == [{"id": "iot", "name": "IoT", "vlan_id": 10}]
    row = data["switches"][0]
    assert row["connected"] is True
    assert row["added_by_address"] is True
    assert row["uses_password"] is True
    assert row["router_port"]["uplink"] == "trunk"
    assert row["uplink"]["effective"] == 1 and row["uplink_port"] == 1
    assert row["uplink"]["mismatch"] is True
    assert row["uplink"]["refusal"] == "uplink_mismatch"
    assert row["zones"] == [{"id": "iot", "name": "IoT", "vlan_id": 110}]
    assert row["save_required"] is False


def _routes_env(monkeypatch, uplink: dict | None) -> list:
    info = SwitchInfo(ip="192.168.1.2", mac=SWITCH_MAC, ports=8, uplink_port=1)
    writes: list = []

    class Orchestrator:
        async def get_all_switches(self):
            return [info]

        async def set_device_port_vlan(self, mac, port, vid):
            writes.append(("port", mac, port, vid))
            return True

        async def sync_zones_to_switch(self, zones=None, only=None):
            writes.append(("sync", only))
            return {only: True}

        async def sync_switch(self, mac, zones=None):
            writes.append(("sync", mac))
            return orch_mod.SyncReport(success=True, uplink={"effective": 1})

        async def resolve_uplink(self, mac):
            return orch_mod.UplinkState(override=1)

    async def allowed(*_a, **_k):
        return None

    async def vlan_map(_ip):
        return {"iot": {"vlan_id": 10, "name": "IoT"}}

    async def router_port(*_a, **_k):
        return uplink

    monkeypatch.setattr(switch_routes, "switch_orchestrator", Orchestrator())
    monkeypatch.setattr(switch_routes, "_require_fresh_proof", allowed)
    monkeypatch.setattr(switch_routes, "_refuse_admin_behind_switch", allowed)
    monkeypatch.setattr(
        switch_routes, "_refuse_unserved_vlan", lambda _v, _m=None: None
    )
    monkeypatch.setattr(switch_routes, "switch_vlan_map", vlan_map)
    monkeypatch.setattr(ov, "router_port_of", router_port)
    monkeypatch.setattr(
        switch_routes, "zone_vlan_map", lambda: {"iot": {"vlan_id": 10, "name": "IoT"}}
    )
    return writes


def _uplink(kind: str, missing: list[int] | None = None) -> dict:
    return {"name": "eth3", "uplink": kind, "missing_vlans": missing or []}


async def _move(port: int, vid: int):
    return await switch_routes.set_port_vlan(
        SWITCH_MAC,
        port,
        switch_routes.PortVlanRequest(vlan_id=vid),
        SimpleNamespace(),
        current_user=SimpleNamespace(username="boss"),
    )


async def test_port_move_refused_behind_a_lan_port(monkeypatch) -> None:
    writes = _routes_env(monkeypatch, _uplink("not_trunk"))
    with pytest.raises(HTTPException) as err:
        await _move(3, 10)
    assert err.value.status_code == 409
    assert err.value.detail["code"] == "switch.error.router_port_not_trunk"
    assert writes == []


async def test_port_move_refused_for_a_vlan_the_trunk_misses(monkeypatch) -> None:
    writes = _routes_env(monkeypatch, _uplink("partial", [20]))
    with pytest.raises(HTTPException) as err:
        await _move(3, 20)
    assert err.value.status_code == 409
    await _move(3, 10)
    assert writes == [("port", SWITCH_MAC, 3, 10)]


async def test_port_move_allowed_when_router_port_unknown(monkeypatch) -> None:
    writes = _routes_env(monkeypatch, None)
    await _move(3, 10)
    assert writes == [("port", SWITCH_MAC, 3, 10)]


async def test_port_out_of_range_and_uplink_refused(monkeypatch) -> None:
    writes = _routes_env(monkeypatch, _uplink("trunk"))
    with pytest.raises(HTTPException) as err:
        await _move(9, 10)
    assert err.value.status_code == 422
    with pytest.raises(HTTPException) as err:
        await _move(1, 10)
    assert err.value.status_code == 409
    assert err.value.detail["code"] == "switch.error.uplink_port"
    assert writes == []


async def test_sync_writes_only_the_chosen_switch(monkeypatch) -> None:
    writes = _routes_env(monkeypatch, _uplink("partial", [20]))
    await switch_routes.sync_switch_vlans(
        SWITCH_MAC, SimpleNamespace(), current_user=SimpleNamespace(username="boss")
    )
    assert writes == [("sync", SWITCH_MAC)]


async def test_sync_refused_behind_a_lan_port(monkeypatch) -> None:
    writes = _routes_env(monkeypatch, _uplink("not_trunk"))
    with pytest.raises(HTTPException) as err:
        await switch_routes.sync_switch_vlans(
            SWITCH_MAC, SimpleNamespace(), current_user=SimpleNamespace(username="boss")
        )
    assert err.value.status_code == 409
    assert writes == []


async def test_orchestrator_sync_only_touches_one_switch(monkeypatch) -> None:
    calls: list[str] = []

    class Driver:
        SAVES_CONFIG = True

        def __init__(self, name):
            self.name = name

        async def find_port_for_macs(self, macs):
            return 1

        async def get_vlans(self):
            calls.append(self.name)
            return [SwitchVlan(vlan_id=1, ports=[VlanAssignment(port=1)])]

        async def get_port_status(self):
            return []

        async def create_vlan(self, vid, name, tagged_ports=()):
            return True

        async def set_port_vlan(self, port, vid, tagged):
            return True

        async def apply_config(self):
            return True

    async def macs():
        return {"02:00:00:00:00:01"}

    async def no_record(_mac):
        return {}

    monkeypatch.setattr(orch_mod, "router_macs", macs)
    monkeypatch.setattr(orch_mod.assignments, "ports_of", no_record)
    monkeypatch.setattr(orch_mod, "db", _NoDb())
    orchestrator = orch_mod.SwitchOrchestrator()
    for mac, name in ((SWITCH_MAC, "a"), ("AA:BB:CC:00:00:02", "b")):
        orchestrator._switches[mac] = SwitchInfo(ip="192.168.1.2", mac=mac)
        orchestrator._drivers[mac] = Driver(name)  # type: ignore[assignment]
    result = await orchestrator.sync_zones_to_switch(
        {"iot": {"vlan_id": 10, "name": "IoT"}}, only=SWITCH_MAC.lower()
    )
    assert result == {SWITCH_MAC: True}
    assert calls == ["a"]


async def test_inventory_displays_known_dhcp_model_without_a_driver(monkeypatch):
    from api.network.infrastructure.lease_lookup import LeaseEntry
    from api.network.switch import inventory

    mac = "6c:4c:bc:00:53:30"
    other = "6c:4c:bc:00:53:31"
    monkeypatch.setattr(
        inventory, "learned_ports", lambda _: {mac: "eth1", other: "eth2"}
    )
    monkeypatch.setattr(inventory, "lease_file_candidates", lambda: ("leases",))
    monkeypatch.setattr(inventory, "on_management_network", lambda ip, _: True)

    async def read(*args, **kwargs):
        return [
            LeaseEntry(mac, "192.168.1.48", "TL-SG105E", None),
            LeaseEntry(other, "192.168.1.49", "ordinary-tp-link", None),
        ]

    monkeypatch.setattr(inventory, "read_lease_file", read)
    (observed,) = await inventory.switch_inventory([])
    assert observed.mac == mac.upper()
    assert observed.router_port == "eth1"
    assert observed.ports == 5
    assert not observed.connected
