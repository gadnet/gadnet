from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import pytest

from api.network.ports import layout, service, store
from api.network.ports import zones as zones_mod
from api.network.ports.inventory import Port

ZONES = {
    "iot": {"id": "iot", "name": "IoT", "bridge": "br-iot", "vlan_id": 30},
    "guest": {"id": "guest", "name": "Guest", "bridge": "br-guest", "vlan_id": 20},
}


def test_trunk_round_trip() -> None:
    cfg = zones_mod.TrunkConfig(native="guest", tagged={"iot": 31})
    raw = "AA:BB:CC:DD:EE:01=" + zones_mod.format_trunk_value(cfg)
    assert zones_mod.parse_all(raw) == {"aa:bb:cc:dd:ee:01": cfg}


@pytest.mark.parametrize(
    "cfg",
    [
        zones_mod.TrunkConfig(
            native="lan", tagged={"iot": 30, "guest": 30}
        ),
        zones_mod.TrunkConfig(native="iot", tagged={"iot": 30}),
        zones_mod.TrunkConfig(native="lan", tagged={}),
        zones_mod.TrunkConfig(native="lan", tagged={"iot": 4095}),
    ],
)
def test_invalid_trunks(cfg: zones_mod.TrunkConfig) -> None:
    with pytest.raises(ValueError):
        zones_mod.validate_trunk(cfg)


def test_subif_name_fits_the_kernel_limit() -> None:
    name = zones_mod.subif_name("00:e0:4c:68:00:01", 4094)
    assert name == "p680001.4094" and len(name) <= 15


def test_zone_pins_parse() -> None:
    pins = store.parse_pins(
        "aa:aa:aa:aa:aa:01=zone:iot aa:aa:aa:aa:aa:02=zone:Bad! aa:aa:aa:aa:aa:03=lan"
    )
    assert pins == {"aa:aa:aa:aa:aa:01": "zone:iot", "aa:aa:aa:aa:aa:03": "lan"}
    assert store.zone_of("zone:iot") == "iot" and store.zone_of("lan") is None


P = Port(name="eth2", mac="00:e0:4c:68:00:01", bus="usb", carrier=True)


def test_plan_access_port() -> None:
    plan = layout.plan_port(
        P, "zone:iot", None, lan_bridge="br-lan", vlan=True, zone_info=ZONES
    )
    assert plan.master == "br-iot" and plan.subifs == {}


def test_plan_access_port_in_flat_mode_is_detached() -> None:
    plan = layout.plan_port(
        P, "zone:iot", None, lan_bridge="br-lan", vlan=False, zone_info={}
    )
    assert plan.master == ""


def test_plan_trunk() -> None:
    cfg = zones_mod.TrunkConfig(native="none", tagged={"iot": 31, "guest": 20})
    plan = layout.plan_port(
        P, "trunk", cfg, lan_bridge="br-lan", vlan=True, zone_info=ZONES
    )
    assert plan.master == ""
    assert plan.subifs == {"p680001.31": (31, "br-iot"), "p680001.20": (20, "br-guest")}


def test_plan_base_trunk_and_unpinned() -> None:
    assert (
        layout.plan_port(
            P, "trunk", None, lan_bridge="br-lan", vlan=True, zone_info=ZONES
        ).master
        == "br-lan"
    )
    assert (
        layout.plan_port(
            P, None, None, lan_bridge="br-lan", vlan=True, zone_info=ZONES
        ).master
        is None
    )


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    state: dict[str, Any] = {"ip": [], "trunk_conf": "", "vlan": True}
    (tmp_path / "class" / "net" / "eth2").mkdir(parents=True)
    (tmp_path / "class" / "net" / "p680001.99").mkdir(parents=True)
    for bridge in ("br-iot", "br-guest"):
        (tmp_path / "class" / "net" / bridge).mkdir(parents=True)

    async def ip(*args: str) -> tuple[int, str]:
        state["ip"].append(args)
        return 0, ""

    monkeypatch.setattr(service, "_ip", ip)
    monkeypatch.setattr(zones_mod, "vlan_mode", lambda: state["vlan"])
    monkeypatch.setattr(zones_mod, "zones", lambda: ZONES)
    monkeypatch.setattr(store, "read_conf", lambda key: state["trunk_conf"])
    state["root"] = str(tmp_path)
    return state


@pytest.mark.asyncio
async def test_reconcile_moves_access_port_and_drops_stale_subif(
    fake: dict[str, Any],
) -> None:
    await layout.reconcile(
        [Port(name="eth2", mac=P.mac, bus="usb", master="br-lan")],
        {P.mac: "zone:iot"},
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
    )
    assert ("link", "set", "eth2", "master", "br-iot") in fake["ip"]
    assert ("link", "del", "p680001.99") in fake["ip"]


@pytest.mark.asyncio
async def test_reconcile_builds_trunk_subifs(fake: dict[str, Any]) -> None:
    fake["trunk_conf"] = f"{P.mac}=native:lan;tagged:iot/31"
    await layout.reconcile(
        [Port(name="eth2", mac=P.mac, bus="usb", master="br-lan")],
        {P.mac: "trunk"},
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
    )
    assert (
        "link",
        "add",
        "link",
        "eth2",
        "name",
        "p680001.31",
        "type",
        "vlan",
        "id",
        "31",
    ) in fake["ip"]
    assert ("link", "set", "p680001.31", "master", "br-iot") in fake["ip"]
    assert not any(
        c[:3] == ("link", "set", "eth2") and "master" in c for c in fake["ip"]
    )


@pytest.mark.asyncio
async def test_reconcile_never_touches_the_wan(fake: dict[str, Any]) -> None:
    await layout.reconcile(
        [Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin")],
        {"aa:aa:aa:aa:aa:01": "lan"},
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
    )
    assert not any("eth0" in call for call in fake["ip"])


@pytest.mark.asyncio
async def test_reconcile_refusal_is_not_reported_as_applied(fake, monkeypatch):
    async def refused(*args):
        return 1, "bridge missing"

    monkeypatch.setattr(service, "_ip", refused)
    with pytest.raises(service.PortRoleError):
        await layout.reconcile(
            [P],
            {P.mac: "zone:iot"},
            wan="eth0",
            lan_bridge="br-lan",
            sysfs_root=fake["root"],
        )


@pytest.mark.asyncio
async def test_replugged_disabled_port_stays_down(fake):
    await layout.reconcile(
        [P], {P.mac: "off"}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert ("link", "set", "eth2", "down") in fake["ip"]
    assert ("link", "set", "eth2", "up") not in fake["ip"]


@pytest.fixture
def svc(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {
        "pins": {},
        "trunk": "",
        "vlan": True,
        "admin": None,
        "reconciled": 0,
    }
    port = Port(name="eth2", mac=P.mac, bus="usb", carrier=True, master="br-lan")

    async def snapshot() -> Any:
        return [port], {"WAN_IFACE": "eth0"}, dict(state["pins"])

    async def write_pins(pins: dict[str, str]) -> None:
        state["pins"] = pins

    async def write_conf(key: str, value: str) -> None:
        state["trunk"] = value

    def write_config_batch(values: dict[str, str]) -> None:
        state["trunk"] = values[zones_mod.TRUNK_KEY]
        state["pins"] = store.parse_pins(values[store.PINS_KEY])

    async def admin_attachment(ip: Any) -> Any:
        if not state["admin"]:
            return None
        return service.AdminAttachment(
            state["admin"], state.get("admin_bridge", "br-lan"), state.get("admin_vid")
        )

    async def reconcile() -> list[str]:
        state["reconciled"] += 1
        return []

    async def forget(mac: str) -> None:
        return None

    monkeypatch.setattr(service, "snapshot", snapshot)
    monkeypatch.setattr(store, "write_pins", write_pins)
    monkeypatch.setattr(store, "write_conf", write_conf)
    monkeypatch.setattr(store, "_set_system_values", write_config_batch)
    monkeypatch.setattr(store, "read_conf", lambda key: state["trunk"])
    monkeypatch.setattr(store, "forget", forget)
    monkeypatch.setattr(service, "admin_attachment", admin_attachment)
    monkeypatch.setattr(service, "reconcile_layout", reconcile)
    monkeypatch.setattr(zones_mod, "vlan_mode", lambda: state["vlan"])
    monkeypatch.setattr(zones_mod, "zones", lambda: dict(state.get("zones", ZONES)))
    state["port"] = port
    return state


@pytest.mark.asyncio
async def test_zone_role_pins_and_reconciles(svc: dict[str, Any]) -> None:
    await service.set_role(P.mac, "zone", zone_id="iot")
    assert svc["pins"] == {P.mac: "zone:iot"} and svc["reconciled"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("rollback", [False, True])
async def test_cancelled_port_role_waits_for_write_and_recovery(
    svc, monkeypatch, rollback
):
    previous = {P.mac: "lan"}
    svc["pins"] = previous
    pending = asyncio.Event()
    finish = asyncio.Event()
    writes = 0
    reconciles = 0

    async def write_pins(pins):
        nonlocal writes
        writes += 1
        svc["pins"] = pins
        if (not rollback and writes == 1) or (rollback and writes == 2):
            pending.set()
            await finish.wait()

    async def reconcile():
        nonlocal reconciles
        reconciles += 1
        if rollback and reconciles == 1:
            raise service.PortRoleError("ports.error.attach_failed", "no bridge", 500)
        return []

    async def ip(*args):
        return 0, ""

    monkeypatch.setattr(store, "write_pins", write_pins)
    monkeypatch.setattr(service, "reconcile_layout", reconcile)
    monkeypatch.setattr(service, "_ip", ip)

    change = asyncio.create_task(service.set_role(P.mac, "zone", zone_id="iot"))
    try:
        await asyncio.wait_for(pending.wait(), timeout=2)
        for _ in range(2):
            change.cancel()
            await asyncio.sleep(0)
            assert service._mutation_lock.locked()
            assert not change.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(change, timeout=2)
    finally:
        finish.set()
        await asyncio.gather(change, return_exceptions=True)

    assert svc["pins"] == (previous if rollback else {P.mac: "zone:iot"})
    assert reconciles == (2 if rollback else 1)
    assert not service._mutation_lock.locked()


@pytest.mark.asyncio
async def test_zone_role_needs_vlan_mode(svc: dict[str, Any]) -> None:
    svc["vlan"] = False
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(P.mac, "zone", zone_id="iot")
    assert err.value.code == "ports.error.needs_vlan_mode"


@pytest.mark.asyncio
async def test_own_port_cannot_leave_the_lan(svc: dict[str, Any]) -> None:
    svc["admin"] = "eth2"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(P.mac, "zone", zone_id="iot", client_ip="192.0.2.5")
    assert err.value.code == "ports.error.admin_port_move"
    with pytest.raises(service.PortRoleError):
        await service.set_trunk(
            P.mac, native="none", tagged={"iot": None}, client_ip="192.0.2.5"
        )
    await service.set_trunk(
        P.mac, native="lan", tagged={"iot": None}, client_ip="192.0.2.5"
    )


@pytest.mark.asyncio
async def test_trunk_uses_the_zone_vid_unless_overridden(svc: dict[str, Any]) -> None:
    result = await service.set_trunk(
        P.mac, native="lan", tagged={"iot": None, "guest": 21}
    )
    assert result["trunk"]["tagged"] == [
        {"zone": "guest", "vid": 21},
        {"zone": "iot", "vid": 30},
    ]
    assert svc["pins"] == {P.mac: "trunk"}


@pytest.mark.asyncio
async def test_unknown_zone_is_refused(svc: dict[str, Any]) -> None:
    with pytest.raises(service.PortRoleError) as err:
        await service.set_trunk(P.mac, native="lan", tagged={"cameras": None})
    assert err.value.code == "ports.error.no_zone"


@pytest.mark.asyncio
async def test_failed_trunk_apply_restores_saved_configuration(svc, monkeypatch):
    svc["pins"] = {P.mac: "lan"}
    calls = 0

    async def reconcile():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise service.PortRoleError("ports.error.attach_failed", "no bridge", 500)
        return []

    monkeypatch.setattr(service, "reconcile_layout", reconcile)
    with pytest.raises(service.PortRoleError):
        await service.set_trunk(P.mac, native="lan", tagged={"iot": None})
    assert svc["pins"] == {P.mac: "lan"} and svc["trunk"] == ""
    assert calls == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("rollback", [False, True])
async def test_cancelled_trunk_change_waits_for_paired_config_write(
    svc, monkeypatch, rollback
):
    old_pins = {P.mac: "lan"}
    svc["pins"] = old_pins
    pending = asyncio.Event()
    finish = asyncio.Event()
    writes = []
    reconciles = 0
    write_batch = store._set_system_values
    save = store.write_trunk_and_pins

    def record_batch(values):
        writes.append(values)
        write_batch(values)

    async def save_layout(trunks, pins):
        if len(writes) == int(rollback):
            pending.set()
            await finish.wait()
        await save(trunks, pins)

    async def reconcile():
        nonlocal reconciles
        reconciles += 1
        if rollback and reconciles == 1:
            raise service.PortRoleError("ports.error.attach_failed", "no bridge", 500)
        return []

    monkeypatch.setattr(store, "_set_system_values", record_batch)
    monkeypatch.setattr(store, "write_trunk_and_pins", save_layout)
    monkeypatch.setattr(service, "reconcile_layout", reconcile)
    change = asyncio.create_task(
        service.set_trunk(P.mac, native="lan", tagged={"iot": None})
    )
    try:
        await asyncio.wait_for(pending.wait(), timeout=2)
        for _ in range(2):
            change.cancel()
            await asyncio.sleep(0)
            assert service._mutation_lock.locked()
            assert not change.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(change, timeout=2)
    finally:
        finish.set()
        await asyncio.gather(change, return_exceptions=True)

    assert writes[0] == {
        zones_mod.TRUNK_KEY: f"{P.mac}=native:lan;tagged:iot/30",
        store.PINS_KEY: f"{P.mac}=trunk",
    }
    if rollback:
        assert writes[1] == {zones_mod.TRUNK_KEY: "", store.PINS_KEY: f"{P.mac}=lan"}
        assert not svc["trunk"] and svc["pins"] == old_pins
    else:
        assert len(writes) == 1
        assert svc["trunk"] == writes[0][zones_mod.TRUNK_KEY]
        assert svc["pins"] == {P.mac: "trunk"}
    assert reconciles == (2 if rollback else 1)
    assert not service._mutation_lock.locked()


@pytest.mark.asyncio
async def test_spare_to_trunk_uses_network_restart(svc, monkeypatch):
    svc["pins"] = {P.mac: "wan2"}
    seen = []

    async def change_spare(port, mac, role, pins, wan_port, **kwargs):
        seen.append((mac, role))
        return {"applied": False}

    monkeypatch.setattr(service, "_change_spare", change_spare)
    result = await service.set_trunk(P.mac, native="lan", tagged={"iot": None})
    assert seen == [(P.mac, "trunk")]
    assert result["applied"] is False
    assert svc["reconciled"] == 0


def test_vlan_children_are_not_ports(tmp_path: Path) -> None:
    from api.core.config import _enumerate_wired_from_sysfs

    for name in ("eth0", "eth1.10", "p680001.31"):
        d = tmp_path / name
        d.mkdir()
        (d / "type").write_text("1\n", encoding="utf-8")
    assert _enumerate_wired_from_sysfs(os.fspath(tmp_path)) == ["eth0"]


def test_ifb_devices_are_not_ports(tmp_path: Path) -> None:
    from api.core.config import _enumerate_wired_from_sysfs

    for name in ("eth0", "ifb0", "ifb1", "ifb-lan"):
        d = tmp_path / name
        d.mkdir()
        (d / "type").write_text("1\n", encoding="utf-8")
    assert _enumerate_wired_from_sysfs(os.fspath(tmp_path)) == ["eth0"]


@pytest.mark.asyncio
async def test_admin_access_port_cannot_be_moved_to_the_lan(
    svc: dict[str, Any],
) -> None:
    svc["admin"], svc["admin_bridge"] = "eth2", "br-iot"
    svc["pins"] = {P.mac: "zone:iot"}
    for role in ("lan", "trunk", "off"):
        with pytest.raises(service.PortRoleError) as err:
            await service.set_role(P.mac, role, client_ip="192.0.2.5")
        assert err.value.code == "ports.error.admin_port_move"
    with pytest.raises(service.PortRoleError):
        await service.set_role(P.mac, "zone", zone_id="guest", client_ip="192.0.2.5")
    await service.set_role(P.mac, "zone", zone_id="iot", client_ip="192.0.2.5")


@pytest.mark.asyncio
async def test_trunk_carrying_the_admin_vlan_keeps_it(svc: dict[str, Any]) -> None:
    svc["admin"], svc["admin_bridge"], svc["admin_vid"] = "eth2", "br-iot", 30
    svc["pins"] = {P.mac: "trunk"}
    svc["trunk"] = f"{P.mac}=native:lan;tagged:iot/30"
    with pytest.raises(service.PortRoleError):
        await service.set_trunk(
            P.mac, native="lan", tagged={"guest": None}, client_ip="192.0.2.5"
        )
    with pytest.raises(service.PortRoleError):
        await service.set_trunk(
            P.mac, native="lan", tagged={"iot": 31}, client_ip="192.0.2.5"
        )
    with pytest.raises(service.PortRoleError):
        await service.set_role(P.mac, "lan", client_ip="192.0.2.5")
    await service.set_trunk(
        P.mac, native="none", tagged={"iot": None, "guest": None}, client_ip="192.0.2.5"
    )


@pytest.mark.asyncio
async def test_admin_native_change_on_a_trunk_is_refused(svc: dict[str, Any]) -> None:
    svc["admin"] = "eth2"
    with pytest.raises(service.PortRoleError):
        await service.set_trunk(
            P.mac, native="guest", tagged={"iot": None}, client_ip="192.0.2.5"
        )


@pytest.mark.asyncio
async def test_admin_lookup_over_ipv6_uses_the_neighbour_table(monkeypatch) -> None:
    calls: list[tuple[str, ...]] = []

    async def ip_out(*args: str) -> tuple[int, str, str]:
        calls.append(args)
        return 0, "fe80::5 dev br-lan lladdr AA:BB:CC:00:00:05 REACHABLE\n", ""

    monkeypatch.setattr(service, "_ip_out", ip_out)
    monkeypatch.setattr(service, "bridge_name", lambda: "br-lan")
    monkeypatch.setattr(zones_mod, "zone_bridges", lambda: ["br-iot"])
    monkeypatch.setattr(zones_mod, "physical_of", lambda name: name)
    seen: list[tuple[str, str]] = []

    def port_of_mac(bridge: str, mac: str) -> str | None:
        seen.append((bridge, mac))
        return "eth3" if bridge == "br-iot" else None

    monkeypatch.setattr(service, "port_of_mac", port_of_mac)
    found = await service.admin_attachment("fe80::5%br-lan")
    assert found == service.AdminAttachment("eth3", "br-iot", None)
    assert calls == [("-6", "neigh", "show", "fe80::5")]
    assert seen == [("br-lan", "aa:bb:cc:00:00:05"), ("br-iot", "aa:bb:cc:00:00:05")]


@pytest.mark.asyncio
async def test_ipv4_mapped_address_uses_the_arp_path(monkeypatch) -> None:
    monkeypatch.setattr(service, "bridge_name", lambda: "br-lan")
    monkeypatch.setattr(zones_mod, "zone_bridges", list)
    monkeypatch.setattr(zones_mod, "physical_of", lambda name: "eth2")
    seen: list[Any] = []

    def port_of_client(bridge: str, ip: str) -> str:
        seen.append(ip)
        return "p680001.30"

    monkeypatch.setattr(service, "port_of_client", port_of_client)
    found = await service.admin_attachment("::ffff:192.0.2.5")
    assert seen == ["192.0.2.5"]
    assert found == service.AdminAttachment("eth2", "br-lan", 30)


def test_neigh_parser() -> None:
    from api.network.ports.bridge_fdb import neigh_mac

    out = (
        "fe80::1 dev br-lan lladdr aa:bb:cc:dd:ee:01 router STALE\n"
        "fe80::2 dev br-lan FAILED\n"
    )
    assert neigh_mac(out, "fe80::1") == "aa:bb:cc:dd:ee:01"
    assert neigh_mac(out, "fe80::2") is None
    assert neigh_mac(out, "fe80::3") is None


@pytest.mark.asyncio
async def test_zone_without_vlan_id_is_a_clean_refusal(svc: dict[str, Any]) -> None:
    svc["zones"] = {**ZONES, "lab": {"id": "lab", "bridge": "br-lab", "vlan_id": None}}
    with pytest.raises(service.PortRoleError) as err:
        await service.set_trunk(P.mac, native="lan", tagged={"lab": None})
    assert err.value.code == "ports.error.zone_without_vlan"
    assert err.value.status == 409
    await service.set_trunk(P.mac, native="lan", tagged={"lab": 40})


@pytest.mark.asyncio
async def test_subinterface_name_collision_is_refused(svc: dict[str, Any]) -> None:
    other = "11:22:33:68:00:01"
    assert zones_mod.subif_name(other, 30) == zones_mod.subif_name(P.mac, 30)
    svc["trunk"] = f"{other}=native:lan;tagged:iot/30"
    with pytest.raises(service.PortRoleError) as err:
        await service.set_trunk(P.mac, native="lan", tagged={"iot": None})
    assert err.value.code == "ports.error.subif_collision"
    await service.set_trunk(P.mac, native="lan", tagged={"guest": None})


@pytest.mark.asyncio
async def test_wan_role_passes_trunk_cleanup_to_helper(svc, monkeypatch) -> None:
    svc["pins"] = {P.mac: "trunk"}
    previous_trunk = f"{P.mac}=native:lan;tagged:iot/30"
    svc["trunk"] = previous_trunk
    starts: list[Any] = []

    async def start(pins: Any, **kwargs: Any) -> dict[str, Any]:
        starts.append((dict(pins), kwargs["extra_lines"]))
        return {"target_name": kwargs["target_name"], "finished": False}

    monkeypatch.setattr(service.wan_switch, "start", start)
    monkeypatch.setattr(service, "household_active", lambda: True)
    monkeypatch.setattr(service.wan_config, "read_config", service.wan_config.WanConfig)

    async def restore(name: str) -> bool:
        return False

    monkeypatch.setattr(service, "restore_ipv6", restore)
    await service.set_role(P.mac, "wan")
    assert svc["trunk"] == previous_trunk
    assert starts == [({P.mac: "wan"}, ["DROP_TARGET_TRUNK=1"])]


@pytest.mark.asyncio
async def test_failed_wan_start_keeps_the_trunk_layout(svc, monkeypatch) -> None:
    svc["pins"] = {P.mac: "trunk"}
    svc["trunk"] = f"{P.mac}=native:lan;tagged:iot/30"

    async def start(pins: Any, **kwargs: Any) -> dict[str, Any]:
        raise service.wan_switch.WanSwitchError("busy")

    monkeypatch.setattr(service.wan_switch, "start", start)
    monkeypatch.setattr(service, "household_active", lambda: True)
    monkeypatch.setattr(service.wan_config, "read_config", service.wan_config.WanConfig)
    with pytest.raises(service.PortRoleError):
        await service.set_role(P.mac, "wan")
    assert svc["trunk"] == f"{P.mac}=native:lan;tagged:iot/30"


@pytest.mark.asyncio
async def test_empty_zone_view_skips_zone_ports(
    fake: dict[str, Any], monkeypatch
) -> None:
    monkeypatch.setattr(zones_mod, "zones", dict)
    fake["trunk_conf"] = f"{P.mac}=native:lan;tagged:iot/31"
    lan_port = Port(name="eth3", mac="aa:aa:aa:aa:aa:33", bus="usb")
    changes = await layout.reconcile(
        [
            Port(name="eth2", mac=P.mac, bus="usb", master="br-iot"),
            lan_port,
        ],
        {P.mac: "trunk", lan_port.mac: "lan"},
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
    )
    assert not any(c[:3] == ("link", "set", "eth2") for c in fake["ip"])
    assert ("link", "del", "p680001.99") not in fake["ip"]
    assert ("link", "set", "eth3", "master", "br-lan") in fake["ip"]
    assert changes == ["eth3 -> br-lan"]


@pytest.fixture
def v6(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    modes: dict[str, str] = {}

    def addr_gen_mode(name: str) -> str | None:
        return modes.get(name)

    monkeypatch.setattr(service, "addr_gen_mode", addr_gen_mode)
    return modes


@pytest.mark.asyncio
async def test_disabled_port_loses_ipv6_and_regains_it_in_a_bridge(
    fake: dict[str, Any], v6: dict[str, str]
) -> None:
    v6["eth2"] = "0"
    await layout.reconcile(
        [P], {P.mac: "off"}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert ("link", "set", "dev", "eth2", "addrgenmode", "none") in fake["ip"]
    assert ("-6", "addr", "flush", "dev", "eth2") in fake["ip"]
    fake["ip"].clear()
    v6["eth2"] = "1"
    await layout.reconcile(
        [P], {P.mac: "off"}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert not any("addrgenmode" in c for c in fake["ip"])
    await layout.reconcile(
        [P], {P.mac: "lan"}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert ("link", "set", "dev", "eth2", "addrgenmode", "eui64") in fake["ip"]


@pytest.mark.asyncio
async def test_spare_uplink_keeps_ipv6(
    fake: dict[str, Any], v6: dict[str, str]
) -> None:
    v6["eth2"] = "0"
    await layout.reconcile(
        [P], {P.mac: "wan2"}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert not any("addrgenmode" in c for c in fake["ip"])


@pytest.mark.asyncio
async def test_detach_and_attach_switch_ipv6(
    fake: dict[str, Any], v6, monkeypatch
) -> None:
    monkeypatch.setattr(service, "bridge_name", lambda: "br-lan")
    v6["eth2"] = "0"
    await service.detach(P, down=False)
    assert fake["ip"][-2:] == [
        ("link", "set", "dev", "eth2", "addrgenmode", "none"),
        ("-6", "addr", "flush", "dev", "eth2"),
    ]
    v6["eth2"] = "1"
    await service.attach_to_lan(P)
    assert fake["ip"][-1] == ("link", "set", "dev", "eth2", "addrgenmode", "eui64")


@pytest.mark.asyncio
async def test_no_ipv6_on_the_host_means_nothing_to_do(fake, v6) -> None:
    assert await service.isolate_ipv6("eth9") is False
    assert fake["ip"] == []


def test_base_subif_name_fits_the_kernel_limit() -> None:
    from api.core.config import vlan_subif_name

    assert vlan_subif_name("eth0", 10) == "eth0.10"
    name = vlan_subif_name("enx001122334455", 4094)
    assert len(name) <= 15 and name.endswith(".4094")
    assert vlan_subif_name("enx001122334455", 10) != vlan_subif_name(
        "enx001122334455", 20
    )


@pytest.mark.asyncio
async def test_replugged_vlan_base_gets_its_zone_subifs_back(fake, monkeypatch):
    from api.core import config

    root = Path(fake["root"]) / "class" / "net"
    for name in ("eth1", "br-iot", "br-guest"):
        (root / name).mkdir(parents=True, exist_ok=True)
    (root / "eth1.20").mkdir()
    zones = {
        "iot": {**ZONES["iot"], "interface": "eth1.30"},
        "guest": {**ZONES["guest"], "interface": "eth1.20"},
        "other": {"bridge": "br-x", "vlan_id": 40, "interface": "eth9.40"},
    }
    monkeypatch.setattr(zones_mod, "zones", lambda: zones)
    monkeypatch.setattr(config, "resolve_vlan_base_interface", lambda: "eth1")
    await layout.reconcile(
        [], {}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert (
        "link",
        "add",
        "link",
        "eth1",
        "name",
        "eth1.30",
        "type",
        "vlan",
        "id",
        "30",
    ) in fake["ip"]
    assert ("link", "set", "eth1.30", "master", "br-iot") in fake["ip"]
    assert ("link", "set", "eth1.20", "master", "br-guest") in fake["ip"]
    assert not any(c[:2] == ("link", "add") and "eth1.20" in c for c in fake["ip"])
    assert not any("eth9.40" in c for c in fake["ip"])


@pytest.mark.asyncio
async def test_absent_vlan_base_is_left_alone(fake, monkeypatch):
    from api.core import config

    zones = {"iot": {**ZONES["iot"], "interface": "eth1.30"}}
    monkeypatch.setattr(zones_mod, "zones", lambda: zones)
    monkeypatch.setattr(config, "resolve_vlan_base_interface", lambda: "eth1")
    await layout.reconcile(
        [], {}, wan="eth0", lan_bridge="br-lan", sysfs_root=fake["root"]
    )
    assert not any("eth1.30" in c for c in fake["ip"])


@pytest.mark.asyncio
async def test_missing_zone_bridge_skips_only_that_port(fake, monkeypatch, caplog):
    import shutil

    shutil.rmtree(Path(fake["root"]) / "class" / "net" / "br-iot")
    lan_port = Port(name="eth3", mac="aa:aa:aa:aa:aa:33", bus="usb")
    guest_port = Port(name="eth4", mac="aa:aa:aa:aa:aa:44", bus="usb")
    ports = [
        Port(name="eth2", mac=P.mac, bus="usb", master="br-lan"),
        lan_port,
        guest_port,
    ]
    pins = {P.mac: "zone:iot", lan_port.mac: "lan", guest_port.mac: "zone:guest"}
    layout._LOGGED_FAILURES.clear()

    changes = await layout.reconcile(
        ports,
        pins,
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
        strict=False,
    )

    assert not any(c[:3] == ("link", "set", "eth2") for c in fake["ip"])
    assert ("link", "set", "eth3", "master", "br-lan") in fake["ip"]
    assert ("link", "set", "eth4", "master", "br-guest") in fake["ip"]
    assert ("link", "del", "p680001.99") in fake["ip"]
    assert "eth4 -> br-guest" in changes
    assert "br-iot of eth2 does not exist" in caplog.text

    caplog.clear()
    await layout.reconcile(
        ports,
        pins,
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
        strict=False,
    )
    assert not [r for r in caplog.records if r.levelname == "WARNING"]


@pytest.mark.asyncio
async def test_strict_pass_finishes_then_raises(fake, monkeypatch):
    async def ip(*args: str) -> tuple[int, str]:
        fake["ip"].append(args)
        if args[:3] == ("link", "set", "eth2"):
            return 1, "Operation not permitted"
        return 0, ""

    monkeypatch.setattr(service, "_ip", ip)
    lan_port = Port(name="eth3", mac="aa:aa:aa:aa:aa:33", bus="usb")
    with pytest.raises(service.PortRoleError):
        await layout.reconcile(
            [Port(name="eth2", mac=P.mac, bus="usb", master="br-lan"), lan_port],
            {P.mac: "zone:iot", lan_port.mac: "lan"},
            wan="eth0",
            lan_bridge="br-lan",
            sysfs_root=fake["root"],
        )
    assert ("link", "set", "eth3", "master", "br-lan") in fake["ip"]
    assert ("link", "del", "p680001.99") in fake["ip"]


@pytest.mark.asyncio
@pytest.mark.parametrize("partial_view", ["missing_port", "missing_zone", "no_zones"])
async def test_reconcile_preserves_configured_vlan_with_incomplete_inventory(
    fake, monkeypatch, partial_view
):
    fake["trunk_conf"] = f"{P.mac}=native:lan;tagged:iot/99"
    root = Path(fake["root"]) / "class" / "net"
    (root / "p680001.98").mkdir()
    ports = [P] if partial_view == "missing_zone" else []
    if partial_view == "missing_zone":
        monkeypatch.setattr(zones_mod, "zones", lambda: {"guest": ZONES["guest"]})
    elif partial_view == "no_zones":
        monkeypatch.setattr(zones_mod, "zones", dict)

    await layout.reconcile(
        ports,
        {P.mac: "trunk"},
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
    )

    assert ("link", "del", "p680001.99") not in fake["ip"]
    assert (("link", "del", "p680001.98") in fake["ip"]) == (partial_view != "no_zones")


@pytest.mark.asyncio
async def test_reconcile_refuses_ambiguous_vlan_ownership_before_reparenting(fake):
    other = Port(name="eth3", mac="11:22:33:68:00:01", bus="usb")
    fake["trunk_conf"] = (
        f"{P.mac}=native:lan;tagged:iot/99 {other.mac}=native:lan;tagged:guest/99"
    )

    with pytest.raises(service.PortRoleError, match="multiple trunk ports"):
        await layout.reconcile(
            [P, other],
            {P.mac: "trunk", other.mac: "trunk"},
            wan="eth0",
            lan_bridge="br-lan",
            sysfs_root=fake["root"],
        )

    assert not any("p680001.99" in command for command in fake["ip"])


@pytest.mark.asyncio
async def test_failed_trunk_keeps_its_subinterfaces(fake, monkeypatch):
    import shutil

    shutil.rmtree(Path(fake["root"]) / "class" / "net" / "br-iot")
    fake["trunk_conf"] = f"{P.mac}=native:lan;tagged:iot/99"
    await layout.reconcile(
        [Port(name="eth2", mac=P.mac, bus="usb", master="br-lan")],
        {P.mac: "trunk"},
        wan="eth0",
        lan_bridge="br-lan",
        sysfs_root=fake["root"],
        strict=False,
    )
    assert ("link", "del", "p680001.99") not in fake["ip"]


def test_trunk_refuses_vlan_1() -> None:
    with pytest.raises(ValueError, match="untagged"):
        zones_mod.validate_trunk(zones_mod.TrunkConfig(native="lan", tagged={"iot": 1}))


def test_stored_trunk_on_vlan_1_skips_only_that_entry() -> None:
    cfg = zones_mod.parse_trunk_value("native:lan;tagged:iot/1,guest/20")
    assert cfg == zones_mod.TrunkConfig(native="lan", tagged={"guest": 20})
    assert zones_mod.parse_all("aa:bb:cc:dd:ee:01=native:lan;tagged:iot/1") == {}
