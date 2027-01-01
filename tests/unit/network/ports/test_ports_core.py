from __future__ import annotations

import os
from pathlib import Path
from threading import get_ident
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest

from api.core import config
from api.network.ports import checks, inventory, service, store, wan_switch, watcher
from api.network.ports.inventory import Port
from api.network.ports.suggest import suggest_role

def _write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value + "\n", encoding="utf-8")


def add_port(
    root: Path,
    name: str,
    mac: str,
    *,
    bus: str = "builtin",
    carrier: str | None = "1",
    speed: str = "1000",
    driver: str = "macb",
    usb_id: tuple[str, str] | None = None,
    master: str | None = None,
) -> None:
    net = root / "class" / "net" / name
    net.mkdir(parents=True)
    _write(net / "type", "1")
    _write(net / "address", mac)
    if carrier is not None:
        _write(net / "carrier", carrier)
        _write(net / "speed", speed)
    if bus == "usb":
        usbdev = root / "devices" / "platform" / "pcie" / "usb2" / "2-1"
        dev = usbdev / "2-1:1.0"
        if usb_id:
            _write(usbdev / "idVendor", usb_id[0])
            _write(usbdev / "idProduct", usb_id[1])
    else:
        dev = root / "devices" / "platform" / "soc" / name
    dev.mkdir(parents=True, exist_ok=True)
    drv = root / "bus" / "drivers" / driver
    drv.mkdir(parents=True, exist_ok=True)
    os.symlink(drv, dev / "driver")
    os.symlink(dev, net / "device")
    if master:
        br = root / "class" / "net" / master
        br.mkdir(parents=True, exist_ok=True)
        os.symlink(br, net / "master")


@pytest.fixture
def symlinks_ok(tmp_path: Path) -> None:
    try:
        os.symlink(tmp_path, tmp_path / "probe")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable on this host")


def test_inventory_reads_builtin_and_usb_ports(
    tmp_path: Path, symlinks_ok: None
) -> None:
    add_port(tmp_path, "end0", "AA:AA:AA:AA:AA:01", master="br-lan")
    add_port(
        tmp_path,
        "enx00e04c680001",
        "00:e0:4c:68:00:01",
        bus="usb",
        speed="2500",
        driver="r8152",
        usb_id=("0bda", "8156"),
    )
    ports = inventory.list_ports(str(tmp_path))
    assert [p.name for p in ports] == ["end0", "enx00e04c680001"]
    builtin, usb = ports
    assert builtin.mac == "aa:aa:aa:aa:aa:01" and builtin.master == "br-lan"
    assert usb.bus == "usb" and usb.driver == "r8152" and usb.usb_id == "0bda:8156"
    assert usb.adapter and "RTL8156" in usb.adapter
    assert usb.carrier is True and usb.speed_mbps == 2500


def test_down_port_reports_unknown_carrier(tmp_path: Path, symlinks_ok: None) -> None:
    add_port(tmp_path, "eth1", "aa:aa:aa:aa:aa:02", carrier=None)
    (port,) = inventory.list_ports(str(tmp_path))
    assert port.carrier is None and port.speed_mbps is None


_POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="sysfs names contain ':'")


@_POSIX_ONLY
def test_unbound_usb_network_device_is_reported(tmp_path: Path) -> None:
    devices = tmp_path / "bus" / "usb" / "devices"
    _write(devices / "1-2" / "idVendor", "0bda")
    _write(devices / "1-2" / "idProduct", "8157")
    _write(devices / "1-2" / "product", "USB 5G Ethernet")
    _write(devices / "1-2:1.0" / "bInterfaceClass", "ff")
    _write(devices / "1-3" / "idVendor", "046d")
    _write(devices / "1-3" / "idProduct", "c31c")
    _write(devices / "1-3:1.0" / "bInterfaceClass", "03")
    found = inventory.unsupported_adapters(str(tmp_path))
    assert [a.usb_id for a in found] == ["0bda:8157"]
    assert found[0].product == "USB 5G Ethernet"


@_POSIX_ONLY
def test_bound_usb_device_is_not_reported(tmp_path: Path) -> None:
    devices = tmp_path / "bus" / "usb" / "devices"
    _write(devices / "1-2" / "idVendor", "0bda")
    _write(devices / "1-2" / "idProduct", "8153")
    _write(devices / "1-2:1.0" / "bInterfaceClass", "ff")
    (devices / "1-2:1.0" / "driver").mkdir(parents=True)
    assert inventory.unsupported_adapters(str(tmp_path)) == []


def _port(
    name: str, mac: str, *, carrier: bool | None = True, master: str | None = None
) -> Port:
    return Port(name=name, mac=mac, bus="usb", carrier=carrier, master=master)


def test_suggestion_prefers_wan_only_without_a_working_uplink() -> None:
    new = _port("eth1", "aa:aa:aa:aa:aa:02")
    assert suggest_role(new, wan=None).role == "wan"
    assert (
        suggest_role(new, wan=_port("eth0", "aa:aa:aa:aa:aa:01", carrier=False)).role
        == "wan"
    )
    working = _port("eth0", "aa:aa:aa:aa:aa:01")
    assert suggest_role(new, wan=working).to_dict() == {
        "role": "lan",
        "reason": "new_lan_port",
    }
    dark = _port("eth1", "aa:aa:aa:aa:aa:02", carrier=False)
    assert suggest_role(dark, wan=None).reason == "no_cable_yet"


def test_pins_round_trip_and_skip_garbage() -> None:
    raw = "AA:BB:CC:DD:EE:01=wan aa-bb-cc-dd-ee-02=lan junk zz:zz=lan aa:bb:cc:dd:ee:03=root"
    pins = store.parse_pins(raw)
    assert pins == {"aa:bb:cc:dd:ee:01": "wan", "aa:bb:cc:dd:ee:02": "lan"}
    assert store.parse_pins(store.format_pins(pins)) == pins


def test_effective_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service, "bridge_name", lambda: "br-lan")
    pins: dict[str, store.PinRole] = {
        "aa:aa:aa:aa:aa:03": "off",
        "aa:aa:aa:aa:aa:04": "lan",
    }
    assert (
        service.effective_role(
            _port("eth0", "aa:aa:aa:aa:aa:01"), wan="eth0", pins=pins, trunk=None
        )
        == "wan"
    )
    attached = _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan")
    assert service.effective_role(attached, wan="eth0", pins=pins, trunk=None) == "lan"
    assert (
        service.effective_role(attached, wan="eth0", pins=pins, trunk="eth1") == "trunk"
    )
    assert (
        service.effective_role(
            _port("eth2", "aa:aa:aa:aa:aa:03"), wan="eth0", pins=pins, trunk=None
        )
        == "off"
    )
    assert (
        service.effective_role(
            _port("eth3", "aa:aa:aa:aa:aa:04"), wan="eth0", pins=pins, trunk=None
        )
        == "lan"
    )
    assert (
        service.effective_role(
            _port("eth4", "aa:aa:aa:aa:aa:05"), wan="eth0", pins=pins, trunk=None
        )
        == "new"
    )


def test_checks_flag_wan_in_bridge_and_waiting_ports(tmp_path: Path) -> None:
    overview = {
        "bridge": "br-lan",
        "wan": "eth0",
        "ports": [
            {
                "name": "eth0",
                "master": "br-lan",
                "carrier": True,
                "role": "wan",
                "bus": "builtin",
            },
            {
                "name": "eth1",
                "master": None,
                "carrier": True,
                "role": "new",
                "bus": "usb",
            },
        ],
        "unsupported": [{"usb_id": "0bda:8157", "product": "X"}],
    }
    found = {
        (c["id"], c["severity"])
        for c in checks.run_checks(
            overview, sysfs_root=str(tmp_path), proc_root=str(tmp_path)
        )
    }
    assert ("wan_in_bridge", "critical") in found
    assert ("ports_waiting", "warning") in found
    assert ("no_driver", "warning") in found


def test_rp_filter_and_usb2_checks(tmp_path: Path, symlinks_ok: None) -> None:
    conf = tmp_path / "sys" / "net" / "ipv4" / "conf"
    _write(conf / "all" / "rp_filter", "0")
    _write(conf / "eth0" / "rp_filter", "1")
    add_port(tmp_path, "eth1", "aa:aa:aa:aa:aa:02", bus="usb", usb_id=("0bda", "8156"))
    _write(tmp_path / "devices" / "platform" / "pcie" / "usb2" / "2-1" / "speed", "480")
    overview = {
        "bridge": "br-lan",
        "wan": "eth0",
        "ports": [
            {
                "name": "eth0",
                "master": None,
                "carrier": True,
                "role": "wan",
                "bus": "builtin",
            },
            {
                "name": "eth1",
                "master": "br-lan",
                "attached": True,
                "carrier": True,
                "role": "lan",
                "bus": "usb",
                "speed_mbps": 1000,
            },
        ],
    }
    found = {
        (c["id"], c["severity"]): c
        for c in checks.run_checks(
            overview, sysfs_root=str(tmp_path), proc_root=str(tmp_path)
        )
    }
    assert ("wan_rp_filter", "ok") in found
    assert found[("wan_rp_filter", "ok")]["params"]["mode"] == 1
    assert ("usb2_bottleneck", "warning") in found


def test_missing_wan_carrier_and_filter_data_do_not_emit_verdict(
    tmp_path: Path,
) -> None:
    _write(tmp_path / "sys/net/ipv4/conf/all/rp_filter", "0")
    overview = {
        "wan": "eth0",
        "wan_l3": "ppp0",
        "ports": [{"name": "eth0", "master": None, "carrier": None}],
    }
    found = checks.run_checks(
        overview, sysfs_root=str(tmp_path), proc_root=str(tmp_path)
    )
    assert {check["id"] for check in found} == {"wan_separate"}


async def test_live_port_checks_share_panel_rules_without_loading_overview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    port = Port("eth0", "02:00:00:00:00:01", "builtin", carrier=False, master=None)
    roles = {"WAN_IFACE": "eth0", "WAN_L3_IFACE": "ppp0"}
    snapshot = AsyncMock(return_value=([port], roles, {}))
    monkeypatch.setattr(service, "snapshot", snapshot)
    overview = AsyncMock()
    monkeypatch.setattr(service, "overview", overview)
    monkeypatch.setattr(inventory, "unsupported_adapters", list)
    monkeypatch.setattr(store, "read_conf", lambda key: "")
    current_roles = Mock(return_value=roles)
    monkeypatch.setattr(config, "read_interface_roles", current_roles)
    conf = tmp_path / "sys/net/ipv4/conf"
    _write(conf / "all/rp_filter", "0")
    _write(conf / "ppp0/rp_filter", "1")
    run_checks = checks.run_checks
    monkeypatch.setattr(
        checks,
        "run_checks",
        lambda data: run_checks(
            data, sysfs_root=str(tmp_path), proc_root=str(tmp_path)
        ),
    )

    found = await checks.read_live_port_checks()
    assert {(item["id"], item["severity"]) for item in found} == {
        ("wan_separate", "ok"),
        ("wan_cable", "warning"),
        ("wan_rp_filter", "ok"),
    }
    overview.assert_not_awaited()
    current_roles.return_value = {"WAN_IFACE": "eth1"}
    with pytest.raises(OSError, match="roles changed"):
        await checks.read_live_port_checks()


def test_port_checks_use_sampled_values_and_read_zone_bridge_mtu_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    net = tmp_path / "class" / "net"
    _write(net / "br-iot" / "mtu", "1400")
    _write(net / "br-lan" / "mtu", "1500")
    (net / "br-iot" / "bridge").mkdir()
    (net / "br-lan" / "bridge").mkdir()
    _write(net / "bond0" / "mtu", "1400")
    overview = {
        "bridge": "br-lan",
        "ports": [
            {
                "name": "eth1",
                "master": "br-iot",
                "mtu": 1500,
                "duplex": "half",
                "carrier": True,
            },
            {
                "name": "eth2",
                "master": "br-iot",
                "mtu": 1400,
                "duplex": "full",
                "carrier": True,
            },
            {"name": "eth3", "master": "bond0", "mtu": 1500, "carrier": False},
        ],
    }
    read = checks._read
    reads = []

    def record_read(path: str) -> str | None:
        reads.append(Path(path))
        return read(path)

    monkeypatch.setattr(checks, "_read", record_read)
    found = checks.run_checks(
        overview, sysfs_root=str(tmp_path), proc_root=str(tmp_path)
    )

    assert reads == [net / "br-iot" / "mtu"]
    assert [c["params"] for c in found if c["id"] == "half_duplex"] == [
        {"port": "eth1"}
    ]
    assert [c["params"] for c in found if c["id"] == "mtu_mismatch"] == [
        {"port": "eth1", "mtu": "1500", "bridge_mtu": "1400"}
    ]


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.data[key] = value
        return True


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    db = FakeDB()
    state: dict[str, Any] = {
        "ports": [],
        "roles": {"WAN_IFACE": "eth0"},
        "pins": "",
        "stage2": True,
        "ip": [],
        "alerts": [],
        "switches": [],
        "audit": [],
    }
    monkeypatch.setattr(watcher, "_seeded_in_stage2", False)

    async def audit(event: str, details: dict[str, Any]) -> None:
        state["audit"].append((event, details))

    monkeypatch.setattr(watcher, "_audit", audit)
    monkeypatch.setattr(service, "addr_gen_mode", lambda name: None)
    state["db"] = db
    monkeypatch.setattr(store, "db", db)
    monkeypatch.setattr(service.wan_switch, "db", db)
    monkeypatch.setattr(watcher, "list_ports", lambda: list(state["ports"]))
    monkeypatch.setattr(service, "list_ports", lambda: list(state["ports"]))
    monkeypatch.setattr(service, "read_interface_roles", lambda: dict(state["roles"]))
    monkeypatch.setattr(watcher, "unsupported_adapters", list)
    monkeypatch.setattr(service, "household_active", lambda: state["stage2"])
    monkeypatch.setattr(
        "api.core.admin_state.probe_admin_flag", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(service, "bridge_name", lambda: "br-lan")
    monkeypatch.setattr(service, "port_of_client", lambda *a, **k: None)

    state["conf"] = {}

    def get_value(key: str, default: Any = None) -> Any:
        if key == "PORT_ROLE_PINS":
            return state["pins"]
        if key == "IFACE_USB_SETTLE_GRACE_SEC":
            return "0"
        return state["conf"].get(key, default)

    monkeypatch.setattr(store, "_get_system_value", get_value)
    monkeypatch.setattr(watcher, "_get_system_value", get_value)

    def set_value(key: str, value: str) -> None:
        if key == "PORT_ROLE_PINS":
            state["pins"] = value
        else:
            assert key == "PORT_PINS_SEEDED", key
            state["conf"][key] = value

    monkeypatch.setattr(store, "_set_system_value", set_value)

    async def ip(*args: str) -> tuple[int, str]:
        state["ip"].append(args)
        return 0, ""

    monkeypatch.setattr(service, "_ip", ip)

    async def notify(alert_id: str, event_key: str, title: str, body: str) -> None:
        state["alerts"].append((alert_id, event_key, title))

    monkeypatch.setattr(watcher, "_notify", notify)

    async def start(pins: Any, **kwargs: Any) -> dict[str, Any]:
        state["switches"].append((dict(pins), kwargs))
        return {"target_name": kwargs["target_name"], "finished": False}

    monkeypatch.setattr(service.wan_switch, "start", start)
    return state


WAN = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", carrier=True)


@pytest.mark.asyncio
async def test_stage2_new_port_stays_detached_and_is_announced_once(
    env: dict[str, Any],
) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    await watcher.tick()
    assert not any("master" in call for call in env["ip"]), env["ip"]
    assert [a[0] for a in env["alerts"]] == ["network_port"]


@pytest.mark.asyncio
async def test_stage1_new_port_with_cable_joins_the_lan(env: dict[str, Any]) -> None:
    env["stage2"] = False
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    assert ("link", "set", "eth1", "master", "br-lan") in env["ip"]
    assert env["alerts"] == []


@pytest.mark.asyncio
async def test_stage1_port_without_cable_is_not_bridged(env: dict[str, Any]) -> None:
    env["stage2"] = False
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", carrier=False)]
    await watcher.tick()
    assert not any("master" in call for call in env["ip"])


@pytest.mark.asyncio
async def test_stage1_without_uplink_moves_the_wan_automatically(
    env: dict[str, Any],
) -> None:
    env["stage2"] = False
    env["roles"] = {"WAN_IFACE": ""}
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    ((pins, kwargs),) = env["switches"]
    assert pins == {"aa:aa:aa:aa:aa:02": "wan"}
    assert kwargs["auto_confirm"] is True


@pytest.mark.asyncio
async def test_down_port_is_brought_up_unbridged_to_read_its_cable(
    env: dict[str, Any],
) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", carrier=None)]
    await watcher.tick()
    assert env["ip"] == [("link", "set", "eth1", "up")]
    assert env["alerts"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("carrier", [None, False, True])
async def test_watcher_rechecks_pin_before_mutating_a_new_port(
    env, monkeypatch, carrier
) -> None:
    mac = "aa:aa:aa:aa:aa:02"
    master = "br-guest" if carrier is not False else None
    env["ports"] = [WAN, _port("eth1", mac, carrier=carrier, master=master)]
    env["stage2"] = carrier is not True
    monkeypatch.setattr(watcher, "_seeded_in_stage2", True)
    monkeypatch.setattr(watcher.layout, "reconcile", AsyncMock(return_value=[]))
    monkeypatch.setattr(
        store,
        "read_pins",
        lambda: {mac: "lan"} if service._mutation_lock.locked() else {},
    )
    detach = AsyncMock()
    isolate = AsyncMock()
    attach = AsyncMock()
    monkeypatch.setattr(service, "detach", detach)
    monkeypatch.setattr(service, "isolate_ipv6", isolate)
    monkeypatch.setattr(service, "attach_to_lan", attach)

    await watcher.tick()

    detach.assert_not_awaited()
    isolate.assert_not_awaited()
    attach.assert_not_awaited()


@pytest.mark.asyncio
async def test_approved_port_is_reattached_after_replug(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:02=lan"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    assert ("link", "set", "eth1", "master", "br-lan") in env["ip"]
    assert env["alerts"] == []


@pytest.mark.asyncio
async def test_set_role_lan_pins_and_attaches(env: dict[str, Any]) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    result = await service.set_role("AA:AA:AA:AA:AA:02", "lan")
    assert result == {"applied": True, "restart_required": False, "wan_switch": None}
    assert env["pins"] == "aa:aa:aa:aa:aa:02=lan"
    assert ("link", "set", "eth1", "master", "br-lan") in env["ip"]


@pytest.mark.asyncio
async def test_set_role_off_detaches_and_downs(env: dict[str, Any]) -> None:
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan")]
    await service.set_role("aa:aa:aa:aa:aa:02", "off")
    assert env["ip"][-2:] == [
        ("link", "set", "eth1", "nomaster"),
        ("link", "set", "eth1", "down"),
    ]


@pytest.mark.asyncio
async def test_the_wan_cannot_be_taken_away_without_a_replacement(
    env: dict[str, Any],
) -> None:
    env["ports"] = [WAN]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role(WAN.mac, "lan")
    assert err.value.code == "ports.error.wan_needs_replacement"


@pytest.mark.asyncio
async def test_wan_change_goes_through_the_helper_with_old_wan_off(
    env: dict[str, Any],
) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await service.set_role("aa:aa:aa:aa:aa:02", "wan")
    ((pins, kwargs),) = env["switches"]
    assert pins == {"aa:aa:aa:aa:aa:01": "off", "aa:aa:aa:aa:aa:02": "wan"}
    assert kwargs["auto_confirm"] is False
    assert env["pins"] == "aa:aa:aa:aa:aa:01=wan"


@pytest.mark.asyncio
async def test_wan_refused_on_the_admins_own_port(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(service, "port_of_client", lambda *a, **k: "eth1")
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan")]
    with pytest.raises(service.PortRoleError) as err:
        await service.set_role("aa:aa:aa:aa:aa:02", "wan", client_ip="192.0.2.5")
    assert err.value.code == "ports.error.admin_port"


@pytest.mark.asyncio
async def test_seed_records_existing_roles_once(env: dict[str, Any]) -> None:
    env["roles"] = {"WAN_IFACE": "eth0", "LAN_INTERFACES": "eth1"}
    env["ports"] = [
        WAN,
        _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan"),
        _port("eth2", "aa:aa:aa:aa:aa:03"),
    ]
    assert await service.seed_pins_if_needed() is True
    assert store.parse_pins(env["pins"]) == {
        "aa:aa:aa:aa:aa:01": "wan",
        "aa:aa:aa:aa:aa:02": "lan",
    }
    assert await service.seed_pins_if_needed() is False


@pytest.mark.asyncio
async def test_no_seed_before_setup(env: dict[str, Any]) -> None:
    env["stage2"] = False
    env["ports"] = [WAN]
    assert await service.seed_pins_if_needed() is False
    assert env["pins"] == ""


@pytest.mark.asyncio
async def test_stage1_auto_wan_pin_does_not_block_seeding(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:02=wan"
    env["roles"] = {"WAN_IFACE": "eth1", "LAN_INTERFACES": "eth0"}
    lan = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", master="br-lan")
    pending = _port("eth2", "aa:aa:aa:aa:aa:03")
    env["ports"] = [lan, _port("eth1", "aa:aa:aa:aa:aa:02"), pending]
    await watcher.tick()
    assert store.parse_pins(env["pins"]) == {
        "aa:aa:aa:aa:aa:01": "lan",
        "aa:aa:aa:aa:aa:02": "wan",
    }
    env["pins"] = "aa:aa:aa:aa:aa:02=wan"
    await watcher.tick()
    assert env["pins"] == "aa:aa:aa:aa:aa:02=wan"


@pytest.mark.asyncio
async def test_seeding_never_changes_existing_pins(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:02=off"
    env["roles"] = {"WAN_IFACE": "eth0", "LAN_INTERFACES": "eth1"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan")]
    assert await service.seed_pins_if_needed() is True
    assert store.parse_pins(env["pins"]) == {
        "aa:aa:aa:aa:aa:01": "wan",
        "aa:aa:aa:aa:aa:02": "off",
    }


@pytest.mark.asyncio
async def test_seeding_with_pins_ignores_a_role_file_lan_entry(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "LAN_INTERFACES": "eth1"}
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    assert await service.seed_pins_if_needed() is False


@pytest.mark.asyncio
async def test_seeding_does_not_add_a_second_wan_pin(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=wan"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02", master="br-lan")]
    assert await service.seed_pins_if_needed() is True
    assert store.parse_pins(env["pins"]) == {
        "aa:aa:aa:aa:aa:09": "wan",
        "aa:aa:aa:aa:aa:02": "lan",
    }


@pytest.mark.asyncio
async def test_stage1_auto_wan_request_pins_the_lan_members(env) -> None:
    env["stage2"] = False
    env["roles"] = {"WAN_IFACE": ""}
    lan = Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", master="br-lan")
    env["ports"] = [lan, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    ((pins, _kwargs),) = env["switches"]
    assert pins == {"aa:aa:aa:aa:aa:01": "lan", "aa:aa:aa:aa:aa:02": "wan"}
    assert [e for e, _d in env["audit"]] == ["network_port_auto_wan"]


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["setup_finished", "assigned", "wan_recovered"])
async def test_stage1_auto_wan_rechecks_ownership_before_launch(
    env, monkeypatch, change
) -> None:
    mac = "aa:aa:aa:aa:aa:02"
    port = _port("eth1", mac, master="br-guest")
    env["stage2"] = False
    env["ports"] = [port]

    if change == "setup_finished":
        probe = AsyncMock(side_effect=[False, True])
        monkeypatch.setattr("api.core.admin_state.probe_admin_flag", probe)
    elif change == "assigned":
        monkeypatch.setattr(
            store,
            "read_pins",
            lambda: {mac: "lan"} if service._mutation_lock.locked() else {},
        )
    else:
        monkeypatch.setattr(service, "list_ports", lambda: [WAN, port])

    await watcher.tick()

    assert env["switches"] == []
    assert not any(event == "network_port_auto_wan" for event, _ in env["audit"])
    if change == "setup_finished":
        assert probe.await_count == 2


@pytest.mark.asyncio
async def test_failed_stage1_auto_wan_is_not_retried(env, monkeypatch) -> None:
    env["stage2"] = False
    env["roles"] = {"WAN_IFACE": ""}
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]

    async def refused(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise service.wan_switch.WanSwitchError("helper did not start")

    monkeypatch.setattr(service.wan_switch, "start", refused)
    await watcher.tick()
    saved = env["db"].data[store.STATE_KEY]
    assert saved["aa:aa:aa:aa:aa:02"]["auto_wan_tried"] is True
    await watcher.tick()
    assert [e for e, _d in env["audit"]] == ["network_port_auto_wan_refused"]


@pytest.mark.asyncio
async def test_wan_change_demotes_the_pin_of_a_missing_wan_adapter(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=wan aa:aa:aa:aa:aa:01=lan"
    env["roles"] = {"WAN_IFACE": ""}
    env["ports"] = [
        Port(name="eth0", mac="aa:aa:aa:aa:aa:01", bus="builtin", master="br-lan"),
        _port("eth1", "aa:aa:aa:aa:aa:02"),
    ]
    await service.set_role("aa:aa:aa:aa:aa:02", "wan")
    ((pins, _kwargs),) = env["switches"]
    assert [m for m, r in pins.items() if r == "wan"] == ["aa:aa:aa:aa:aa:02"]
    assert pins["aa:aa:aa:aa:aa:09"] == "off"


@pytest.mark.asyncio
async def test_absent_pin_can_be_forgotten(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=wan aa:aa:aa:aa:aa:01=wan"
    env["ports"] = [WAN]
    with pytest.raises(service.PortRoleError) as err:
        await service.forget_absent_pin("aa:aa:aa:aa:aa:01")
    assert err.value.code == "ports.error.port_present"
    result = await service.forget_absent_pin("AA:AA:AA:AA:AA:09")
    assert result == {"applied": True, "removed": "wan"}
    assert env["pins"] == "aa:aa:aa:aa:aa:01=wan"
    with pytest.raises(service.PortRoleError) as err:
        await service.forget_absent_pin("aa:aa:aa:aa:aa:09")
    assert err.value.status == 404


@pytest.mark.asyncio
async def test_forget_waits_for_a_running_switch(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=lan"
    env["ports"] = [WAN]
    env["db"].data[store.WAN_SWITCH_KEY] = {
        "nonce": "n",
        "finished": False,
        "deadline": store.now() + 100,
    }
    with pytest.raises(service.PortRoleError):
        await service.forget_absent_pin("aa:aa:aa:aa:aa:09")


@pytest.mark.asyncio
async def test_overview_lists_absent_pins(env: dict[str, Any], monkeypatch) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:09=zone:iot aa:aa:aa:aa:aa:01=wan"
    env["ports"] = [WAN]
    monkeypatch.setattr(service, "unsupported_adapters", list)
    monkeypatch.setattr(service.zones_mod, "zones", dict)
    data = await service.overview()
    assert data["absent_pins"] == [
        {"mac": "aa:aa:aa:aa:aa:09", "pinned_role": "zone:iot", "zone": "iot"}
    ]


@pytest.mark.asyncio
async def test_overview_reuses_roles_and_reads_failover_off_loop(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    loop_thread = get_ident()
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    env["roles"]["TRUNK_INTERFACE"] = "eth1"
    monkeypatch.setitem(config.SYSTEM_CONFIG, "VLAN_BASE_INTERFACE", "")
    monkeypatch.setattr(service.zones_mod, "vlan_mode", lambda: True)
    monkeypatch.setattr(service, "unsupported_adapters", list)

    def read_status() -> dict[str, str]:
        assert get_ident() != loop_thread
        return {"LAST_SWAP_AT": "42"}

    unexpected_role_read = Mock()
    monkeypatch.setattr(config, "read_interface_roles", unexpected_role_read)
    monkeypatch.setattr(service.failover, "read_status", read_status)

    data = await service.overview()

    unexpected_role_read.assert_not_called()
    assert data["failover"]["status"] == {"LAST_SWAP_AT": "42"}
    assert [port["name"] for port in data["ports"] if port["vlan_base"]] == ["eth1"]


@pytest.mark.asyncio
async def test_stale_switch_record_does_not_latch_the_watcher(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    env["db"].data[store.WAN_SWITCH_KEY] = {
        "nonce": "old",
        "target_name": "eth1",
        "finished": False,
        "deadline": store.now() - wan_switch.STALE_AFTER_DEADLINE_SECONDS - 1,
    }
    await watcher.tick()
    record = env["db"].data[store.WAN_SWITCH_KEY]
    assert record["finished"] is True and record["result"] == "failed"
    assert [a[0] for a in env["alerts"]] == ["wan_switch_result"]
    assert ("link", "set", "eth1", "master", "br-lan") in env["ip"]


@pytest.mark.asyncio
async def test_switch_in_flight_still_pauses_layout_repair(env) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    env["db"].data[store.WAN_SWITCH_KEY] = {
        "nonce": "now",
        "finished": False,
        "deadline": store.now() + 60,
    }
    await watcher.tick()
    assert not any("master" in call for call in env["ip"])
    assert env["db"].data[store.WAN_SWITCH_KEY]["finished"] is False


def test_stale_and_in_flight() -> None:
    now = store.now()
    assert wan_switch.in_flight({"finished": False, "deadline": now})
    assert not wan_switch.in_flight({"finished": True, "deadline": now})
    old = {"finished": False, "deadline": now - 301}
    assert wan_switch.is_stale(old) and not wan_switch.in_flight(old)
    assert not wan_switch.in_flight(None)


def test_failover_request_waiting_blocks_a_manual_switch(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(wan_switch, "_run_dir", lambda: str(tmp_path))
    monkeypatch.setattr("api.network.ports.failover.recent_switch", lambda s: False)
    assert wan_switch._failover_busy() is None
    request = tmp_path / "wan-switch.request"
    request.write_text("NONCE=x\n", encoding="utf-8")
    assert "waiting" in (wan_switch._failover_busy() or "")
    old = store.now() - wan_switch.PENDING_REQUEST_SECONDS - 10
    os.utime(request, (old, old))
    assert wan_switch._failover_busy() is None
    monkeypatch.setattr("api.network.ports.failover.recent_switch", lambda s: True)
    assert "failover" in (wan_switch._failover_busy() or "")


@pytest.mark.asyncio
async def test_start_refuses_while_failover_is_busy(monkeypatch) -> None:
    db = FakeDB()
    monkeypatch.setattr(wan_switch, "db", db)
    monkeypatch.setattr(wan_switch, "IS_WINDOWS", False)
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(wan_switch, "_failover_busy", lambda: "the monitor is busy")
    with pytest.raises(wan_switch.WanSwitchError, match="monitor is busy"):
        await wan_switch.start(
            {},
            target_name="eth1",
            target_mac="aa",
            previous_name=None,
            auto_confirm=False,
        )
    assert db.data == {}


@pytest.mark.asyncio
async def test_stage1_auto_attach_is_audited(env: dict[str, Any]) -> None:
    env["stage2"] = False
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    assert (
        "network_port_auto_attached",
        {"mac": "aa:aa:aa:aa:aa:02", "name": "eth1", "stage": "setup"},
    ) in env["audit"]


@pytest.mark.asyncio
async def test_layout_repair_is_audited(env: dict[str, Any]) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan aa:aa:aa:aa:aa:02=lan"
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    assert ("network_port_layout_repaired", {"changes": ["eth1 -> br-lan"]}) in env[
        "audit"
    ]


@pytest.mark.asyncio
async def test_new_port_waiting_for_a_role_has_no_ipv6(env, monkeypatch) -> None:
    modes = {"eth1": "0"}
    monkeypatch.setattr(service, "addr_gen_mode", lambda name: modes.get(name))
    env["ports"] = [WAN, _port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    assert ("link", "set", "dev", "eth1", "addrgenmode", "none") in env["ip"]


@pytest.mark.asyncio
async def test_seeding_with_nothing_to_pin_still_arms_the_gate(env) -> None:
    env["roles"] = {"WAN_IFACE": "", "WAN_STATE": "none"}
    env["ports"] = [_port("eth0", "aa:aa:aa:aa:aa:01", carrier=False)]
    assert await service.seed_pins_if_needed() is False
    assert env["pins"] == ""
    assert env["conf"]["PORT_PINS_SEEDED"] == "true"


@pytest.mark.asyncio
async def test_unapproved_uplink_is_not_pinned_by_seeding(env) -> None:
    env["roles"] = {
        "WAN_IFACE": "eth1",
        "WAN_STATE": "carrier-unapproved",
        "WAN_MAC": "aa:aa:aa:aa:aa:02",
    }
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    await service.seed_pins_if_needed()
    assert "aa:aa:aa:aa:aa:02" not in store.parse_pins(env["pins"])
    overview = await service.overview()
    assert overview["wan_unapproved"] is True
    assert overview["ports"][0]["unapproved_wan"] is True


@pytest.mark.asyncio
async def test_admin_approves_the_unapproved_uplink(env) -> None:
    env["roles"] = {
        "WAN_IFACE": "eth1",
        "WAN_STATE": "carrier-unapproved",
        "WAN_MAC": "aa:aa:aa:aa:aa:02",
    }
    env["pins"] = "aa:aa:aa:aa:aa:09=wan"
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    result = await service.set_role("aa:aa:aa:aa:aa:02", "wan")
    assert result["applied"] is True and env["switches"] == []
    assert store.parse_pins(env["pins"]) == {
        "aa:aa:aa:aa:aa:02": "wan",
        "aa:aa:aa:aa:aa:09": "off",
    }
    assert service.wan_unapproved(env["roles"], store.read_pins()) is False


@pytest.mark.asyncio
async def test_unapproved_uplink_is_announced_once(env) -> None:
    env["roles"] = {
        "WAN_IFACE": "eth1",
        "WAN_STATE": "carrier-unapproved",
        "WAN_MAC": "aa:aa:aa:aa:aa:02",
    }
    env["ports"] = [_port("eth1", "aa:aa:aa:aa:aa:02")]
    await watcher.tick()
    await watcher.tick()
    titles = [a[2] for a in env["alerts"]]
    assert len([t for t in titles if "without approval" in t]) == 1


def test_renamed_pinned_wan_is_not_a_new_port() -> None:
    port = _port("enx001122334455", "00:11:22:33:44:55")
    pins = {"00:11:22:33:44:55": "wan"}
    assert service.effective_role(port, wan="eth1", pins=pins, trunk=None) == "wan"


@pytest.mark.asyncio
@pytest.mark.parametrize("ifindex", [17, None])
async def test_uplink_unplugged_is_announced_and_reapplied_once_back(
    env, ifindex
) -> None:
    env["pins"] = "aa:aa:aa:aa:aa:01=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "WAN_MAC": "aa:aa:aa:aa:aa:01"}
    env["ports"] = []
    await watcher.tick()
    await watcher.tick()
    assert [a[2] for a in env["alerts"]] == ["The internet (WAN) port was unplugged"]
    back = Port(
        name="eth0", mac="aa:aa:aa:aa:aa:01", bus="usb", carrier=True, ifindex=ifindex
    )
    env["ports"] = [back]
    await watcher.tick()
    await watcher.tick()
    ((pins, kwargs),) = env["switches"]
    assert pins == {"aa:aa:aa:aa:aa:01": "wan"}
    assert kwargs["target_name"] == "eth0" and kwargs["auto_confirm"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("blocker", ["changed_adapter", "write_refused"])
async def test_uplink_reapply_waits_for_fresh_adapter_and_saved_backoff(
    env, monkeypatch, blocker
) -> None:
    mac = "aa:aa:aa:aa:aa:01"
    env["pins"] = f"{mac}=wan"
    env["roles"] = {"WAN_IFACE": "eth0", "WAN_MAC": mac}
    await watcher.tick()
    env["ports"] = [Port(name="eth0", mac=mac, bus="usb", carrier=True, ifindex=5)]
    key = f"uplink:{mac}"
    previous = dict(env["db"].data[store.STATE_KEY][key])

    if blocker == "changed_adapter":
        fresh = Port(name="eth9", mac=mac, bus="usb", carrier=True, ifindex=6)
        monkeypatch.setattr(service, "list_ports", lambda: [fresh])
    else:
        write = env["db"].set

        async def refuse_state(key, value):
            if key == store.STATE_KEY:
                return False
            return await write(key, value)

        monkeypatch.setattr(env["db"], "set", refuse_state)

    await watcher.tick()

    assert env["switches"] == []
    assert env["db"].data[store.STATE_KEY][key] == previous


@pytest.mark.asyncio
async def test_pinned_wan_under_a_new_name_takes_the_uplink_back(env) -> None:
    env["pins"] = "00:11:22:33:44:55=wan"
    env["roles"] = {"WAN_IFACE": "", "WAN_MAC": ""}
    env["ports"] = [
        Port(
            name="enx001122334455",
            mac="00:11:22:33:44:55",
            bus="usb",
            carrier=True,
            ifindex=9,
        )
    ]
    await watcher.tick()
    ((_pins, kwargs),) = env["switches"]
    assert kwargs["target_name"] == "enx001122334455"
    assert not any(a[0] == "network_port" and "New" in a[2] for a in env["alerts"])
    await watcher.tick()
    assert len(env["switches"]) == 1


@pytest.mark.asyncio
async def test_stage1_auto_wan_waits_out_a_reseated_wan_cable(env, monkeypatch) -> None:
    env["stage2"] = False
    monkeypatch.setattr(watcher, "_wan_dark_since", None)
    dark_wan = _port("eth0", "aa:aa:aa:aa:aa:01", carrier=False)
    env["ports"] = [dark_wan, _port("eth1", "aa:aa:aa:aa:aa:02")]
    clock = {"t": 1_000_000}
    monkeypatch.setattr(store, "now", lambda: clock["t"])
    await watcher.tick()
    assert env["switches"] == []
    clock["t"] += watcher.WAN_DARK_GRACE_SECONDS
    await watcher.tick()
    assert [kw["target_name"] for _p, kw in env["switches"]] == ["eth1"]


@pytest.mark.asyncio
async def test_helper_deadline_replaces_the_guess(tmp_path, monkeypatch) -> None:
    db = FakeDB()
    monkeypatch.setattr(wan_switch, "db", db)
    monkeypatch.setattr(wan_switch, "deadline_path", lambda: tmp_path / "dl")
    monkeypatch.setattr(wan_switch, "confirm_path", lambda: tmp_path / "confirm")
    monkeypatch.setattr(wan_switch, "IS_WINDOWS", False)
    monkeypatch.setattr(wan_switch, "IS_DEVELOPMENT", False)
    now = store.now()
    db.data[store.WAN_SWITCH_KEY] = {
        "nonce": "n1",
        "deadline": now - 10,
        "finished": False,
        "confirmed": False,
    }
    assert (await wan_switch.current())["waiting"] is False
    with pytest.raises(wan_switch.WanSwitchNotReady):
        await wan_switch.confirm()
    assert not (tmp_path / "confirm").exists()
    (tmp_path / "dl").write_text(f"NONCE=n1\nDEADLINE={now + 100}\n", encoding="utf-8")
    assert (await wan_switch.current())["deadline"] == now + 100
    assert (await wan_switch.current())["waiting"] is True
    assert (await wan_switch.confirm())["confirmed"] is True
    assert (tmp_path / "confirm").read_text(encoding="utf-8").strip() == "n1"
    db.data[store.WAN_SWITCH_KEY]["confirmed"] = False
    (tmp_path / "dl").write_text(f"NONCE=n1\nDEADLINE={now - 1}\n", encoding="utf-8")
    assert (await wan_switch.confirm())["confirmed"] is False
    stored = db.data[store.WAN_SWITCH_KEY]["deadline"]
    (tmp_path / "dl").write_text(
        f"NONCE=other\nDEADLINE={now + 999}\n", encoding="utf-8"
    )
    assert (await wan_switch.current())["deadline"] == stored
