from __future__ import annotations

import asyncio
import json
import os
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from ...core.config import _enumerate_wired_from_sysfs, _wan_sort_key

SYSFS_ROOT = "/sys"
_ADAPTERS_PATH = (
    Path(__file__).resolve().parents[2] / "data" / "usb_ethernet_adapters.json"
)

_NET_INTERFACE_CLASSES = frozenset({"02", "0a"})
_NIC_VENDORS = frozenset(
    {"0bda", "0b95", "2357", "13b1", "17ef", "05ac", "0df6", "2001"}
)


@dataclass
class Port:

    name: str
    mac: str
    bus: str
    driver: str | None = None
    usb_id: str | None = None
    adapter: str | None = None
    carrier: bool | None = None
    speed_mbps: int | None = None
    master: str | None = None
    mtu: int | None = None
    duplex: str | None = None
    ifindex: int | None = None
    admin_up: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UnsupportedAdapter:

    usb_id: str
    path: str
    product: str | None = None
    adapter: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def read_vlan_attachments(
    port: Port,
    vlan_id: int,
    *,
    sysfs_root: str = SYSFS_ROOT,
) -> list[dict[str, str | int | bool | None]]:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    rc, output, _ = await run_command_with_timeout(
        ["ip", "-j", "-d", "link", "show", "type", "vlan"],
        timeout=2,
        quiet_timeout=True,
    )
    if rc != 0:
        raise OSError("VLAN link inventory unavailable")
    return await asyncio.to_thread(_vlan_attachments, port, vlan_id, output, sysfs_root)


def _vlan_attachments(
    port: Port, vlan_id: int, output: bytes, sysfs_root: str
) -> list[dict[str, str | int | bool | None]]:
    links = json.loads(output)
    if not isinstance(links, list):
        raise ValueError("Invalid VLAN link inventory")
    net = Path(sysfs_root) / "class" / "net"
    parent_index = int((net / port.name / "ifindex").read_text(encoding="ascii"))
    if port.ifindex is not None and parent_index != port.ifindex:
        raise ValueError("Wired port changed since inventory read")
    rows: list[dict[str, str | int | bool | None]] = []
    for link in links:
        if link == {}:
            continue
        info = link["linkinfo"]
        if info["info_kind"] != "vlan" or type(info["info_data"]["id"]) is not int:
            raise ValueError("Invalid VLAN link record")
        if info["info_data"]["id"] != vlan_id or "link_netnsid" in link:
            continue
        parent = link.get("link")
        if parent is not None and parent != port.name:
            continue
        name = link["ifname"]
        if (
            not isinstance(name, str)
            or not name
            or Path(name).name != name
            or name in {".", ".."}
        ):
            raise ValueError("Invalid VLAN interface name")
        device = net / name
        if int((device / "ifindex").read_text(encoding="ascii")) != link["ifindex"]:
            raise ValueError("VLAN interface changed since link inventory read")
        if int((device / "iflink").read_text(encoding="ascii")) != parent_index:
            if parent == port.name:
                raise ValueError("VLAN parent changed since link inventory read")
            continue
        try:
            master = (device / "master").readlink().name
        except FileNotFoundError:
            master = None
        bridge = master if (device / "master" / "bridge").is_dir() else None
        rows.append(
            {
                "interface": name,
                "vlan_id": vlan_id,
                "master": master,
                "bridge": bridge,
                "admin_up": _read_admin_up(str(device / "flags")),
            }
        )
    return rows


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _read_admin_up(path: str) -> bool | None:
    try:
        return bool(int(_read(path) or "", 16) & 1)
    except ValueError:
        return None


@lru_cache(maxsize=1)
def known_adapters() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(_ADAPTERS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for row in data.get("adapters", []):
        key = str(row.get("usb_id", "")).lower()
        if key:
            out[key] = row
    return out


def _int_or_none(raw: str | None) -> int | None:
    try:
        return int(raw) if raw else None
    except ValueError:
        return None


def _usb_id_near(device_dir: str) -> str | None:
    for candidate in (device_dir, os.path.dirname(device_dir)):
        vid = _read(os.path.join(candidate, "idVendor"))
        pid = _read(os.path.join(candidate, "idProduct"))
        if vid and pid:
            return f"{vid.lower()}:{pid.lower()}"
    return None


def _bus_of(device_dir: str) -> str:
    if not device_dir:
        return "unknown"
    if "usb" in device_dir:
        return "usb"
    if "pci" in device_dir:
        return "pci"
    return "builtin"


def read_port(name: str, sysfs_root: str = SYSFS_ROOT) -> Port:
    base = os.path.join(sysfs_root, "class", "net", name)
    device_link = os.path.join(base, "device")
    device_dir = os.path.realpath(device_link) if os.path.exists(device_link) else ""
    driver_link = os.path.join(base, "device", "driver")
    driver = (
        os.path.basename(os.path.realpath(driver_link))
        if os.path.exists(driver_link)
        else None
    )
    bus = _bus_of(device_dir)
    usb_id = _usb_id_near(device_dir) if bus == "usb" else None
    carrier_raw = _read(os.path.join(base, "carrier"))
    speed_raw = _read(os.path.join(base, "speed"))
    try:
        speed = int(speed_raw) if speed_raw else None
    except ValueError:
        speed = None
    master_link = os.path.join(base, "master")
    master = (
        os.path.basename(os.path.realpath(master_link))
        if os.path.exists(master_link)
        else None
    )
    adapter = known_adapters().get(usb_id or "", {}).get("name") if usb_id else None
    mac = (_read(os.path.join(base, "address")) or "").lower()
    from ...core.config import _get_system_value

    clone = str(_get_system_value("WAN_MAC_CLONE", "") or "").lower()
    real = str(_get_system_value("WAN_PORT_MAC", "") or "").lower()
    if clone and real and mac == clone:
        mac = real
    return Port(
        name=name,
        mac=mac,
        bus=bus,
        driver=driver,
        usb_id=usb_id,
        adapter=adapter,
        carrier=None if carrier_raw is None else carrier_raw == "1",
        speed_mbps=speed if speed and speed > 0 else None,
        master=master,
        mtu=_int_or_none(_read(os.path.join(base, "mtu"))),
        duplex=_read(os.path.join(base, "duplex")) if carrier_raw == "1" else None,
        ifindex=_int_or_none(_read(os.path.join(base, "ifindex"))),
        admin_up=_read_admin_up(os.path.join(base, "flags")),
    )


def list_ports(sysfs_root: str = SYSFS_ROOT) -> list[Port]:
    names = _enumerate_wired_from_sysfs(os.path.join(sysfs_root, "class", "net"))
    return [read_port(n, sysfs_root) for n in sorted(names, key=_wan_sort_key)]


def unsupported_adapters(sysfs_root: str = SYSFS_ROOT) -> list[UnsupportedAdapter]:
    root = os.path.join(sysfs_root, "bus", "usb", "devices")
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    found: dict[str, UnsupportedAdapter] = {}
    bound: set[str] = set()
    for entry in entries:
        if ":" not in entry:
            continue
        iface_dir = os.path.join(root, entry)
        device_name = entry.split(":", 1)[0]
        if os.path.exists(os.path.join(iface_dir, "driver")):
            bound.add(device_name)
            continue
        cls = (_read(os.path.join(iface_dir, "bInterfaceClass")) or "").lower()
        device_dir = os.path.join(root, device_name)
        vid = (_read(os.path.join(device_dir, "idVendor")) or "").lower()
        pid = (_read(os.path.join(device_dir, "idProduct")) or "").lower()
        if not vid or not pid:
            continue
        usb_id = f"{vid}:{pid}"
        known = known_adapters().get(usb_id)
        is_network = cls in _NET_INTERFACE_CLASSES or (
            cls == "ff" and (known is not None or vid in _NIC_VENDORS)
        )
        if not is_network:
            continue
        found.setdefault(
            device_name,
            UnsupportedAdapter(
                usb_id=usb_id,
                path=device_name,
                product=_read(os.path.join(device_dir, "product")),
                adapter=(known or {}).get("name"),
                notes=list((known or {}).get("notes", [])),
            ),
        )
    return [a for dev, a in found.items() if dev not in bound]
