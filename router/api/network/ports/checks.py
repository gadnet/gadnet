from __future__ import annotations

import asyncio
import os
from typing import Any

from ...core.config import _WAN_INTERFACE_NAME_RE
from . import loop_guard

SYSFS_ROOT = "/sys"
PROC_ROOT = "/proc"

Check = dict[str, Any]


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _check(id_: str, severity: str, ref: str | None = None, **params: Any) -> Check:
    return {"id": id_, "severity": severity, "params": params, "ref": ref}


def _usb_bus_speed(port_name: str, sysfs_root: str) -> int | None:
    device = os.path.realpath(
        os.path.join(sysfs_root, "class", "net", port_name, "device")
    )
    for candidate in (device, os.path.dirname(device)):
        raw = _read(os.path.join(candidate, "speed"))
        if raw:
            try:
                return int(float(raw))
            except ValueError:
                return None
    return None


def _wan_checks(
    overview: dict[str, Any], ports: list[dict[str, Any]], proc_root: str
) -> list[Check]:
    wan = overview.get("wan")
    wan_row = next((p for p in ports if p["name"] == wan), None)
    out: list[Check] = []
    if wan_row is None:
        out.append(_check("no_wan", "warning"))
    elif wan_row.get("master"):
        out.append(
            _check(
                "wan_in_bridge",
                "critical",
                "RFC 7084",
                port=wan,
                bridge=wan_row["master"],
            )
        )
    else:
        out.append(_check("wan_separate", "ok", "RFC 7084", port=wan))
        carrier = wan_row.get("carrier")
        if type(carrier) is bool:
            out.append(_check("wan_cable", "ok" if carrier else "warning", port=wan))

    logical = overview.get("wan_l3") or wan
    if (
        wan_row is not None
        and isinstance(logical, str)
        and logical not in {".", ".."}
        and _WAN_INTERFACE_NAME_RE.fullmatch(logical)
    ):
        conf = os.path.join(proc_root, "sys", "net", "ipv4", "conf")
        values = [
            _read(os.path.join(conf, "all", "rp_filter")),
            _read(os.path.join(conf, logical, "rp_filter")),
        ]
        known = [
            int(value)
            for value in values
            if value is not None and value in {"0", "1", "2"}
        ]
        if len(known) == len(values):
            effective = max(known)
            out.append(
                _check(
                    "wan_rp_filter",
                    "ok" if effective in (1, 2) else "warning",
                    "BCP 38 (RFC 2827), BCP 84 (RFC 3704)",
                    port=wan,
                    mode=effective,
                )
            )
    return out


def _link_checks(
    ports: list[dict[str, Any]], lan_bridge: str, bridges: set[str], sysfs_root: str
) -> list[Check]:
    net = os.path.join(sysfs_root, "class", "net")
    bridge_mtus: dict[str, str | None] = {}
    out: list[Check] = []
    for port in ports:
        name = port["name"]
        if port.get("carrier"):
            duplex = (
                port["duplex"]
                if "duplex" in port
                else _read(os.path.join(net, name, "duplex"))
            )
            if duplex == "half":
                out.append(
                    _check("half_duplex", "warning", "IEEE 802.3 clause 28", port=name)
                )

        bridge = (
            port["master"]
            if "master" in port
            else (lan_bridge if port.get("attached") else None)
        )
        if bridge in bridges:
            if bridge not in bridge_mtus:
                bridge_mtus[bridge] = _read(os.path.join(net, bridge, "mtu"))
            bridge_mtu = bridge_mtus[bridge]
            mtu = (
                port["mtu"] if "mtu" in port else _read(os.path.join(net, name, "mtu"))
            )
            if bridge_mtu and mtu and str(mtu) != bridge_mtu:
                out.append(
                    _check(
                        "mtu_mismatch",
                        "warning",
                        "IEEE 802.1Q",
                        port=name,
                        mtu=str(mtu),
                        bridge_mtu=bridge_mtu,
                    )
                )

        if port.get("bus") == "usb":
            fast = (port.get("speed_mbps") or 0) >= 1000 or "Gb/s" in str(
                port.get("adapter") or ""
            )
            if fast:
                bus_speed = _usb_bus_speed(name, sysfs_root)
                if bus_speed is not None and bus_speed <= 480:
                    out.append(_check("usb2_bottleneck", "warning", None, port=name))
    return out


def _carrier(name: str, carriers: dict[str, bool | None], sysfs_root: str) -> bool:
    if name in carriers:
        return carriers[name] is True
    return _read(os.path.join(sysfs_root, "class", "net", name, "carrier")) == "1"


def _bridge_checks(
    ports: list[dict[str, Any]], bridges: list[str], sysfs_root: str
) -> list[Check]:
    carriers = {port["name"]: port["carrier"] for port in ports if "carrier" in port}
    out: list[Check] = []
    for br in bridges:
        members = loop_guard.wired_members(br, sysfs_root)
        for name in members:
            if loop_guard.port_state(br, name, sysfs_root) == "4":
                out.append(
                    _check(
                        "loop_blocked",
                        "critical",
                        "IEEE 802.1D §17",
                        port=name,
                        bridge=br,
                    )
                )
        cabled = [m for m in members if _carrier(m, carriers, sysfs_root)]
        if len(cabled) >= 2 and loop_guard.stp_off(br, sysfs_root):
            out.append(
                _check(
                    "loop_risk",
                    "info",
                    "IEEE 802.1D §17",
                    count=len(cabled),
                    bridge=br,
                )
            )
    return out


def _configuration_checks(
    overview: dict[str, Any], ports: list[dict[str, Any]]
) -> list[Check]:
    out: list[Check] = []
    if not overview.get("vlan_mode", True):
        stranded = [
            p["name"]
            for p in ports
            if p.get("zone") or (p.get("trunk") or {}).get("tagged")
        ]
        if stranded:
            out.append(
                _check("zone_ports_flat", "warning", None, ports=", ".join(stranded))
            )

    waiting = [p["name"] for p in ports if p.get("role") == "new"]
    if waiting:
        out.append(
            _check(
                "ports_waiting",
                "warning",
                None,
                ports=", ".join(waiting),
                count=len(waiting),
            )
        )
    for adapter in overview.get("unsupported", []):
        out.append(
            _check(
                "no_driver",
                "warning",
                None,
                usb_id=adapter.get("usb_id"),
                product=adapter.get("product") or "",
            )
        )
    return out


def run_checks(
    overview: dict[str, Any],
    *,
    sysfs_root: str = SYSFS_ROOT,
    proc_root: str = PROC_ROOT,
) -> list[Check]:
    ports: list[dict[str, Any]] = overview.get("ports", [])
    bridge = str(overview.get("bridge") or "br-lan")
    bridges = loop_guard.bridges(sysfs_root)
    return (
        _wan_checks(overview, ports, proc_root)
        + _link_checks(ports, bridge, set(bridges), sysfs_root)
        + _bridge_checks(ports, bridges, sysfs_root)
        + _configuration_checks(overview, ports)
    )


async def best_practice_checks(overview: dict[str, Any]) -> list[Check]:
    return await asyncio.to_thread(run_checks, overview)


async def read_live_port_checks() -> list[Check]:
    from ...core.config import read_interface_roles
    from . import service, store, zones
    from .inventory import unsupported_adapters

    ports, roles, pins = await service.snapshot()
    if not roles:
        raise OSError("Port roles are unavailable")

    def observe() -> list[Check]:
        wan = roles.get("WAN_IFACE") or None
        trunk = roles.get("TRUNK_INTERFACE") or None
        trunks = zones.parse_all(store.read_conf(zones.TRUNK_KEY))
        overview = {
            "bridge": service.bridge_name(),
            "wan": wan,
            "wan_l3": roles.get("WAN_L3_IFACE") or wan,
            "vlan_mode": zones.vlan_mode(),
            "unsupported": [adapter.to_dict() for adapter in unsupported_adapters()],
            "ports": [
                {
                    **port.to_dict(),
                    "role": service.effective_role(
                        port, wan=wan, pins=pins, trunk=trunk
                    ),
                    "zone": store.zone_of(pins.get(port.mac)),
                    "trunk": trunks[port.mac].to_dict() if port.mac in trunks else None,
                }
                for port in ports
            ],
        }
        found = run_checks(overview)
        if roles != read_interface_roles():
            raise OSError("Port roles changed during observation")
        return found

    return await asyncio.to_thread(observe)
