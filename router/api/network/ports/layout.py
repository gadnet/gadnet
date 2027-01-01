from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from . import store
from . import zones as zones_mod
from .inventory import Port

logger = get_module_logger(__name__)

_OWN_SUBIF_RE = re.compile(r"^p[0-9a-f]{6}\.\d{1,4}$")
_DETACHED = ""


@dataclass
class PortPlan:
    master: str | None
    subifs: dict[str, tuple[int, str]] = field(
        default_factory=dict
    )
    up: bool = True
    isolate_v6: bool = False


def plan_port(
    port: Port,
    pin: str | None,
    trunk: zones_mod.TrunkConfig | None,
    *,
    lan_bridge: str,
    vlan: bool,
    zone_info: dict[str, dict[str, Any]],
) -> PortPlan:
    def bridge_of(zone_id: str) -> str:
        info = zone_info.get(zone_id)
        return (
            str(info["bridge"]) if (vlan and info and info.get("bridge")) else _DETACHED
        )

    zone_id = store.zone_of(pin)
    if pin == "off":
        return PortPlan(_DETACHED, up=False, isolate_v6=True)
    if pin == "wan2":
        return PortPlan(_DETACHED)
    if pin == "lan":
        return PortPlan(lan_bridge)
    if zone_id:
        master = bridge_of(zone_id)
        return PortPlan(master, isolate_v6=not master)
    if pin == "trunk" and trunk is not None:
        if trunk.native == "lan":
            master = lan_bridge
        elif trunk.native == "none":
            master = _DETACHED
        else:
            master = bridge_of(trunk.native)
        subifs: dict[str, tuple[int, str]] = {}
        if vlan:
            for tagged_zone, vid in trunk.tagged.items():
                br = bridge_of(tagged_zone)
                if br:
                    subifs[zones_mod.subif_name(port.mac, vid)] = (vid, br)
        return PortPlan(master, subifs, isolate_v6=not master)
    if pin == "trunk":
        return PortPlan(lan_bridge)
    return PortPlan(None)


async def _checked_ip(*args: str) -> None:
    from .service import PortRoleError, _ip

    rc, err = await _ip(*args)
    if rc != 0:
        raise PortRoleError(
            "ports.error.attach_failed", f"{' '.join(args)}: {err}", 500
        )


async def _reconcile_vlan_base(
    zone_info: dict[str, dict[str, Any]],
    present: set[str],
    net: str,
    changes: list[str],
    failures: list[Exception],
) -> None:
    from ...core.config import resolve_vlan_base_interface, vlan_subif_name

    base = resolve_vlan_base_interface()
    if not base or base not in present:
        return
    for info in zone_info.values():
        vid = info.get("vlan_id")
        name = info.get("interface")
        bridge = str(info.get("bridge") or "")
        if not isinstance(vid, int) or not bridge or bridge not in present:
            continue
        if not name or name != vlan_subif_name(base, vid):
            continue
        try:
            if name not in present:
                await _checked_ip(
                    "link",
                    "add",
                    "link",
                    base,
                    "name",
                    name,
                    "type",
                    "vlan",
                    "id",
                    str(vid),
                )
                changes.append(f"{name} created")
            master_link = os.path.join(net, name, "master")
            current = (
                os.path.basename(os.path.realpath(master_link))
                if os.path.exists(master_link)
                else ""
            )
            if current != bridge:
                await _checked_ip("link", "set", name, "master", bridge)
                changes.append(f"{name} -> {bridge}")
            if name not in present or current != bridge:
                await _checked_ip("link", "set", name, "up")
            _forget_failure(name)
        except Exception as exc:  # noqa: BLE001
            _note_failure(name, exc)
            failures.append(exc)


_LOGGED_FAILURES: dict[str, str] = {}


def _note_failure(name: str, exc: Exception) -> None:
    text = str(exc)
    if _LOGGED_FAILURES.get(name) == text:
        logger.debug("Port layout: %s still not applied: %s", name, text)
        return
    _LOGGED_FAILURES[name] = text
    logger.warning("Port layout: %s skipped this pass: %s", name, text)


def _forget_failure(name: str) -> None:
    if _LOGGED_FAILURES.pop(name, None) is not None:
        logger.info("Port layout: %s applied again", name)


async def _apply_plan(
    port: Port,
    plan: PortPlan,
    *,
    present: set[str],
    lan_bridge: str,
    net: str,
    changes: list[str],
) -> None:
    from .service import PortRoleError, isolate_ipv6, restore_ipv6

    if present:
        needed = [plan.master] if plan.master else []
        needed += [bridge for _vid, bridge in plan.subifs.values()]
        for bridge in needed:
            if bridge != lan_bridge and bridge not in present:
                raise PortRoleError(
                    "ports.error.attach_failed",
                    f"bridge {bridge} of {port.name} does not exist",
                    500,
                )

    if plan.master is not None:
        current = port.master or _DETACHED
        if plan.master != current:
            if plan.master:
                await _checked_ip("link", "set", port.name, "master", plan.master)
                changes.append(f"{port.name} -> {plan.master}")
            else:
                await _checked_ip("link", "set", port.name, "nomaster")
                changes.append(f"{port.name} detached")
        if plan.master != current or port.admin_up is not plan.up:
            await _checked_ip("link", "set", port.name, "up" if plan.up else "down")
        if plan.isolate_v6:
            if await isolate_ipv6(port.name):
                changes.append(f"{port.name} IPv6 off")
        elif plan.master:
            await restore_ipv6(port.name)
    for name, (vid, bridge) in plan.subifs.items():
        if name not in present:
            await _checked_ip(
                "link",
                "add",
                "link",
                port.name,
                "name",
                name,
                "type",
                "vlan",
                "id",
                str(vid),
            )
            changes.append(f"{name} created")
        master_link = os.path.join(net, name, "master")
        current_sub = (
            os.path.basename(os.path.realpath(master_link))
            if os.path.exists(master_link)
            else ""
        )
        if current_sub != bridge:
            await _checked_ip("link", "set", name, "master", bridge)
            changes.append(f"{name} -> {bridge}")
        await _checked_ip("link", "set", name, "up")


def _configured_subinterfaces(
    trunks: dict[str, zones_mod.TrunkConfig], pins: dict[str, str], wan_mac: str | None
) -> tuple[set[str], set[str]]:
    wanted: set[str] = set()
    collisions: set[str] = set()
    for mac, cfg in trunks.items():
        if mac == wan_mac or pins.get(mac) != "trunk":
            continue
        for vid in cfg.tagged.values():
            name = zones_mod.subif_name(mac, vid)
            if name in wanted:
                collisions.add(name)
            wanted.add(name)
    return wanted, collisions


async def _remove_stale_subinterfaces(
    present: set[str],
    wanted: set[str],
    changes: list[str],
    failures: list[Exception],
) -> None:
    for name in sorted(present - wanted):
        if not _OWN_SUBIF_RE.fullmatch(name):
            continue
        try:
            await _checked_ip("link", "del", name)
            changes.append(f"{name} removed")
        except Exception as error:
            _note_failure(name, error)
            failures.append(error)


async def reconcile(
    ports: list[Port],
    pins: dict[str, str],
    *,
    wan: str | None,
    lan_bridge: str,
    sysfs_root: str = "/sys",
    strict: bool = True,
) -> list[str]:
    from .service import PortRoleError

    vlan = zones_mod.vlan_mode()
    zone_info = zones_mod.zones() if vlan else {}
    trunks = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY))
    net = os.path.join(sysfs_root, "class", "net")
    try:
        present = set(os.listdir(net))
    except OSError:
        present = set()

    changes: list[str] = []
    failures: list[Exception] = []
    wan_mac = next((port.mac for port in ports if wan and port.name == wan), None)
    wanted_subifs, collisions = (
        _configured_subinterfaces(trunks, pins, wan_mac) if vlan else (set(), set())
    )
    zones_unknown = vlan and not zone_info
    for port in ports:
        if not port.mac or (wan and port.name == wan):
            continue
        pin = pins.get(port.mac)
        if zones_unknown and (
            store.zone_of(pin) or (pin == "trunk" and port.mac in trunks)
        ):
            continue
        plan = plan_port(
            port,
            pin,
            trunks.get(port.mac),
            lan_bridge=lan_bridge,
            vlan=vlan,
            zone_info=zone_info,
        )
        if plan.master is None:
            continue
        try:
            conflicting = plan.subifs.keys() & collisions
            if conflicting:
                raise PortRoleError(
                    "ports.error.subif_collision",
                    f"multiple trunk ports claim {', '.join(sorted(conflicting))}",
                    409,
                )
            await _apply_plan(
                port,
                plan,
                present=present,
                lan_bridge=lan_bridge,
                net=net,
                changes=changes,
            )
            _forget_failure(port.name)
        except Exception as exc:  # noqa: BLE001
            _note_failure(port.name, exc)
            failures.append(exc)

    if vlan and zone_info:
        await _reconcile_vlan_base(zone_info, present, net, changes, failures)

    if zones_unknown and any(
        mac != wan_mac and (store.zone_of(pin) or (pin == "trunk" and mac in trunks))
        for mac, pin in pins.items()
    ):
        logger.warning(
            "Port layout: the zone manager reports no zones; zone ports left as they are"
        )
    else:
        await _remove_stale_subinterfaces(present, wanted_subifs, changes, failures)
    if changes:
        logger.info("Port layout: %s", "; ".join(changes))
    if strict and failures:
        raise failures[0]
    from . import priority_tags

    await priority_tags.reconcile(changed=bool(changes) or strict)
    return changes
