from __future__ import annotations

import asyncio
import ipaddress
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import wraps
from typing import Any, ParamSpec, TypeVar

from ...core.config import (
    _get_system_value,
    invalidate_wan_interface_cache,
    read_interface_roles,
    resolve_vlan_base_interface,
)
from ...infrastructure.logging.logger_factory import get_module_logger
from . import failover, layout, link_settings, store, wan_config, wan_switch
from . import zones as zones_mod
from .bridge_fdb import neigh_mac, port_of_client, port_of_mac
from .inventory import Port, list_ports, unsupported_adapters
from .suggest import suggest_role

logger = get_module_logger(__name__)
_mutation_lock = asyncio.Lock()
_P = ParamSpec("_P")
_R = TypeVar("_R")


def _serialized(fn: Callable[_P, Awaitable[_R]]) -> Callable[_P, Awaitable[_R]]:
    @wraps(fn)
    async def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        async with _mutation_lock:
            return await fn(*args, **kwargs)

    return wrapped


class PortRoleError(Exception):

    def __init__(self, code: str, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def bridge_name() -> str:
    return str(_get_system_value("BRIDGE_LAN", "br-lan"))


async def refuse_during_wan_switch() -> None:
    if wan_switch.in_flight(await wan_switch.current()):
        raise PortRoleError(
            "ports.error.wan_switch_in_progress",
            "an internet port change is still being applied or waits for "
            "confirmation; try again when it has finished",
        )


def household_active() -> bool:
    from ...core.admin_state import household_surface_active

    return household_surface_active()


def _wan_name(roles: dict[str, str]) -> str | None:
    return roles.get("WAN_IFACE") or None


UNAPPROVED_WAN_STATE = "carrier-unapproved"


def wan_unapproved(roles: dict[str, str], pins: dict[str, store.PinRole]) -> bool:
    if not _wan_name(roles) or roles.get("WAN_STATE") != UNAPPROVED_WAN_STATE:
        return False
    mac = (roles.get("WAN_MAC") or "").lower()
    return not mac or mac not in pins


def effective_role(
    port: Port, *, wan: str | None, pins: dict[str, store.PinRole], trunk: str | None
) -> str:
    if wan and port.name == wan:
        return "wan"
    pinned = pins.get(port.mac)
    if pinned == "wan2":
        return "wan2"
    if pinned == "off":
        return "off"
    if store.zone_of(pinned):
        return "zone"
    if port.master == bridge_name():
        return "trunk" if pinned == "trunk" or port.name == trunk else "lan"
    if pinned in ("lan", "trunk"):
        return pinned
    if pinned == "wan":
        return "wan"
    return "new"


async def _ip(*args: str) -> tuple[int, str]:
    rc, _out, err = await _ip_out(*args)
    return rc, err


async def _ip_out(*args: str) -> tuple[int, str, str]:
    from ...infrastructure.system.privileged import priv_command_argv
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    rc, out, err = await run_command_with_timeout(
        priv_command_argv("ip", *args), timeout=10.0
    )
    return (
        rc,
        out.decode(errors="replace"),
        err.decode(errors="replace").strip(),
    )


PROC_ROOT = "/proc"
_ADDR_GEN_NONE = "1"


def addr_gen_mode(name: str) -> str | None:
    path = os.path.join(PROC_ROOT, "sys", "net", "ipv6", "conf", name, "addr_gen_mode")
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


async def isolate_ipv6(name: str) -> bool:
    mode = await asyncio.to_thread(addr_gen_mode, name)
    if mode is None or mode == _ADDR_GEN_NONE:
        return False
    try:
        rc, err = await _ip("link", "set", "dev", name, "addrgenmode", "none")
    except OSError as exc:
        rc, err = 1, str(exc)
    if rc != 0:
        logger.warning("Port %s: IPv6 address generation not disabled: %s", name, err)
        return False
    try:
        rc, err = await _ip("-6", "addr", "flush", "dev", name)
    except OSError as exc:
        rc, err = 1, str(exc)
    if rc != 0:
        logger.warning("Port %s: IPv6 addresses not flushed: %s", name, err)
    return True


async def restore_ipv6(name: str) -> bool:
    mode = await asyncio.to_thread(addr_gen_mode, name)
    if mode != _ADDR_GEN_NONE:
        return False
    try:
        rc, err = await _ip("link", "set", "dev", name, "addrgenmode", "eui64")
    except OSError as exc:
        rc, err = 1, str(exc)
    if rc != 0:
        logger.warning("Port %s: IPv6 address generation not restored: %s", name, err)
        return False
    return True


async def attach_to_lan(port: Port) -> None:
    rc, err = await _ip("link", "set", port.name, "master", bridge_name())
    if rc != 0:
        raise PortRoleError("ports.error.attach_failed", f"{port.name}: {err}", 500)
    rc, err = await _ip("link", "set", port.name, "up")
    if rc != 0:
        raise PortRoleError("ports.error.attach_failed", f"{port.name}: {err}", 500)
    await restore_ipv6(port.name)
    logger.info("Port %s (%s) attached to %s", port.name, port.mac, bridge_name())


async def detach(port: Port, *, down: bool) -> None:
    if port.master:
        rc, err = await _ip("link", "set", port.name, "nomaster")
        if rc != 0:
            raise PortRoleError("ports.error.attach_failed", f"{port.name}: {err}", 500)
    rc, err = await _ip("link", "set", port.name, "down" if down else "up")
    if rc != 0:
        raise PortRoleError("ports.error.attach_failed", f"{port.name}: {err}", 500)
    await isolate_ipv6(port.name)
    logger.info("Port %s (%s) detached (down=%s)", port.name, port.mac, down)


@dataclass(frozen=True)
class AdminAttachment:

    port: str
    bridge: str
    vid: int | None = None


def _normalise_ip(client_ip: str) -> tuple[str, int] | None:
    try:
        addr = ipaddress.ip_address(client_ip.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped), 4
    return str(addr), addr.version


async def _client_mac_v6(ip: str) -> str | None:
    rc, out, _err = await _ip_out("-6", "neigh", "show", ip)
    return neigh_mac(out, ip) if rc == 0 else None


async def admin_attachment(client_ip: str | None) -> AdminAttachment | None:
    if not client_ip:
        return None
    parsed = _normalise_ip(client_ip)
    if parsed is None:
        return None
    ip, version = parsed
    mac: str | None = None
    if version == 6:
        mac = await _client_mac_v6(ip)
        if not mac:
            return None
    for bridge in [bridge_name(), *zones_mod.zone_bridges()]:
        if mac is None:
            found = await asyncio.to_thread(port_of_client, bridge, ip)
        else:
            found = await asyncio.to_thread(port_of_mac, bridge, mac)
        if not found:
            continue
        physical = await asyncio.to_thread(zones_mod.physical_of, found)
        vid: int | None = None
        if physical != found:
            tail = found.rpartition(".")[2]
            vid = int(tail) if tail.isdigit() else None
        return AdminAttachment(physical, bridge, vid)
    return None


async def admin_port_name(client_ip: str | None) -> str | None:
    found = await admin_attachment(client_ip)
    return found.port if found else None


def _keeps_admin_path(
    admin: AdminAttachment,
    port: Port,
    pin: str,
    trunk: zones_mod.TrunkConfig | None,
    *,
    base_trunk: bool,
) -> bool:
    vlan = zones_mod.vlan_mode()
    plan = layout.plan_port(
        port,
        pin,
        trunk,
        lan_bridge=bridge_name(),
        vlan=vlan,
        zone_info=zones_mod.zones() if vlan else {},
    )
    if admin.vid is None:
        return plan.master == admin.bridge
    if pin == "trunk" and trunk is None:
        return base_trunk
    return (admin.vid, admin.bridge) in set(plan.subifs.values())


async def _refuse_admin_move(
    port: Port,
    pin: str,
    trunk: zones_mod.TrunkConfig | None,
    *,
    client_ip: str | None,
    base_trunk: bool = False,
) -> None:
    admin = await admin_attachment(client_ip)
    if admin is None or admin.port != port.name:
        return
    if not _keeps_admin_path(admin, port, pin, trunk, base_trunk=base_trunk):
        raise PortRoleError(
            "ports.error.admin_port_move",
            "this is the port your own device is connected through",
        )


def _stored_mtu(mac: str) -> int | None:
    entry = link_settings.parse_all(store.read_conf(store.LINK_KEY)).get(mac)
    return entry.mtu if entry else None


def _refuse_small_bridge_mtu(port: Port, mtu: int | None) -> None:
    if mtu is not None and mtu < link_settings.BRIDGE_MTU_MIN:
        raise PortRoleError(
            "ports.error.mtu_too_small_for_lan",
            f"{port.name} has MTU {mtu}; a port in a bridge needs at least "
            f"{link_settings.BRIDGE_MTU_MIN} (IPv6) - only the internet port "
            "may go lower",
        )


async def reconcile_layout() -> list[str]:
    ports, roles, pins = await snapshot()
    return await layout.reconcile(
        ports, pins, wan=_wan_name(roles), lan_bridge=bridge_name()
    )


def _read_snapshot() -> tuple[list[Port], dict[str, str], dict[str, store.PinRole]]:
    return list_ports(), read_interface_roles(), store.read_pins()


async def snapshot() -> tuple[list[Port], dict[str, str], dict[str, store.PinRole]]:
    return await asyncio.to_thread(_read_snapshot)


async def find_port(mac: str) -> Port:
    mac = store.normalise_mac(mac)
    ports = await asyncio.to_thread(list_ports)
    port = next((p for p in ports if p.mac == mac), None)
    if port is None:
        raise PortRoleError("ports.error.not_found", f"no port with MAC {mac}", 404)
    return port


@_serialized
async def restart_port(mac: str, *, client_ip: str | None = None) -> dict[str, Any]:
    await refuse_during_wan_switch()
    port = await find_port(mac)
    if port.admin_up is not True:
        raise PortRoleError(
            "ports.error.restart_inactive",
            "Only an enabled network adapter can be restarted.",
        )
    admin_port = await admin_port_name(client_ip)
    if admin_port is None or admin_port == port.name:
        raise PortRoleError(
            "ports.error.restart_admin_path",
            "Connect through another adapter before restarting this one.",
        )

    async def cycle() -> None:
        try:
            rc, err = await _ip("link", "set", "dev", port.name, "down")
            if rc:
                raise PortRoleError(
                    "ports.error.restart_failed",
                    "The network adapter could not be restarted.",
                    500,
                )
            await asyncio.sleep(0.5)
        finally:
            rc, err = await _ip("link", "set", "dev", port.name, "up")
            if rc:
                logger.error(
                    "Port %s: restore after link restart failed: %s", port.name, err
                )
                raise PortRoleError(
                    "ports.error.restart_restore_failed",
                    "The network adapter could not be brought back up.",
                    500,
                )

    operation = asyncio.create_task(cycle())
    try:
        await asyncio.shield(operation)
    except asyncio.CancelledError:
        await operation
        raise
    logger.info("Port %s (%s): link restarted", port.name, port.mac)
    return {"restarted": True, "interface": port.name, "mac": port.mac}


def _read_overview_settings(
    roles: dict[str, str],
) -> tuple[str, dict[str, Any]]:
    in_vlan_mode = zones_mod.vlan_mode()
    vlan_base = resolve_vlan_base_interface(roles=roles) if in_vlan_mode else ""
    return vlan_base, {
        "stage": "household" if household_active() else "setup",
        "bridge": bridge_name(),
        "unsupported": [adapter.to_dict() for adapter in unsupported_adapters()],
        "network_mode": str(_get_system_value("NETWORK_MODE", "auto")),
        "kernel": os.uname().release if hasattr(os, "uname") else None,
        "confirm_seconds": wan_switch.confirm_seconds(),
        "vlan_mode": in_vlan_mode,
        "wan_config": wan_config.read_config().to_dict(),
        "pppoe_available": wan_config.pppoe_available(),
        "failover": {
            "settings": failover.read_settings().to_dict(),
            "backup": failover.read_backup().to_dict(),
            "status": failover.read_status(),
            "primary_mac": str(_get_system_value("WAN_PRIMARY_MAC", "") or "").lower(),
        },
    }


async def overview(client_ip: str | None = None) -> dict[str, Any]:
    ports, roles, pins = await snapshot()
    vlan_base_name, settings = await asyncio.to_thread(_read_overview_settings, roles)
    state = await store.load_state()
    wan = _wan_name(roles)
    trunk = roles.get("TRUNK_INTERFACE") or None
    wan_port = next((p for p in ports if p.name == wan), None)
    admin_port = await admin_port_name(client_ip)
    labels = await store.load_labels()
    trunks = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY))
    links = link_settings.parse_all(store.read_conf(store.LINK_KEY))
    unapproved = settings["stage"] == "household" and wan_unapproved(roles, pins)
    rows: list[dict[str, Any]] = []
    for port in ports:
        role = effective_role(port, wan=wan, pins=pins, trunk=trunk)
        row = port.to_dict()
        row.update(
            role=role,
            unapproved_wan=bool(unapproved and port.name == wan),
            wan_release_pending=bool(
                port.name == wan
                and roles.get("WAN_STATE") == UNAPPROVED_WAN_STATE
                and pins.get(port.mac) in ("lan", "off")
            ),
            pinned_role=pins.get(port.mac),
            attached=port.master == settings["bridge"],
            admin_port=bool(admin_port and port.name == admin_port),
            first_seen=(state.get(port.mac) or {}).get("first_seen"),
            dismissed=bool((state.get(port.mac) or {}).get("dismissed")),
            suggestion=(
                suggest_role(port, wan=wan_port).to_dict() if role == "new" else None
            ),
            label=(labels.get(port.mac) or {}).get("name", ""),
            description=(labels.get(port.mac) or {}).get("description", ""),
            settings=links.get(port.mac, link_settings.LinkSettings()).to_dict(),
            zone=store.zone_of(pins.get(port.mac)),
            trunk=trunks[port.mac].to_dict() if port.mac in trunks else None,
            vlan_base=bool(
                vlan_base_name
                and port.name == vlan_base_name
                and port.mac not in trunks
            ),
        )
        rows.append(row)
    present = {p.mac for p in ports}
    absent = [
        {"mac": mac, "pinned_role": role, "zone": store.zone_of(role)}
        for mac, role in sorted(pins.items())
        if mac not in present
    ]
    return {
        **settings,
        "ports": rows,
        "absent_pins": absent,
        "wan": wan,
        "wan_state": roles.get("WAN_STATE"),
        "wan_unapproved": unapproved,
        "topology": roles.get("IFACE_TOPOLOGY"),
        "wan_switch": _public_switch(await wan_switch.current()),
        "wan_l3": roles.get("WAN_L3_IFACE") or wan,
        "wan_config": {
            **settings["wan_config"],
            "pppoe_password_set": bool(await wan_config.stored_password()),
        },
        "zones": sorted(zones_mod.zones().values(), key=lambda z: str(z["id"])),
    }


def _public_switch(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if not record:
        return None
    keys = (
        "target_name",
        "previous_name",
        "started_at",
        "deadline",
        "confirmed",
        "finished",
        "result",
        "auto_confirm",
        "waiting",
    )
    return {k: record.get(k) for k in keys}


@_serialized
async def set_role(
    mac: str,
    role: str,
    *,
    previous_wan_role: str = "off",
    client_ip: str | None = None,
    zone_id: str | None = None,
) -> dict[str, Any]:
    mac = store.normalise_mac(mac)
    if role == "zone":
        if not zone_id:
            raise PortRoleError("ports.error.bad_role", "zone_id is required", 422)
        role = f"{store.ZONE_PREFIX}{zone_id}"
    if not store.is_valid_role(role):
        raise PortRoleError("ports.error.bad_role", f"unknown role {role!r}", 422)
    if store.zone_of(role):
        _require_zone(store.zone_of(role) or "")
    if previous_wan_role not in ("off", "lan"):
        raise PortRoleError(
            "ports.error.bad_role", "previous_wan_role must be off or lan", 422
        )
    await refuse_during_wan_switch()
    ports, roles, pins = await snapshot()
    port = next((p for p in ports if p.mac == mac), None)
    if port is None:
        raise PortRoleError("ports.error.not_found", f"no port with MAC {mac}", 404)
    if role == "wan":
        return await _set_wan_role(
            port,
            ports,
            roles,
            pins,
            previous_wan_role=previous_wan_role,
            client_ip=client_ip,
        )

    wan = _wan_name(roles)
    wan_port = next((p for p in ports if p.name == wan), None)
    promoted_spare = port.name == wan and pins.get(mac) == "wan2"

    if promoted_spare:
        raise PortRoleError(
            "ports.error.standby_active",
            "this spare uplink carries the internet while the main one is not "
            "plugged in; plug the main one back in, or make this port the "
            "internet port",
        )

    if port.name == wan:
        if (
            role in ("lan", "off")
            and household_active()
            and wan_unapproved(roles, pins)
        ):
            return await _release_unapproved_uplink(port, mac, role, pins)
        raise PortRoleError(
            "ports.error.wan_needs_replacement",
            "choose another port as the internet port first",
        )

    if store.zone_of(role):
        refuse_vlan_base_layout(port)
    old_trunks = store.read_conf(zones_mod.TRUNK_KEY)
    kept_trunk = zones_mod.parse_all(old_trunks).get(mac) if role == "trunk" else None
    if role == "trunk" and kept_trunk is None:
        _refuse_second_vlan_base(port, roles)
    if role not in ("off", "wan2"):
        _refuse_small_bridge_mtu(port, _stored_mtu(mac))

    if role == "wan2" or pins.get(mac) == "wan2":
        return await _change_spare(port, mac, role, pins, wan_port, client_ip=client_ip)

    await _refuse_admin_move(
        port,
        role,
        kept_trunk,
        client_ip=client_ip,
        base_trunk=port.name == (roles.get("TRUNK_INTERFACE") or None),
    )
    from ..zones.utils import _finish_zone_write

    return await _finish_zone_write(
        _apply_local_port_role(port, role, pins, old_trunks)
    )


async def _setup_wan_allowed() -> bool:
    from ...core.admin_state import probe_admin_flag

    return not household_active() and await probe_admin_flag() is False


@_serialized
async def try_setup_wan(
    observed: Port, entry: dict[str, Any], observed_wan: Port | None
) -> bool:
    if not await _setup_wan_allowed():
        return False
    await refuse_during_wan_switch()
    ports, roles, pins = await snapshot()
    port = next((item for item in ports if item.mac == observed.mac), None)
    if (
        port is None
        or not port.carrier
        or (port.name, port.ifindex) != (observed.name, observed.ifindex)
        or port.mac in pins
    ):
        return False
    wan = _wan_name(roles)
    if (
        effective_role(port, wan=wan, pins=pins, trunk=roles.get("TRUNK_INTERFACE"))
        != "new"
    ):
        return False
    active = next((item for item in ports if item.name == wan), None)
    if active is not None and (active.carrier is not False or active != observed_wan):
        return False

    if not await store.put_state_entry(port.mac, {**entry, "auto_wan_tried": True}):
        logger.warning("Port %s: could not save automatic WAN attempt", port.name)
        return False
    entry["auto_wan_tried"] = True
    await _set_wan_role(
        port,
        ports,
        roles,
        pins,
        previous_wan_role="off",
        client_ip=None,
        setup_only=True,
    )
    return True


async def _set_wan_role(
    port: Port,
    ports: list[Port],
    roles: dict[str, str],
    pins: dict[str, store.PinRole],
    *,
    previous_wan_role: str,
    client_ip: str | None,
    setup_only: bool = False,
) -> dict[str, Any]:
    mac = port.mac
    wan = _wan_name(roles)
    wan_port = next((p for p in ports if p.name == wan), None)
    promoted_spare = port.name == wan and pins.get(mac) == "wan2"
    if port.name == wan and not promoted_spare:
        if household_active() and wan_unapproved(roles, pins):
            new_pins = {m: ("off" if r == "wan" else r) for m, r in pins.items()}
            new_pins[mac] = "wan"
            await store.write_pins(new_pins)
            await store.forget(mac)
        return {"applied": True, "restart_required": False, "wan_switch": None}
    admin_port = await admin_port_name(client_ip)
    if admin_port and admin_port == port.name:
        raise PortRoleError(
            "ports.error.admin_port",
            "this is the port your own device is connected through",
        )
    if promoted_spare:
        wan_port = None
    new_pins = dict(pins)
    was_spare = pins.get(mac) == "wan2"
    new_pins[mac] = "wan"
    if wan_port is not None:
        new_pins[wan_port.mac] = "wan2" if was_spare else previous_wan_role
        if new_pins[wan_port.mac] == "lan":
            _refuse_small_bridge_mtu(wan_port, _stored_mtu(wan_port.mac))
    for other, pin in pins.items():
        if (
            pin == "wan"
            and other != mac
            and (wan_port is None or other != wan_port.mac)
        ):
            new_pins[other] = "off"
    if not household_active():
        for other_port in ports:
            if (
                other_port.mac
                and other_port.mac not in new_pins
                and other_port.master == bridge_name()
            ):
                new_pins[other_port.mac] = "lan"
    extra: list[str] = []
    current_cfg = wan_config.read_config()
    if current_cfg.mac_clone:
        extra += wan_config.request_lines(
            current_cfg,
            port_mac=mac,
            password=await wan_config.stored_password(),
        )
    primary = str(_get_system_value("WAN_PRIMARY_MAC", "") or "").lower()
    if primary and (promoted_spare or not was_spare):
        extra += failover.backup_request_lines(failover.read_backup(), primary_mac=mac)
    extra.append("DROP_TARGET_TRUNK=1")
    if setup_only and not await _setup_wan_allowed():
        raise PortRoleError(
            "ports.error.setup_finished", "automatic WAN selection needs active setup"
        )
    try:
        record = await wan_switch.start(
            new_pins,
            target_name=port.name,
            target_mac=mac,
            previous_name=wan,
            auto_confirm=not household_active(),
            extra_lines=extra,
        )
    except wan_switch.WanSwitchError as exc:
        raise PortRoleError("ports.error.switch_failed", str(exc), 409) from exc
    await restore_ipv6(port.name)
    await store.forget(mac)
    return {
        "applied": False,
        "restart_required": False,
        "wan_switch": _public_switch(record),
    }


async def _apply_local_port_role(
    port: Port, role: str, pins: dict[str, store.PinRole], old_trunks: str
) -> dict[str, Any]:
    mac = port.mac
    new_pins = dict(pins)
    new_pins[mac] = role
    _recheck_zones([store.zone_of(role) or ""])
    await store.write_pins(new_pins)
    try:
        if role != "trunk":
            await _drop_trunk_config(mac)
        if role == "off":
            await detach(port, down=True)
        elif role == "lan" and port.master != bridge_name():
            await attach_to_lan(port)
        await reconcile_layout()
    except Exception:
        await store.write_pins(pins)
        await store.write_conf(zones_mod.TRUNK_KEY, old_trunks)
        if port.master:
            rc, err = await _ip("link", "set", port.name, "master", port.master)
        else:
            rc, err = await _ip("link", "set", port.name, "nomaster")
        if rc != 0:
            raise PortRoleError(
                "ports.error.attach_failed", f"rollback {port.name}: {err}", 500
            )
        if port.admin_up is not None:
            rc, err = await _ip(
                "link", "set", port.name, "up" if port.admin_up else "down"
            )
            if rc != 0:
                raise PortRoleError(
                    "ports.error.attach_failed", f"rollback {port.name}: {err}", 500
                )
        await reconcile_layout()
        raise
    await store.forget(mac)
    invalidate_wan_interface_cache()
    restart = role == "trunk" or pins.get(mac) == "trunk"
    return {"applied": True, "restart_required": restart, "wan_switch": None}


def _recheck_zones(zone_ids: list[str]) -> None:
    for zone_id in zone_ids:
        if zone_id and zone_id not in ("lan", "none"):
            _require_zone(zone_id)


async def _release_unapproved_uplink(
    port: Port, mac: str, role: str, pins: dict[str, store.PinRole]
) -> dict[str, Any]:
    if role == "lan":
        _refuse_small_bridge_mtu(port, _stored_mtu(mac))
    new_pins = dict(pins)
    new_pins[mac] = role
    await store.write_pins(new_pins)
    try:
        rc, err = await _ip("link", "set", port.name, "down")
    except OSError as exc:
        rc, err = 1, str(exc)
    if rc != 0:
        await store.write_pins(pins)
        raise PortRoleError("ports.error.attach_failed", f"{port.name}: {err}", 500)
    await store.forget(mac)
    logger.info(
        "Unapproved uplink %s (%s) released as %s; applied at the next start",
        port.name,
        mac,
        role,
    )
    return {"applied": True, "restart_required": True, "wan_switch": None}


async def dismiss(mac: str) -> None:
    mac = store.normalise_mac(mac)

    def mark(state: dict[str, dict[str, Any]]) -> bool:
        entry = state.setdefault(mac, {"first_seen": store.now()})
        entry["dismissed"] = True
        return True

    await store.update_state(mark)


@_serialized
async def forget_absent_pin(mac: str) -> dict[str, Any]:
    mac = store.normalise_mac(mac)
    ports, _roles, pins = await snapshot()
    if any(p.mac == mac for p in ports):
        raise PortRoleError(
            "ports.error.port_present", "the port is plugged in; choose its role"
        )
    if mac not in pins:
        raise PortRoleError("ports.error.not_found", f"no pin for MAC {mac}", 404)
    await refuse_during_wan_switch()
    removed = pins[mac]
    new_pins = dict(pins)
    new_pins.pop(mac)
    await store.write_pins(new_pins)
    await _drop_trunk_config(mac)
    links = link_settings.parse_all(store.read_conf(store.LINK_KEY))
    if links.pop(mac, None) is not None:
        await store.write_conf(store.LINK_KEY, link_settings.format_all(links))
    logger.info("Pin of absent port %s (%s) removed", mac, removed)
    return {"applied": True, "removed": removed}


FIRST_SEED_WINDOW_DEFAULT_HOURS = 24


def _setup_marker_age() -> float | None:
    marker = str(
        _get_system_value("SETUP_COMPLETE_MARKER", "/etc/gadnet/.setup-complete")
    )
    try:
        return max(0.0, store.now() - os.stat(marker).st_mtime)
    except OSError:
        return None


async def _first_seed_pending(
    roles: dict[str, str], pins: dict[str, store.PinRole], ports: list[Port]
) -> set[str]:
    if store.pins_seeded() or not pins:
        return set()
    try:
        hours = float(
            _get_system_value(
                "PORT_FIRST_SEED_WINDOW_HOURS", str(FIRST_SEED_WINDOW_DEFAULT_HOURS)
            )
        )
    except (TypeError, ValueError):
        hours = FIRST_SEED_WINDOW_DEFAULT_HOURS
    age = await asyncio.to_thread(_setup_marker_age)
    if age is None or age > hours * 3600:
        return set()
    pending = set(roles.get("PENDING_INTERFACES", "").split())
    if not pending:
        return set()
    state = await store.load_state()
    out: set[str] = set()
    for port in ports:
        if port.name not in pending or not port.mac:
            continue
        seen = state.get(port.mac) or {}
        if seen.get("notified") or seen.get("dismissed"):
            continue
        out.add(port.name)
    return out


async def seed_pins_if_needed() -> bool:
    if not household_active():
        return False
    ports, roles, pins = await snapshot()
    resolved_wan = _wan_name(roles)
    wan = resolved_wan
    if wan and roles.get("WAN_STATE") == UNAPPROVED_WAN_STATE:
        wan = None
    trunk = roles.get("TRUNK_INTERFACE") or None
    lan = set(roles.get("LAN_INTERFACES", "").split()) if not pins else set()
    lan |= await _first_seed_pending(roles, pins, ports)
    wan_pinned = [m for m, r in pins.items() if r == "wan"]
    added: dict[str, store.PinRole] = {}
    for port in ports:
        if not port.mac or port.mac in pins:
            continue
        if port.name == resolved_wan and wan is None:
            continue
        if port.name == wan:
            if wan_pinned:
                logger.warning(
                    "Port %s is the WAN but %s is pinned as WAN; not seeded",
                    port.name,
                    wan_pinned[0],
                )
                continue
            added[port.mac] = "wan"
        elif port.name == trunk:
            added[port.mac] = "trunk"
        elif port.name in lan or port.master == bridge_name():
            added[port.mac] = "lan"
    if added:
        await store.write_pins({**pins, **added})
        logger.info("Port role pins seeded: %s", store.format_pins(added))
    if "wan" in {**pins, **added}.values() and store.read_conf("WAN_INTERFACE"):
        await store.write_conf("WAN_INTERFACE", "")
        logger.info("Legacy WAN_INTERFACE name cleared: the WAN is pinned by MAC")
    if not store.pins_seeded():
        await store.mark_pins_seeded()
    return bool(added)


_LABEL_MAX = {"name": 32, "description": 120}


def _clean_label(value: str | None, field: str) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > _LABEL_MAX[field]:
        raise PortRoleError(
            "ports.error.label_too_long",
            f"{field} is longer than {_LABEL_MAX[field]} characters",
            422,
        )
    if any(not ch.isprintable() for ch in text):
        raise PortRoleError(
            "ports.error.bad_label", f"{field} has control characters", 422
        )
    return text


async def _ethtool(*args: str) -> tuple[int, str]:
    from ...infrastructure.system.privileged import priv_command_argv
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    rc, _out, err = await run_command_with_timeout(
        priv_command_argv("ethtool", *args), timeout=15.0
    )
    return rc, err.decode(errors="replace").strip()


@_serialized
async def update_settings(
    mac: str,
    *,
    name: str | None = None,
    description: str | None = None,
    mtu: int | None = None,
    link: str | None = None,
    clear_mtu: bool = False,
    client_ip: str | None = None,
) -> dict[str, Any]:
    mac = store.normalise_mac(mac)
    ports, roles, pins = await snapshot()
    port = next((p for p in ports if p.mac == mac), None)
    if port is None:
        raise PortRoleError("ports.error.not_found", f"no port with MAC {mac}", 404)
    changed: dict[str, Any] = {}
    labels = None

    if name is not None or description is not None:
        labels = await store.load_labels()
        entry = dict(labels.get(mac) or {})
        if name is not None:
            entry["name"] = _clean_label(name, "name")
        if description is not None:
            entry["description"] = _clean_label(description, "description")
        entry = {k: v for k, v in entry.items() if v}
        if entry:
            labels[mac] = entry
        else:
            labels.pop(mac, None)
        changed["label"] = entry

    if mtu is None and link is None and not clear_mtu:
        if labels is not None:
            await store.save_labels(labels)
        return {"applied": True, "changed": changed}
    await refuse_during_wan_switch()

    old_conf = store.read_conf(store.LINK_KEY)
    all_links = link_settings.parse_all(old_conf)
    current = all_links.get(mac, link_settings.LinkSettings())
    try:
        wanted = link_settings.validate(
            None if clear_mtu else (mtu if mtu is not None else current.mtu),
            link if link is not None else current.link,
        )
    except ValueError as exc:
        raise PortRoleError("ports.error.bad_setting", str(exc), 422) from exc

    uplink = port.name == _wan_name(roles) or pins.get(mac) in ("wan", "wan2")
    if not uplink:
        _refuse_small_bridge_mtu(port, wanted.mtu)
    elif wan_config.ipv6_enabled() and (wanted.mtu or 1500) < 1280:
        raise PortRoleError(
            "ports.error.bad_setting", "IPv6 requires WAN MTU of at least 1280", 422
        )
    mtu_change = bool(
        wanted.mtu != current.mtu
        or (mtu is not None and port.mtu != mtu)
        or (clear_mtu and port.mtu != 1500)
    )
    live_mtu_change = mtu_change and (wanted.mtu or 1500) != port.mtu
    if wanted.link != current.link or live_mtu_change:
        admin_port = await admin_port_name(client_ip)
        if admin_port and admin_port == port.name:
            raise PortRoleError(
                "ports.error.admin_port_link",
                "this is the port your own device is connected through",
            )
    if wanted.is_default():
        all_links.pop(mac, None)
    else:
        all_links[mac] = wanted
    from ..zones.utils import _finish_zone_write

    await _finish_zone_write(
        _apply_link_settings(
            port,
            current,
            wanted,
            mtu_change=mtu_change,
            old_conf=old_conf,
            new_conf=link_settings.format_all(all_links),
            labels=labels,
        )
    )
    changed["settings"] = wanted.to_dict()
    logger.info("Port %s (%s) settings: %s", port.name, mac, changed)
    return {"applied": True, "changed": changed}


async def _apply_link_settings(
    port: Port,
    current: link_settings.LinkSettings,
    wanted: link_settings.LinkSettings,
    *,
    mtu_change: bool,
    old_conf: str,
    new_conf: str,
    labels: dict[str, dict[str, str]] | None,
) -> None:
    applied_link = False
    applied_mtu = False
    writing_conf = False
    try:
        if wanted.link != current.link:
            applied_link = True
            rc, err = await _ethtool("-s", port.name, *wanted.ethtool_args())
            if rc != 0:
                applied_link = False
                raise PortRoleError(
                    "ports.error.link_refused",
                    f"{port.name}: the driver refused ({err})",
                    409,
                )
        if mtu_change:
            applied_mtu = True
            rc, err = await _ip(
                "link", "set", port.name, "mtu", str(wanted.mtu or 1500)
            )
            if rc != 0:
                applied_mtu = False
                raise PortRoleError(
                    "ports.error.mtu_refused", f"{port.name}: MTU refused ({err})", 409
                )
        writing_conf = True
        await store.write_conf(store.LINK_KEY, new_conf)
        if labels is not None:
            await store.save_labels(labels)
    except Exception as error:
        rollback_errors = await _restore_link_settings(
            port,
            current,
            old_conf,
            restore_link=applied_link,
            restore_mtu=applied_mtu,
            restore_conf=writing_conf,
        )
        if rollback_errors:
            raise PortRoleError(
                "ports.error.bad_setting",
                f"{port.name}: change failed ({error}); rollback failed ({'; '.join(rollback_errors)})",
                500,
            ) from error
        if isinstance(error, PortRoleError):
            raise
        raise PortRoleError(
            "ports.error.bad_setting",
            f"{port.name}: settings could not be saved ({error}); hardware changes undone",
            500,
        ) from error


async def _restore_link_settings(
    port: Port,
    current: link_settings.LinkSettings,
    old_conf: str,
    *,
    restore_link: bool,
    restore_mtu: bool,
    restore_conf: bool,
) -> list[str]:
    errors: list[str] = []
    if restore_mtu:
        try:
            rc, stderr = await _ip(
                "link", "set", port.name, "mtu", str(port.mtu or current.mtu or 1500)
            )
            if rc:
                errors.append(f"MTU: {stderr}")
        except Exception as error:
            errors.append(f"MTU: {error}")
    if restore_link:
        try:
            rc, stderr = await _ethtool("-s", port.name, *current.ethtool_args())
            if rc:
                errors.append(f"link: {stderr}")
        except Exception as error:
            errors.append(f"link: {error}")
    if restore_conf:
        try:
            await store.write_conf(store.LINK_KEY, old_conf)
        except Exception as error:
            errors.append(f"configuration: {error}")
    return errors


def _explicit_vlan_base(roles: dict[str, str]) -> str:
    pinned = str(_get_system_value("VLAN_BASE_INTERFACE", "") or "").strip()
    return pinned or (roles.get("TRUNK_INTERFACE") or "").strip()


def _refuse_second_vlan_base(port: Port, roles: dict[str, str]) -> None:
    base = _explicit_vlan_base(roles)
    if base and base != port.name:
        raise PortRoleError(
            "ports.error.trunk_base_taken",
            f"{base} already carries the zones' VLANs; give this port a VLAN "
            "layout (zones and VLAN ids) instead",
        )


def refuse_vlan_base_layout(port: Port) -> None:
    if zones_mod.vlan_mode() and port.name == resolve_vlan_base_interface():
        raise PortRoleError(
            "ports.error.vlan_base_port",
            f"{port.name} already carries every zone's VLAN; tag zones on "
            "another port",
        )


def _require_zone(zone_id: str) -> dict[str, Any]:
    if not zones_mod.vlan_mode():
        raise PortRoleError(
            "ports.error.needs_vlan_mode",
            "zones on ports need VLAN mode (Network topology)",
        )
    info = zones_mod.zones().get(zone_id)
    if info is None:
        raise PortRoleError("ports.error.no_zone", f"no zone {zone_id!r}", 404)
    return info


@_serialized
async def add_tagged_zone(
    mac: str, zone_id: str, *, client_ip: str | None = None
) -> dict[str, Any]:
    mac = store.normalise_mac(mac)
    current = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY)).get(mac)
    if current is not None:
        native = current.native
        tagged: dict[str, int | None] = dict(current.tagged)
    else:
        pin = store.read_pins().get(mac)
        native = store.zone_of(pin) or ("lan" if pin == "lan" else "none")
        tagged = {}
    if native == zone_id:
        native = "none"
    tagged[zone_id] = None
    return await _set_trunk_locked(
        mac, native=native, tagged=tagged, client_ip=client_ip
    )


@_serialized
async def precheck_segment(
    mac: str,
    *,
    zone_id: str,
    vlan_id: int,
    mode: str,
    client_ip: str | None = None,
) -> Port:
    mac = store.normalise_mac(mac)
    await refuse_during_wan_switch()
    ports, roles, pins = await snapshot()
    port = next((p for p in ports if p.mac == mac), None)
    if port is None:
        raise PortRoleError("ports.error.not_found", f"no port with MAC {mac}", 404)
    if not zones_mod.vlan_mode():
        raise PortRoleError(
            "ports.error.needs_vlan_mode",
            "zones on ports need VLAN mode (Network topology)",
        )
    refuse_vlan_base_layout(port)
    wan = _wan_name(roles)
    if port.name == wan or pins.get(mac) == "wan":
        raise PortRoleError(
            "ports.error.wan_needs_replacement",
            "choose another port as the internet port first",
        )
    _refuse_small_bridge_mtu(port, _stored_mtu(mac))
    if mode == "access":
        await _refuse_admin_move(
            port, f"{store.ZONE_PREFIX}{zone_id}", None, client_ip=client_ip
        )
        return port
    trunks = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY))
    current = trunks.get(mac)
    if current is not None:
        native = current.native
        tagged: dict[str, int] = dict(current.tagged)
    else:
        pin = pins.get(mac)
        native = store.zone_of(pin) or ("lan" if pin == "lan" else "none")
        tagged = {}
    tagged[zone_id] = vlan_id
    cfg = zones_mod.TrunkConfig(native=native, tagged=tagged)
    try:
        zones_mod.validate_trunk(cfg)
    except ValueError as exc:
        raise PortRoleError("ports.error.bad_trunk", str(exc), 422) from exc
    clashes = zones_mod.subif_collisions(trunks, mac, cfg)
    if clashes:
        raise PortRoleError(
            "ports.error.subif_collision",
            f"another port's VLAN interface already uses {', '.join(clashes)}",
        )
    await _refuse_admin_move(port, "trunk", cfg, client_ip=client_ip)
    return port


async def _drop_trunk_config(mac: str) -> None:
    trunks = zones_mod.parse_all(store.read_conf(zones_mod.TRUNK_KEY))
    if trunks.pop(mac, None) is not None:
        await store.write_conf(zones_mod.TRUNK_KEY, zones_mod.format_all(trunks))


@_serialized
async def set_trunk(
    mac: str,
    *,
    native: str,
    tagged: dict[str, int | None],
    client_ip: str | None = None,
) -> dict[str, Any]:
    return await _set_trunk_locked(
        mac, native=native, tagged=tagged, client_ip=client_ip
    )


async def _set_trunk_locked(
    mac: str,
    *,
    native: str,
    tagged: dict[str, int | None],
    client_ip: str | None = None,
) -> dict[str, Any]:
    mac = store.normalise_mac(mac)
    await refuse_during_wan_switch()
    ports, roles, pins = await snapshot()
    port = next((p for p in ports if p.mac == mac), None)
    if port is None:
        raise PortRoleError("ports.error.not_found", f"no port with MAC {mac}", 404)
    if port.name == _wan_name(roles):
        raise PortRoleError(
            "ports.error.wan_needs_replacement",
            "choose another port as the internet port first",
        )
    refuse_vlan_base_layout(port)
    resolved: dict[str, int] = {}
    for zone_id, vid in tagged.items():
        info = _require_zone(zone_id)
        chosen = vid if vid else info.get("vlan_id")
        if not chosen:
            raise PortRoleError(
                "ports.error.zone_without_vlan",
                f"zone {zone_id!r} has no VLAN id; give the port one",
            )
        resolved[zone_id] = int(chosen)
    if native not in ("lan", "none"):
        _require_zone(native)
    cfg = zones_mod.TrunkConfig(native=native, tagged=resolved)
    try:
        zones_mod.validate_trunk(cfg)
    except ValueError as exc:
        raise PortRoleError("ports.error.bad_trunk", str(exc), 422) from exc
    old_trunks = store.read_conf(zones_mod.TRUNK_KEY)
    trunks = zones_mod.parse_all(old_trunks)
    clashes = zones_mod.subif_collisions(trunks, mac, cfg)
    if clashes:
        raise PortRoleError(
            "ports.error.subif_collision",
            f"another port's VLAN interface already uses {', '.join(clashes)}",
        )
    _refuse_small_bridge_mtu(port, _stored_mtu(mac))
    await _refuse_admin_move(port, "trunk", cfg, client_ip=client_ip)
    from ..zones.utils import _finish_zone_write

    wan_port = next((p for p in ports if p.name == _wan_name(roles)), None)
    trunks[mac] = cfg
    return await _finish_zone_write(
        _apply_trunk_layout(
            port,
            cfg,
            pins,
            wan_port,
            old_trunks=old_trunks,
            new_trunks=zones_mod.format_all(trunks),
            client_ip=client_ip,
        )
    )


async def _apply_trunk_layout(
    port: Port,
    cfg: zones_mod.TrunkConfig,
    pins: dict[str, store.PinRole],
    wan_port: Port | None,
    *,
    old_trunks: str,
    new_trunks: str,
    client_ip: str | None,
) -> dict[str, Any]:
    mac = port.mac
    new_pins = {**pins, mac: "trunk"}
    was_spare = pins.get(mac) == "wan2"
    _recheck_zones([cfg.native, *cfg.tagged])
    if was_spare:
        await store.write_conf(zones_mod.TRUNK_KEY, new_trunks)
    else:
        await store.write_trunk_and_pins(new_trunks, new_pins)

    try:
        if was_spare:
            await _change_spare(port, mac, "trunk", pins, wan_port, client_ip=client_ip)
            return {"applied": False, "trunk": cfg.to_dict(), "changes": []}
        changes = await reconcile_layout()
    except Exception:
        await store.write_trunk_and_pins(old_trunks, pins)
        await reconcile_layout()
        raise
    await store.forget(mac)
    return {"applied": True, "trunk": cfg.to_dict(), "changes": changes}


@_serialized
async def set_wan_config(
    cfg: wan_config.WanConfig,
    *,
    pppoe_password: str = "",
) -> dict[str, Any]:
    ports, roles, pins = await snapshot()
    wan = _wan_name(roles)
    wan_port = next((p for p in ports if p.name == wan), None)
    if wan_port is None:
        raise PortRoleError("ports.error.no_wan", "choose an internet port first")
    password = ""
    if cfg.mode == "pppoe":
        password = pppoe_password or await wan_config.stored_password()
        if not wan_config.pppoe_available():
            raise PortRoleError(
                "ports.error.pppoe_missing",
                "PPPoE needs the ppp-pppoe package - install the router update first",
            )
    try:
        wan_config.validate(cfg, password=password)
    except wan_config.WanConfigError as exc:
        raise PortRoleError("ports.error.bad_wan_config", str(exc), 422) from exc
    new_pins = dict(pins)
    new_pins[wan_port.mac] = "wan"
    try:
        record = await wan_switch.start(
            new_pins,
            target_name=wan_port.name,
            target_mac=wan_port.mac,
            previous_name=wan_port.name,
            auto_confirm=not household_active(),
            extra_lines=wan_config.request_lines(
                cfg, port_mac=wan_port.mac, password=password
            ),
        )
    except wan_switch.WanSwitchError as exc:
        raise PortRoleError("ports.error.switch_failed", str(exc), 409) from exc
    if cfg.mode == "pppoe" and pppoe_password:
        await wan_config.store_password(pppoe_password)
    return {"applied": False, "wan_switch": _public_switch(record)}


async def _change_spare(
    port: Port,
    mac: str,
    role: str,
    pins: dict[str, store.PinRole],
    wan_port: Port | None,
    *,
    client_ip: str | None,
) -> dict[str, Any]:
    if role == "wan2":
        if wan_port is None:
            raise PortRoleError("ports.error.no_wan", "choose an internet port first")
        admin_port = await admin_port_name(client_ip)
        if admin_port and admin_port == port.name:
            raise PortRoleError(
                "ports.error.admin_port_move",
                "this is the port your own device is connected through",
            )
    new_pins = dict(pins)
    for other, pin in pins.items():
        if pin == "wan2" and other != mac:
            new_pins[other] = "off"
    new_pins[mac] = role
    extra: list[str] = []
    if role == "wan2" and wan_port is not None:
        primary = str(_get_system_value("WAN_PRIMARY_MAC", "") or "").lower()
        extra = failover.backup_request_lines(
            failover.read_backup(), primary_mac=primary or wan_port.mac
        )
    if wan_port is not None:
        new_pins[wan_port.mac] = "wan"
    if role != "trunk":
        await _drop_trunk_config(mac)
    try:
        record = await wan_switch.start(
            new_pins,
            target_name=wan_port.name if wan_port else port.name,
            target_mac=wan_port.mac if wan_port else mac,
            previous_name=wan_port.name if wan_port else None,
            auto_confirm=True,
            extra_lines=extra or None,
        )
    except wan_switch.WanSwitchError as exc:
        raise PortRoleError("ports.error.switch_failed", str(exc), 409) from exc
    await store.forget(mac)
    return {
        "applied": False,
        "restart_required": False,
        "wan_switch": _public_switch(record),
    }


@_serialized
async def set_backup_link(backup: failover.BackupLink) -> dict[str, Any]:
    try:
        failover.validate_backup(backup)
    except failover.FailoverError as exc:
        raise PortRoleError("ports.error.bad_backup", str(exc), 422) from exc
    ports, roles, pins = await snapshot()
    wan_port = next((p for p in ports if p.name == _wan_name(roles)), None)
    if wan_port is None:
        raise PortRoleError("ports.error.no_wan", "choose an internet port first")
    primary = (
        str(_get_system_value("WAN_PRIMARY_MAC", "") or "").lower() or wan_port.mac
    )
    try:
        record = await wan_switch.start(
            dict(pins),
            target_name=wan_port.name,
            target_mac=wan_port.mac,
            previous_name=wan_port.name,
            auto_confirm=True,
            extra_lines=failover.backup_request_lines(backup, primary_mac=primary),
        )
    except wan_switch.WanSwitchError as exc:
        raise PortRoleError("ports.error.switch_failed", str(exc), 409) from exc
    return {"applied": False, "wan_switch": _public_switch(record)}


@_serialized
async def set_failover_settings(settings: failover.FailoverSettings) -> dict[str, Any]:
    try:
        failover.validate_settings(settings)
    except failover.FailoverError as exc:
        raise PortRoleError("ports.error.bad_failover", str(exc), 422) from exc
    await refuse_during_wan_switch()
    await failover.write_settings(settings)
    return {"applied": True, "settings": settings.to_dict()}
