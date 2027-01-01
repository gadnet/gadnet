from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from ....core.config import _get_system_value
from ....core.database import db
from ....infrastructure.logging.audit_logger import audit_logger
from ....infrastructure.logging.logger_factory import get_module_logger
from ...services.topology_detector import NetworkTopology
from ..mac_assignment import find_active_device_by_mac as _find_assignment
from ..utils import ip_in_range

_logger = get_module_logger(__name__)

UNPINNABLE_ZONES: frozenset[str] = frozenset({"admin", "isolation"})

_MAX_FREE_LISTED = 1024


class StaticIpError(Exception):

    def __init__(self, code: str, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass
class StaticIpState:

    device_mac: str
    zone_id: str | None
    supported: bool
    reason: str | None
    static_ip: str | None
    current_ip: str | None
    range_start: str | None
    range_end: str | None
    free_addresses: list[str] = field(default_factory=list)
    current_ip_pinnable: bool = False
    static_ip_effective: bool = False


async def _flat_mode() -> bool:
    topology = await db.get("system:network_topology")
    return (
        isinstance(topology, dict)
        and topology.get("mode") == NetworkTopology.FLAT_NETWORK.value
    )


async def zone_range(zone_id: str) -> tuple[str | None, str | None]:
    record = await db.get(f"network_zone:{zone_id}")
    start = end = None
    if isinstance(record, dict):
        start = record.get("flat_mode_ip_start") or record.get("dhcp_range_start")
        end = record.get("flat_mode_ip_end") or record.get("dhcp_range_end")
    if not (start and end):
        from ..manager import zone_manager

        zone = zone_manager.zones.get(zone_id)
        if zone is not None:
            start = getattr(zone, "flat_mode_ip_start", None) or getattr(
                zone, "dhcp_range_start", None
            )
            end = getattr(zone, "flat_mode_ip_end", None) or getattr(
                zone, "dhcp_range_end", None
            )
    return (str(start) if start else None, str(end) if end else None)


async def _taken_addresses(device_mac: str) -> dict[str, str]:
    from .dhcp_service import DHCPService

    mac = device_mac.lower()
    taken: dict[str, str] = {}

    router_ip = str(_get_system_value("ROUTER_IP", "") or "")
    if router_ip:
        taken[router_ip] = "router"

    keys = [
        k.decode() if isinstance(k, bytes) else str(k)
        for k in (await db.smembers("index:zone_assignment") or [])
    ]
    keys = [k for k in keys if ":cert:" not in k]
    if keys:
        for record in await db.mget(keys):
            if not isinstance(record, dict) or not record.get("static_ip"):
                continue
            if not record.get("is_active", True):
                continue
            if str(record.get("device_mac") or "").lower() == mac:
                continue
            taken[str(record["static_ip"])] = "pinned"

    cursor = 0
    while True:
        cursor, reserved = await db.scan(cursor, match="static_ip_cert:*", count=2000)
        for key in reserved or []:
            key = key.decode() if isinstance(key, bytes) else str(key)
            taken.setdefault(key.split(":", 1)[1], "reserved")
        if cursor == 0:
            break

    for ip, holder in (await DHCPService().lease_file_holders()).items():
        if holder != mac:
            taken.setdefault(ip, "leased")

    neigh = await db.get("snapshot:arp_neigh")
    entries = neigh.get("entries") if isinstance(neigh, dict) else None
    for ip, row in (entries or {}).items():
        if not isinstance(row, dict):
            continue
        holder = str(row.get("mac") or "").lower()
        if not holder or holder == mac:
            continue
        if row.get("state") in {"FAILED", "INCOMPLETE"}:
            continue
        taken.setdefault(str(ip), "in_use")
    return taken


async def _current_ip(device_mac: str) -> str | None:
    from .dhcp_service import DHCPService

    try:
        return await DHCPService().current_lease_ip(device_mac)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"STATIC-IP: lease lookup for {device_mac} failed: {exc}")
        return None


async def describe(device_mac: str) -> StaticIpState:
    zone_id, assignment = await _find_assignment(device_mac)
    state = StaticIpState(
        device_mac=device_mac,
        zone_id=zone_id,
        supported=False,
        reason=None,
        static_ip=getattr(assignment, "static_ip", None) if assignment else None,
        current_ip=await _current_ip(device_mac),
        range_start=None,
        range_end=None,
    )
    if assignment is None:
        state.reason = "no_zone_assignment"
        return state
    if not await _flat_mode():
        state.reason = "vlan_mode"
        return state
    if zone_id in UNPINNABLE_ZONES:
        state.reason = f"zone_{zone_id}"
        return state
    start, end = await zone_range(str(zone_id))
    state.range_start, state.range_end = start, end
    if not (start and end):
        state.reason = "zone_without_range"
        return state

    state.supported = True
    taken = await _taken_addresses(device_mac)
    first = int(ipaddress.IPv4Address(start))
    last = int(ipaddress.IPv4Address(end))
    for value in range(first, last + 1):
        ip = str(ipaddress.IPv4Address(value))
        if ip in taken:
            continue
        state.free_addresses.append(ip)
        if len(state.free_addresses) >= _MAX_FREE_LISTED:
            break
    state.current_ip_pinnable = bool(
        state.current_ip
        and ip_in_range(state.current_ip, start, end)
        and state.current_ip not in taken
    )
    state.static_ip_effective = bool(
        state.static_ip
        and ip_in_range(state.static_ip, start, end)
        and state.static_ip not in taken
    )
    return state


async def _apply(zone_id: str) -> None:
    from .dhcp_service import DHCPService

    dhcp = DHCPService()
    await dhcp.generate_flat_mode_hosts(zone_id)
    await dhcp.reload_dnsmasq_debounced()


async def pin(device_mac: str, ip: str, actor: str) -> dict[str, Any]:
    from ..manager import zone_manager
    from .dhcp_service import DHCPService

    try:
        ip = str(ipaddress.IPv4Address(ip.strip()))
    except ValueError as exc:
        raise StaticIpError("invalid_ip", "Not a valid IPv4 address.", 422) from exc

    state = await describe(device_mac)
    if not state.supported:
        raise StaticIpError(state.reason or "unsupported", _reason_text(state.reason))
    start, end = str(state.range_start), str(state.range_end)
    if not ip_in_range(ip, start, end):
        raise StaticIpError(
            "outside_zone_range",
            f"{ip} is outside the zone's range {start}-{end}.",
            422,
        )
    taken = await _taken_addresses(device_mac)
    if ip in taken:
        raise StaticIpError(f"address_{taken[ip]}", f"{ip} is already in use.")

    zone_id, assignment = await _find_assignment(device_mac)
    device_service = zone_manager.device_service
    if assignment is None or device_service is None or zone_id != state.zone_id:
        raise StaticIpError("no_zone_assignment", _reason_text("no_zone_assignment"))
    previous = assignment.static_ip
    assignment.static_ip = ip
    await device_service.save_zone_device(zone_id, assignment)
    await _apply(zone_id)

    current = state.current_ip
    method = "none"
    if current and current != ip:
        dhcp = DHCPService()
        released = await dhcp.release_and_remove_lease(
            device_mac, lease_ip_hint=current, expected_ip=current
        )
        if released:
            try:
                method = await dhcp.nudge_client_redhcp(device_mac, current)
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"STATIC-IP: re-DHCP nudge for {device_mac}: {exc}")

    await audit_logger.log_security_event(
        event_type="device_static_ip_set",
        username=actor,
        details={
            "device_mac": device_mac,
            "zone_id": zone_id,
            "static_ip": ip,
            "previous": previous,
            "current_ip": current,
            "reconnect": method,
        },
        severity="medium",
    )
    _logger.info(f"STATIC-IP: {device_mac} pinned to {ip} in {zone_id} by {actor}")
    return {
        "zone_id": zone_id,
        "static_ip": ip,
        "previous": previous,
        "current_ip": current,
        "moved": bool(current and current != ip),
        "reconnect": method,
    }


async def unpin(device_mac: str, actor: str) -> dict[str, Any]:
    from ..manager import zone_manager

    zone_id, assignment = await _find_assignment(device_mac)
    device_service = zone_manager.device_service
    if assignment is None or device_service is None or zone_id is None:
        raise StaticIpError("no_zone_assignment", _reason_text("no_zone_assignment"))
    previous = assignment.static_ip
    if previous:
        assignment.static_ip = None
        await device_service.save_zone_device(zone_id, assignment)
        if await _flat_mode():
            await _apply(zone_id)
        await audit_logger.log_security_event(
            event_type="device_static_ip_cleared",
            username=actor,
            details={
                "device_mac": device_mac,
                "zone_id": zone_id,
                "previous": previous,
            },
            severity="low",
        )
    return {"zone_id": zone_id, "static_ip": None, "previous": previous}


def _reason_text(reason: str | None) -> str:
    return {
        "no_zone_assignment": "The device has no zone assignment with a MAC address.",
        "vlan_mode": "Fixed addresses are available in flat network mode only.",
        "zone_admin": "Admin zone addresses are reserved by the admin certificate.",
        "zone_isolation": "Devices waiting for approval cannot get a fixed address.",
        "zone_without_range": "The zone has no address range.",
    }.get(reason or "", "A fixed address is not available for this device.")


__all__ = [
    "UNPINNABLE_ZONES",
    "StaticIpError",
    "StaticIpState",
    "describe",
    "pin",
    "unpin",
    "zone_range",
]
