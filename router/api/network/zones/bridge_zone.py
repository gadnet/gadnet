from __future__ import annotations

import re

from ...core.config import _get_system_value
from ...core.database import db
from ...core.exceptions import ValidationError

LEASE_IFACE_PREFIX = "device_lease_iface:"
LEASE_IFACE_TTL_SECONDS = 3 * 24 * 3600
_IFNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,15}$")


def clean_interface(raw: str | None) -> str | None:
    value = str(raw or "").strip()
    if not value or value == "unknown" or not _IFNAME_RE.match(value):
        return None
    return value


async def record_lease_interface(mac: str, interface: str | None) -> None:
    name = clean_interface(interface)
    if not name:
        return
    await db.set(
        f"{LEASE_IFACE_PREFIX}{mac.lower()}",
        {"interface": name},
        expire=LEASE_IFACE_TTL_SECONDS,
    )


async def lease_interface(mac: str) -> str | None:
    data = await db.get(f"{LEASE_IFACE_PREFIX}{mac.lower()}")
    if isinstance(data, dict):
        return clean_interface(data.get("interface"))
    return None


def zone_for_bridge(bridge: str | None) -> str | None:
    if not bridge or bridge == _get_system_value("BRIDGE_LAN", "br-lan"):
        return None
    try:
        from .manager import zone_manager

        if zone_manager._is_flat_mode():
            return None
        for zone_id, zone in zone_manager.zones.items():
            if zone.bridge_name == bridge:
                return zone_id
    except Exception:  # noqa: BLE001
        return None
    return None


async def port_fixed_zone(mac: str) -> tuple[str, str] | None:
    bridge = await lease_interface(mac)
    zone_id = zone_for_bridge(bridge)
    if zone_id and bridge:
        return zone_id, bridge
    return None


class PortFixedZoneError(ValidationError):

    def __init__(self, mac: str, zone_id: str, fixed_zone: str, bridge: str) -> None:
        super().__init__(
            f"Device {mac} is connected through {bridge}, the segment of zone "
            f"'{fixed_zone}' (a port or switch VLAN); it can only be approved "
            f"into '{fixed_zone}', not '{zone_id}'. Change the VLAN on the "
            f"switch or the port's zone instead."
        )
        self.fixed_zone = fixed_zone
        self.bridge = bridge


async def check_zone_allowed(
    mac: str, zone_id: str, *, departing_zone: str | None = None
) -> None:
    if zone_id == "isolation":
        return
    fixed = await port_fixed_zone(mac)
    if fixed and fixed[0] != zone_id and fixed[0] != departing_zone:
        raise PortFixedZoneError(mac, zone_id, fixed[0], fixed[1])
