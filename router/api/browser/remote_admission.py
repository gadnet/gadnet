from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

from .remote_config import EXCLUDED_ZONES, snapshot_ttl_seconds


@dataclass
class AdmissionSnapshot:
    candidates: list[dict]
    leases: dict[str, str]
    router_addresses: set[str]
    taken_at: float = field(default_factory=time.monotonic)


_cache: AdmissionSnapshot | None = None
_lock = asyncio.Lock()


def invalidate() -> None:
    global _cache
    _cache = None


async def candidates(*, lease_ips: dict[str, str] | None = None) -> list[dict]:
    from ..network.pinhole_targets import with_lease_ips
    from ..network.zones.manager import zone_manager

    service = zone_manager.device_service
    firewall = zone_manager.firewall_service
    if service is None or firewall is None:
        return []
    devices = []
    for zone_id in zone_manager.zones:
        if zone_id in EXCLUDED_ZONES:
            continue
        devices.extend(await service.get_zone_devices(zone_id))
    if lease_ips is None:
        devices = await with_lease_ips(devices, firewall)
    else:
        devices = await with_lease_ips(devices, firewall, lease_ips=lease_ips)
    return [
        {
            "device_mac": d.device_mac.lower(),
            "label": getattr(d, "device_name", "") or d.device_mac,
            "zone_id": d.zone_id,
            "assignment_id": d.assignment_id,
            "assigned_at": d.assigned_at.isoformat(),
            "current_ip": getattr(d, "current_ip", None),
        }
        for d in devices
        if d.device_mac and d.is_active
    ]


def _router_addresses() -> set[str]:
    from ..network.zones.manager import zone_manager

    addresses = {
        str(z.default_gateway) for z in zone_manager.zones.values() if z.default_gateway
    }
    try:
        import netifaces
    except ImportError:
        return addresses
    for interface in netifaces.interfaces():
        by_family: dict[Any, Any] = netifaces.ifaddresses(interface)
        addresses.update(a["addr"] for a in by_family.get(netifaces.AF_INET, []))
    return addresses


async def _collect() -> AdmissionSnapshot:
    from ..network.zones.manager import zone_manager

    firewall = zone_manager.firewall_service
    if firewall is None:
        raise LookupError("lease_state_unavailable")
    leases = await firewall.lease_ips_by_mac()
    found = await candidates(lease_ips=leases)
    return AdmissionSnapshot(found, dict(leases), _router_addresses())


async def snapshot(*, fresh: bool = False) -> AdmissionSnapshot:
    global _cache
    ttl = snapshot_ttl_seconds()
    cached = _cache
    if not fresh and cached and time.monotonic() - cached.taken_at < ttl:
        return cached
    async with _lock:
        cached = _cache
        if not fresh and cached and time.monotonic() - cached.taken_at < ttl:
            return cached
        _cache = await _collect()
        return _cache
