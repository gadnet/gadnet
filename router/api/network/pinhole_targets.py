from __future__ import annotations

import copy
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .zones.services.firewall_service import FirewallService

LeasePin = tuple[str, str, str | None]


def _with_ip(device: Any, ip: str) -> Any:
    if hasattr(device, "model_copy"):
        return device.model_copy(update={"current_ip": ip})
    clone = copy.copy(device)
    clone.current_ip = ip
    return clone


async def with_lease_ips(
    devices: list,
    firewall_service: FirewallService,
    *,
    extra_pins: list[LeasePin] | None = None,
    lease_ips: dict[str, str] | None = None,
) -> list:
    if not devices:
        return devices
    if lease_ips is None:
        lease_ips = await firewall_service.lease_ips_by_mac(extra_pins)
    out = []
    for device in devices:
        mac = getattr(device, "device_mac", None)
        ip = lease_ips.get(str(mac).lower()) if mac else None
        if ip and ip != getattr(device, "current_ip", None):
            device = _with_ip(device, ip)
        out.append(device)
    return out


class PinholeTargetTracker:

    def __init__(self) -> None:
        self._emitted: dict[str, str | None] = {}

    def record(self, targets: list) -> None:
        self._emitted = {
            str(mac).lower(): getattr(t, "current_ip", None)
            for t in targets
            if (mac := getattr(t, "device_mac", None))
        }

    def emitted_pins(self) -> list[LeasePin]:
        return [(mac, ip, None) for mac, ip in self._emitted.items() if ip]

    def needs_rebuild(self, mac_address: str, ip_address: str) -> bool:
        key = mac_address.lower()
        return key in self._emitted and self._emitted[key] != ip_address
