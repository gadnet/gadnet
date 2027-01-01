from __future__ import annotations

import re
from typing import Any

from ...infrastructure.validation.validators.unified import validate_mac_address

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def normalize_device_key(value: str | None) -> str | None:
    if not value or not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    if _UUID_RE.fullmatch(candidate):
        return candidate
    return validate_mac_address(candidate)


def is_mac_key(key: str) -> bool:
    return len(key) == 17 and key.count(":") == 5


def device_list_slug(key: str) -> str:
    if is_mac_key(key):
        return key.replace(":", "")
    return key[:12]


async def lease_addresses(
    devices: list[Any], *, require_complete: bool = False
) -> dict[str, str]:
    macs = sorted(
        {
            mac
            for d in devices
            if (mac := normalize_device_key(getattr(d, "device_mac", None) or ""))
            and is_mac_key(mac)
        }
    )
    if not macs:
        return {}
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS
    from ...core.database import db

    read = db.mget
    if require_complete:
        read = (
            db.mget_confirmed_records
            if IS_DEVELOPMENT or IS_WINDOWS
            else db.mget_primary
        )
    out: dict[str, str] = {}
    try:
        for offset in range(0, len(macs), 100):
            batch = macs[offset : offset + 100]
            values = await read([f"dhcp_lease:{mac.upper()}" for mac in batch])
            for mac, value in zip(batch, values or [], strict=require_complete):
                if isinstance(value, dict) and value.get("ip_address"):
                    out[mac] = str(value["ip_address"])
    except Exception:
        if require_complete:
            raise
        return {}
    return out


def device_address(device: Any, leases: dict[str, str]) -> str | None:
    mac = normalize_device_key(getattr(device, "device_mac", None) or "")
    return (
        (leases.get(mac) if mac else None)
        or getattr(device, "current_ip", None)
        or getattr(device, "ip_address", None)
    )


def add_device_ips(
    device_ips: dict[str, str], device: Any, ip: str, device_uuid: str | None
) -> None:
    mac = normalize_device_key(getattr(device, "device_mac", None) or "")
    if mac:
        device_ips[mac] = ip
    if device_uuid:
        device_ips[device_uuid] = ip


__all__ = [
    "add_device_ips",
    "device_address",
    "device_list_slug",
    "is_mac_key",
    "lease_addresses",
    "normalize_device_key",
]
