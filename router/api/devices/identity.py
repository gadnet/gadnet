#!/usr/bin/env python3

from __future__ import annotations

import ipaddress as _ipaddress
import re as _re
from collections.abc import Iterable, Mapping
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.logger_factory import get_module_logger
from .device_fingerprint import _is_generic_hostname, _normalize_hostname

_logger = get_module_logger(__name__)

IP_DEVICE_ID_PREFIX = "ip:"
DEVICE_INFO_IP_PREFIX = f"{DatabaseKeys.DEVICE_INFO_PREFIX}ip:"
DHCP_LEASE_BY_IP_PREFIX = "dhcp_lease_by_ip:"

DEVICE_TYPE_ICONS: dict[str, str] = {
    "mobile": "smartphone",
    "phone": "smartphone",
    "smartphone": "smartphone",
    "desktop": "monitor",
    "laptop": "laptop",
    "tablet": "tablet",
    "server": "server",
    "nas": "hard-drive",
    "router": "router",
    "switch": "network",
    "network": "network",
    "printer": "printer",
    "camera": "camera",
    "media": "tv",
    "tv": "tv",
    "console": "gamepad",
    "speaker": "speaker",
    "wearable": "watch",
    "iot": "home",
    "hub": "home",
    "sensor": "activity",
    "unknown": "help-circle",
}
DEFAULT_DEVICE_ICON = DEVICE_TYPE_ICONS["unknown"]

NameSource = Literal[
    "custom",
    "device_info_name",
    "hostname",
    "mdns",
    "vendor_fallback",
    "mac_fallback",
    "unnamed",
]


def is_ip_address(value: str | None) -> bool:
    if not value:
        return False
    try:
        _ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


_ROUTER_GENERATED_HOSTNAME = _re.compile(
    r"^[a-z0-9_.-]+-(?:device|session)$", _re.IGNORECASE
)


def is_router_generated_hostname(hostname: str | None) -> bool:
    if not hostname:
        return False
    return bool(_ROUTER_GENERATED_HOSTNAME.fullmatch(hostname.strip()))


def hostname_is_missing(hostname: str | None, ip_address: str | None = "") -> bool:
    if not hostname:
        return True
    normalized = _normalize_hostname(hostname)
    if not normalized or normalized == "unknown":
        return True
    if ip_address and normalized == ip_address.strip().lower():
        return True
    if is_ip_address(normalized):
        return True
    if is_router_generated_hostname(normalized):
        return True
    return _is_generic_hostname(normalized)


def format_fallback_name(vendor: str | None, mac: str | None) -> str:
    suffix = ""
    if mac:
        cleaned = mac.strip()
        if len(cleaned) >= 5:
            suffix = cleaned[-5:]
    if vendor and isinstance(vendor, str) and vendor.strip():
        return f"{vendor.strip()} {suffix}" if suffix else vendor.strip()
    if suffix:
        return f"Device {suffix}"
    return "(unnamed)"


def icon_for_device_type(device_type: str | None) -> str:
    if not device_type or not isinstance(device_type, str):
        return DEFAULT_DEVICE_ICON
    return DEVICE_TYPE_ICONS.get(device_type.strip().lower(), DEFAULT_DEVICE_ICON)


_IOT_ZONE_DEVICE_TYPES = frozenset(
    {"iot", "media", "tv", "speaker", "hub", "sensor", "printer"}
)


def suggested_zone_for_device_type(device_type: str | None) -> str | None:
    if not device_type:
        return None
    return "iot" if device_type.strip().lower() in _IOT_ZONE_DEVICE_TYPES else None


class DeviceIdentity(BaseModel):

    mac: str | None = None
    ip: str | None = None
    name: str
    name_source: NameSource
    hostname: str | None = None
    mdns_name: str | None = None
    vendor: str | None = None
    nic_vendor: str | None = None
    device_type: str = "unknown"
    os: str | None = None
    icon: str = DEFAULT_DEVICE_ICON
    suggested_zone: str | None = None
    zone: str | None = None
    tags: list[str] = Field(default_factory=list)
    confidence: float | None = None
    identity_source: str | None = None
    zone_application: dict[str, Any] | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


def _clean_str(value: Any) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    return None


def build_identity(
    mac: str | None,
    info: Mapping[str, Any] | None,
    custom: Mapping[str, Any] | None,
    *,
    ip: str | None = None,
) -> DeviceIdentity:
    info = info if isinstance(info, Mapping) else {}
    custom = custom if isinstance(custom, Mapping) else {}

    mac_value = _clean_str(mac) or _clean_str(info.get("mac_address"))
    ip_value = _clean_str(ip) or _clean_str(info.get("ip_address"))
    hostname = _clean_str(info.get("hostname"))
    mdns_name = _clean_str(info.get("mdns_name"))
    vendor = _clean_str(info.get("vendor"))
    nic_vendor = _clean_str(info.get("nic_vendor"))
    device_type = _clean_str(info.get("device_type")) or "unknown"

    name: str
    source: NameSource
    custom_name = _clean_str(custom.get("name"))
    info_name = _clean_str(info.get("name"))
    if custom_name:
        name, source = custom_name, "custom"
    elif info_name:
        name, source = info_name, "device_info_name"
    elif hostname and not hostname_is_missing(hostname, ip_value):
        name, source = hostname, "hostname"
    elif mdns_name and not hostname_is_missing(mdns_name, ip_value):
        name, source = mdns_name, "mdns"
    else:
        name = format_fallback_name(vendor or nic_vendor, mac_value)
        if vendor or nic_vendor:
            source = "vendor_fallback"
        elif mac_value:
            source = "mac_fallback"
        else:
            source = "unnamed"

    tags_raw = custom.get("tags")
    tags = (
        [t for t in tags_raw if isinstance(t, str)]
        if isinstance(tags_raw, list)
        else []
    )

    confidence_raw = info.get("identity_confidence")
    confidence = (
        float(confidence_raw) if isinstance(confidence_raw, int | float) else None
    )

    return DeviceIdentity(
        mac=mac_value,
        ip=ip_value,
        name=name,
        name_source=source,
        hostname=hostname,
        mdns_name=mdns_name,
        vendor=vendor,
        nic_vendor=nic_vendor,
        device_type=device_type,
        os=_clean_str(info.get("os")),
        icon=icon_for_device_type(device_type),
        suggested_zone=suggested_zone_for_device_type(device_type),
        zone=_clean_str(info.get("zone")),
        tags=tags,
        confidence=confidence,
        identity_source=_clean_str(info.get("identity_source")),
        zone_application=(
            dict(info["zone_application"])
            if isinstance(info.get("zone_application"), Mapping)
            else None
        ),
    )


async def resolve_identities(macs: Iterable[str]) -> dict[str, DeviceIdentity]:
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in macs:
        if not raw:
            continue
        try:
            mac = DatabaseKeys.normalize_mac_for_key(raw)
        except ValueError:
            continue
        if mac in seen:
            continue
        seen.add(mac)
        normalized.append(mac)
    if not normalized:
        return {}

    info_keys = [DatabaseKeys.device_info_key(m) for m in normalized]
    custom_keys = [DatabaseKeys.device_key(m) for m in normalized]
    try:
        values = await db.mget(info_keys + custom_keys)
    except Exception as exc:
        _logger.warning("Device identity mget failed: %s", exc)
        values = [None] * (2 * len(normalized))

    count = len(normalized)
    result: dict[str, DeviceIdentity] = {}
    for idx, mac in enumerate(normalized):
        info = values[idx] if idx < len(values) else None
        custom = values[count + idx] if count + idx < len(values) else None
        result[mac] = build_identity(mac, info, custom)
    return result


async def resolve_identity(mac: str) -> DeviceIdentity | None:
    identities = await resolve_identities([mac])
    if not identities:
        return None
    return next(iter(identities.values()))


async def resolve_identity_by_ip(ip: str) -> DeviceIdentity | None:
    ip_value = _clean_str(ip)
    if not ip_value or not is_ip_address(ip_value):
        return None
    try:
        lease = await db.get(f"{DHCP_LEASE_BY_IP_PREFIX}{ip_value}")
    except Exception as exc:
        _logger.debug("dhcp_lease_by_ip lookup failed for %s: %s", ip_value, exc)
        lease = None
    mac = lease.get("mac_address") if isinstance(lease, Mapping) else None
    if mac:
        identity = await resolve_identity(mac)
        if identity is not None:
            if not identity.ip:
                identity.ip = ip_value
            return identity
    try:
        pseudo = await db.get(f"{DEVICE_INFO_IP_PREFIX}{ip_value}")
    except Exception as exc:
        _logger.debug("device_info:ip lookup failed for %s: %s", ip_value, exc)
        pseudo = None
    if isinstance(pseudo, Mapping):
        return build_identity(None, pseudo, None, ip=ip_value)
    return None


async def resolve_identity_for_device_id(device_id: str) -> DeviceIdentity | None:
    value = _clean_str(device_id)
    if not value:
        return None
    if value.startswith(IP_DEVICE_ID_PREFIX):
        return await resolve_identity_by_ip(value[len(IP_DEVICE_ID_PREFIX) :])
    return await resolve_identity(value)


__all__ = [
    "DEFAULT_DEVICE_ICON",
    "DEVICE_TYPE_ICONS",
    "DeviceIdentity",
    "build_identity",
    "format_fallback_name",
    "hostname_is_missing",
    "icon_for_device_type",
    "is_ip_address",
    "resolve_identities",
    "resolve_identity",
    "resolve_identity_by_ip",
    "resolve_identity_for_device_id",
]
