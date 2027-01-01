#!/usr/bin/env python3

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from ..services.topology_detector import NetworkTopology


def _get_default_dns_servers():
    try:
        from ...core.config import _get_system_value

        router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
        return [router_ip]
    except Exception:
        return ["192.168.1.1"]


def _get_default_domain():
    try:
        from ...core.config import _get_system_value

        return _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    except Exception:
        return "gadnet"


class ZoneType(str, Enum):
    ADMIN = "admin"
    TRUSTED = "trusted"
    GUEST = "guest"
    IOT = "iot"
    ISOLATED = "isolation"
    MANAGEMENT = "management"
    CUSTOM = "custom"


DEFAULT_ZONE_ID = "isolation"
ZONE_ID_ALIASES: dict[str, str] = {
    "isolated": "isolation",
    "quarantine": "isolation",
}


def canonical_zone_id(zone_id: str | None) -> str:
    if not zone_id:
        return DEFAULT_ZONE_ID
    key = str(zone_id).strip().lower()
    return ZONE_ID_ALIASES.get(key, key)


def zone_allows_intra_zone_traffic(zone_id: str | None) -> bool:
    canonical = canonical_zone_id(zone_id)
    if canonical == DEFAULT_ZONE_ID:
        return False
    return canonical not in _client_isolation_zones()


def _client_isolation_zones() -> frozenset[str]:
    try:
        from ...core.config import _get_system_value

        raw = str(_get_system_value("ZONE_CLIENT_ISOLATION_ZONES", "") or "")
    except Exception:  # noqa: BLE001
        return frozenset()
    return frozenset(canonical_zone_id(part) for part in raw.split(",") if part.strip())


RESERVED_ZONE_VLAN_IDS = frozenset({1})


def refuse_reserved_vlan_id(vlan_id: int | None) -> int | None:
    if vlan_id is not None and vlan_id in RESERVED_ZONE_VLAN_IDS:
        raise ValueError(
            f"GADNET reserves VLAN {vlan_id} for untagged LAN and switch "
            "management; choose 2-4094 for a separate zone"
        )
    return vlan_id


class ZoneStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    ERROR = "error"
    PENDING = "pending"


class NetworkZone(BaseModel):

    zone_id: str
    zone_name: str
    zone_type: ZoneType
    vlan_id: int
    subnet: str
    interface_name: str
    bridge_name: str
    dhcp_enabled: bool = True
    dhcp_range_start: str | None = None
    dhcp_range_end: str | None = None
    dns_servers: list[str] = Field(default_factory=_get_default_dns_servers)
    default_gateway: str | None = None
    internet_access: bool = True
    inter_zone_access: dict[str, bool] = {}
    qos_priority: int = 0
    bandwidth_limit_mbps: int | None = None
    upload_bandwidth_limit_mbps: int | None = Field(None, ge=1, le=10000)
    dhcp_lease_time: str = (
        "12h"
    )
    dhcp_max_leases: int | None = (
        None
    )
    dhcp_domain_name: str = Field(
        default_factory=_get_default_domain
    )
    flat_mode_ip_start: str | None = (
        None
    )
    flat_mode_ip_end: str | None = (
        None
    )
    vlan_subnet: str | None = None
    vlan_bridge_name: str | None = None
    vlan_dhcp_range_start: str | None = None
    vlan_dhcp_range_end: str | None = None

    subnet_v6: str | None = None
    gateway_v6: str | None = None
    ipv6_prefixes: list[str] = Field(default_factory=list)
    ipv6_shared: bool = False
    ipv6_macs: list[str] = Field(default_factory=list)
    ipv6_hosts: list[str] = Field(default_factory=list)
    ipv6_enabled: bool = True

    status: ZoneStatus = ZoneStatus.INACTIVE
    device_count: int = 0
    certificate_count: int = 0
    created_at: datetime
    last_modified: datetime

    def to_api_dict(self) -> dict:
        return {
            "zone_id": self.zone_id,
            "zone_name": self.zone_name,
            "zone_type": self.zone_type.value,
            "vlan_id": self.vlan_id,
            "subnet": self.subnet,
            "interface_name": self.interface_name,
            "bridge_name": self.bridge_name,
            "dhcp_enabled": self.dhcp_enabled,
            "dhcp_range_start": self.dhcp_range_start,
            "dhcp_range_end": self.dhcp_range_end,
            "dns_servers": self.dns_servers,
            "default_gateway": self.default_gateway,
            "dhcp_max_leases": self.dhcp_max_leases,
            "dhcp_lease_time": self.dhcp_lease_time,
            "dhcp_domain_name": self.dhcp_domain_name,
            "internet_access": self.internet_access,
            "inter_zone_access": self.inter_zone_access,
            "qos_priority": self.qos_priority,
            "bandwidth_limit_mbps": self.bandwidth_limit_mbps,
            "upload_bandwidth_limit_mbps": self.upload_bandwidth_limit_mbps,
            "flat_mode_ip_start": self.flat_mode_ip_start,
            "flat_mode_ip_end": self.flat_mode_ip_end,
            "subnet_v6": self.subnet_v6,
            "gateway_v6": self.gateway_v6,
            "ipv6_prefixes": self.ipv6_prefixes,
            "ipv6_shared": self.ipv6_shared,
            "ipv6_enabled": self.ipv6_enabled,
            "status": self.status.value,
            "device_count": self.device_count,
            "certificate_count": getattr(self, "certificate_count", 0),
            "created_at": self.created_at.isoformat(),
            "last_modified": self.last_modified.isoformat(),
        }

    def to_firewall_zone_config(
        self, flat_mode: bool = False, router_subnet: str | None = None
    ) -> dict[str, Any]:
        allowed_protocols = (
            ["tcp", "udp", "icmp"]
            if self.zone_type == ZoneType.ADMIN or self.zone_type == ZoneType.TRUSTED
            else ["tcp", "udp"]
        )
        if self.zone_type == ZoneType.ISOLATED:
            allowed_protocols = []
        default_action = (
            "ACCEPT" if self.zone_type in (ZoneType.ADMIN, ZoneType.TRUSTED) else "DROP"
        )

        interface = "br-lan" if flat_mode else (self.bridge_name or self.interface_name)
        subnet = router_subnet if (flat_mode and router_subnet) else self.subnet

        return {
            "zone_name": self.zone_id,
            "interface": interface,
            "subnet": subnet,
            "vlan_id": self.vlan_id,
            "allowed_protocols": allowed_protocols,
            "default_action": default_action,
            "inter_zone_access": dict(self.inter_zone_access),
            "internet_access": self.internet_access,
            "ipv6_enabled": self.ipv6_enabled,
            "flat_mode_ip_start": self.flat_mode_ip_start if flat_mode else None,
            "flat_mode_ip_end": self.flat_mode_ip_end if flat_mode else None,
        }


class ZoneUpdateRequest(BaseModel):

    zone_name: str | None = Field(
        None, min_length=2, max_length=64, pattern=r"^[^\x00-\x1f\x7f,]{2,64}$"
    )
    dhcp_enabled: bool | None = None
    dhcp_max_leases: int | None = Field(None, ge=1, le=65535)
    zone_type: ZoneType | None = None
    subnet: str | None = None
    dhcp_range_start: str | None = None
    dhcp_range_end: str | None = None
    internet_access: bool | None = None
    inter_zone_access: list[str] | dict[str, bool] | None = None
    qos_priority: int | None = None
    bandwidth_limit_mbps: int | None = None
    upload_bandwidth_limit_mbps: int | None = Field(None, ge=1, le=10000)
    dns_servers: list[str] | None = None
    dhcp_lease_time: str | None = (
        None
    )
    dhcp_domain_name: str | None = None
    flat_mode_ip_start: str | None = None
    flat_mode_ip_end: str | None = None

    subnet_v6: str | None = None
    gateway_v6: str | None = None
    ipv6_enabled: bool | None = None

    @field_validator("zone_name")
    @classmethod
    def validate_zone_name(cls, v: str | None) -> str | None:
        if v is None:
            raise ValueError("Zone name cannot be null")
        from ...infrastructure.validation.core.sanitizers import sanitize_zone_name

        return sanitize_zone_name(v)

    @field_validator("dhcp_enabled")
    @classmethod
    def validate_dhcp_enabled(cls, v: bool | None) -> bool:
        if v is None:
            raise ValueError("DHCP enabled cannot be null")
        return v

    @field_validator("dhcp_lease_time")
    @classmethod
    def validate_lease_time(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"(?:[0-9]{1,8}[smhdw]?|infinite)", v):
            raise ValueError(
                "Lease time must use dnsmasq format (12h, 30m, 86400, infinite)"
            )
        return v

    @field_validator("dhcp_domain_name")
    @classmethod
    def validate_domain_name(cls, v: str | None) -> str | None:
        if v is not None and (
            not 0 < len(v) <= 253
            or not v.isascii()
            or not all(ch.isalnum() or ch in ".-" for ch in v)
        ):
            raise ValueError(
                "DHCP domain must be a hostname (letters, digits, '.', '-')"
            )
        return v

    @field_validator("subnet")
    @classmethod
    def validate_subnet(cls, v: str | None) -> str | None:
        if v is None:
            return v

        from ...infrastructure.validation.validators.unified import validate_ip_address

        validated = validate_ip_address(v, allow_cidr=True, allow_private=True)
        if not validated:
            raise ValueError(f"Invalid subnet CIDR notation: {v}")

        try:
            network = ipaddress.IPv4Network(v, strict=True)
            if network.prefixlen < 8:
                raise ValueError(
                    f"Subnet prefix length must be >= 8 (got /{network.prefixlen}). Overly broad networks are not allowed."
                )
        except ValueError as e:
            raise ValueError(f"Invalid subnet: {e}")

        return v

    @field_validator("subnet_v6")
    @classmethod
    def validate_subnet_v6(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            network = ipaddress.IPv6Network(v, strict=True)
            if network.prefixlen < 48:
                raise ValueError(
                    f"IPv6 subnet prefix must be >= /48 (got /{network.prefixlen})"
                )
        except ValueError as e:
            raise ValueError(f"Invalid IPv6 subnet: {e}")
        return v

    @field_validator("gateway_v6")
    @classmethod
    def validate_gateway_v6(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            ipaddress.IPv6Address(v)
        except ValueError as e:
            raise ValueError(f"Invalid IPv6 gateway: {e}")
        return v

    @field_validator(
        "dhcp_range_start", "dhcp_range_end", "flat_mode_ip_start", "flat_mode_ip_end"
    )
    @classmethod
    def validate_dhcp_ip(cls, v: str | None) -> str | None:
        if v is None:
            return v

        from ...infrastructure.validation.validators.unified import validate_ip_address

        validated = validate_ip_address(v, allow_cidr=False, allow_private=True)
        if not validated:
            raise ValueError(f"Invalid IP address: {v}")

        try:
            ipaddress.IPv4Address(v)
        except ValueError:
            raise ValueError(f"DHCP range must be a valid IPv4 address: {v}")

        return v

    @model_validator(mode="after")
    def validate_range_pairs(self) -> "ZoneUpdateRequest":
        given = self.model_fields_set
        for start_field, end_field in (
            ("dhcp_range_start", "dhcp_range_end"),
            ("flat_mode_ip_start", "flat_mode_ip_end"),
        ):
            start = getattr(self, start_field)
            end = getattr(self, end_field)
            if (start_field in given) != (end_field in given) or (start is None) != (
                end is None
            ):
                raise ValueError(
                    f"{start_field} and {end_field} must be given together"
                )
            if start is None or end is None:
                continue
            start_ip = ipaddress.IPv4Address(start)
            end_ip = ipaddress.IPv4Address(end)
            if start_ip >= end_ip:
                raise ValueError(
                    f"{start_field} {start} must be lower than {end_field} {end}"
                )
            if self.subnet is not None:
                try:
                    network = ipaddress.IPv4Network(self.subnet, strict=True)
                except ValueError:
                    continue
                if start_ip not in network or end_ip not in network:
                    raise ValueError(
                        f"{start_field}-{end_field} {start}-{end} must lie inside "
                        f"subnet {self.subnet}"
                    )
        return self

    @field_validator("qos_priority")
    @classmethod
    def validate_qos_priority(cls, v: int | None) -> int | None:
        if v is None:
            return v

        if not isinstance(v, int):
            raise ValueError(
                f"QoS priority must be an integer (got {type(v).__name__})"
            )

        if v < 0 or v > 7:
            raise ValueError(f"QoS priority must be between 0 and 7 (got {v})")

        return v

    @field_validator("bandwidth_limit_mbps")
    @classmethod
    def validate_bandwidth_limit(cls, v: int | None) -> int | None:
        if v is None:
            return v

        if not isinstance(v, int):
            raise ValueError(
                f"Bandwidth limit must be an integer (got {type(v).__name__})"
            )

        if v <= 0:
            raise ValueError(f"Bandwidth limit must be positive (got {v})")

        if v > 10000:
            raise ValueError(f"Bandwidth limit must be <= 10000 Mbps (got {v})")

        return v

    @field_validator("dns_servers")
    @classmethod
    def validate_dns_servers(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v

        if not isinstance(v, list):
            raise ValueError("DNS servers must be a list")

        from ...infrastructure.validation.validators.unified import validate_ip_address

        validated_servers = []
        for dns_server in v:
            validated = validate_ip_address(
                dns_server, allow_cidr=False, allow_private=True
            )
            if not validated:
                raise ValueError(f"Invalid DNS server IP address: {dns_server}")

            try:
                ipaddress.IPv4Address(dns_server)
            except ValueError:
                raise ValueError(
                    f"DNS server must be a valid IPv4 address: {dns_server}"
                )

            validated_servers.append(dns_server)

        return validated_servers

    @field_validator("inter_zone_access")
    @classmethod
    def validate_inter_zone_access(
        cls, v: list[str] | dict[str, bool] | None
    ) -> dict[str, bool] | None:
        if v is None:
            return v

        import re

        zone_name_pattern = re.compile(r"^[a-zA-Z0-9_-]+$")

        if isinstance(v, list):
            result = {}
            for zone_name in v:
                if not isinstance(zone_name, str):
                    raise ValueError(
                        f"Zone name must be string (got {type(zone_name).__name__})"
                    )
                if not zone_name_pattern.match(zone_name):
                    raise ValueError(
                        f"Invalid zone name: {zone_name}. Only alphanumeric characters, underscores, and hyphens allowed."
                    )
                result[zone_name] = True
            return result

        if not isinstance(v, dict):
            raise ValueError("Inter-zone access must be a list or dictionary")

        for zone_name, access in v.items():
            if not zone_name_pattern.match(zone_name):
                raise ValueError(
                    f"Invalid zone name: {zone_name}. Only alphanumeric characters, underscores, and hyphens allowed."
                )

            if not isinstance(access, bool):
                raise ValueError(
                    f"Zone access value for '{zone_name}' must be boolean (got {type(access).__name__})"
                )

        return v

    @model_validator(mode="after")
    def validate_dhcp_range_within_subnet(self) -> "ZoneUpdateRequest":
        if self.subnet and self.dhcp_range_start and self.dhcp_range_end:
            try:
                network = ipaddress.IPv4Network(self.subnet, strict=True)
                start = ipaddress.IPv4Address(self.dhcp_range_start)
                end = ipaddress.IPv4Address(self.dhcp_range_end)

                if start not in network:
                    raise ValueError(
                        f"DHCP range start {start} is outside subnet {self.subnet}"
                    )
                if end not in network:
                    raise ValueError(
                        f"DHCP range end {end} is outside subnet {self.subnet}"
                    )
                if start > end:
                    raise ValueError(f"DHCP range start {start} must be <= end {end}")

                gateway = next(network.hosts())
                if start <= gateway <= end:
                    raise ValueError(
                        f"DHCP range {start}-{end} must not include "
                        f"gateway address {gateway}"
                    )
            except ValueError:
                raise

        if self.dhcp_range_start and self.dhcp_range_end and not self.subnet:
            try:
                start = ipaddress.IPv4Address(self.dhcp_range_start)
                end = ipaddress.IPv4Address(self.dhcp_range_end)
                if start > end:
                    raise ValueError(f"DHCP range start {start} must be <= end {end}")
            except ValueError:
                raise

        if self.flat_mode_ip_start and self.flat_mode_ip_end:
            try:
                start = ipaddress.IPv4Address(self.flat_mode_ip_start)
                end = ipaddress.IPv4Address(self.flat_mode_ip_end)
                if start > end:
                    raise ValueError(f"Flat mode IP start {start} must be <= end {end}")
            except ValueError:
                raise

        return self


class DeviceZoneAssignment(BaseModel):

    assignment_id: str
    device_mac: str | None = None
    certificate_serial: str | None = None
    device_name: str
    zone_id: str
    ip_address: str | None = None
    current_ip: str | None = None
    assigned_by: str
    assigned_at: datetime
    expires_at: datetime | None = None
    is_active: bool = True
    assignment_type: str | None = None

    cast_receiver: bool = False
    cast_discoverer: bool = False

    printer_target: bool = False
    printer_consumer: bool = False

    camera_target: bool = False
    camera_recorder: bool = False

    browser_only: bool = False

    static_ip: str | None = None


DEVICE_CAPABILITY_FLAGS: tuple[str, ...] = (
    "cast_receiver",
    "cast_discoverer",
    "printer_target",
    "printer_consumer",
    "camera_target",
    "camera_recorder",
    "browser_only",
)


@dataclass
class ZoneBackup:

    zone_data: dict[str, Any]
    bridge_ips: list[str] | None = None
    dhcp_config: str | None = None
    firewall_rules: list[str] = field(default_factory=list)


@dataclass
class ZoneDeletionBackup:

    zone_data: dict[str, Any]
    device_assignments: list[dict[str, Any]] = field(default_factory=list)
    firewall_rules: str = ""
    dhcp_config: str | None = None
    affected_zones: dict[str, Any] = field(
        default_factory=dict
    )


__all__ = [
    "DeviceZoneAssignment",
    "NetworkTopology",
    "NetworkZone",
    "ZoneBackup",
    "ZoneDeletionBackup",
    "ZoneStatus",
    "ZoneType",
    "ZoneUpdateRequest",
]
