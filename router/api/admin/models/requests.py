#!/usr/bin/env python3

import re
import unicodedata
from typing import Any, Literal

from pydantic import BaseModel, Field, StrictBool, field_validator, model_validator

from ...infrastructure.validation.core.sanitizers import (
    sanitize_device_name,
    sanitize_full_name,
    sanitize_zone_name,
)

class DeviceAuthorizationRequest(BaseModel):
    mac_address: str = Field(
        ...,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Valid MAC address in standard format",
    )
    zone: str = Field(
        ...,
        pattern=r"^[a-z_]{2,20}$",
        description="Zone name (lowercase, underscore allowed, 2-20 chars)",
    )
    duration_hours: int = Field(
        default=8, ge=1, le=168, description="Duration in hours (1-168 max)"
    )
    device_uuid: str | None = Field(
        default=None,
        max_length=256,
        description="Device UUID for MAC randomization support (iOS 14+, Android 10+)",
    )
    certificate_serial: str | None = Field(
        default=None,
        max_length=256,
        description="Certificate serial for certificate-based device identification",
    )
    owner_username: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_-]+$",
        description=(
            "Person the device belongs to; null makes it unowned. Omit the field "
            "to keep the current owner (an unowned device then goes to the caller)."
        ),
    )

    @field_validator("mac_address", mode="after")
    @classmethod
    def validate_mac_address(cls, v: str) -> str:
        from ...infrastructure.validation.validators.unified import validate_mac_address

        normalized_mac = validate_mac_address(v)
        if not normalized_mac:
            raise ValueError("Invalid MAC address format or security violation")
        return normalized_mac

    @field_validator("zone", mode="after")
    @classmethod
    def validate_zone(cls, v: str) -> str:
        from ...infrastructure.validation.validators.unified import validate_zone

        result = validate_zone(v, allow_admin=True)
        if result is None:
            raise ValueError(f"Invalid zone name: {v}")
        return result


class UserDevicePolicyRequest(BaseModel):
    username: str = Field(
        ...,
        pattern=r"^[a-zA-Z0-9_-]{1,64}$",
        description="Username (alphanumeric, underscore, hyphen, max 64 chars)",
    )
    device_mac: str = Field(
        ...,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Valid MAC address",
    )
    device_name: str = Field(
        ..., min_length=1, max_length=64, description="Device name (max 64 chars)"
    )
    allowed_zones: list[str] = Field(
        ..., max_length=10, description="List of allowed zones (max 10)"
    )
    session_duration_hours: int = Field(
        default=8, ge=1, le=168, description="Session duration (1-168 hours)"
    )

    @field_validator("device_name", mode="after")
    @classmethod
    def validate_device_name(cls, v: str) -> str:
        return sanitize_device_name(v)

    @field_validator("allowed_zones", mode="after")
    @classmethod
    def validate_allowed_zones(cls, v: object) -> object:
        from ...infrastructure.validation.validators.unified import validate_zone

        validated_zones = []
        for zone in v:
            result = validate_zone(zone)
            if result is None:
                raise ValueError(f"Invalid zone '{zone}'")
            validated_zones.append(result)
        return list(set(validated_zones))


class DeviceZoneAssignmentRequest(BaseModel):

    device_mac: str = Field(
        ...,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Device MAC address",
    )
    device_name: str = Field(
        ..., min_length=1, max_length=64, description="Device name"
    )
    zone_id: str = Field(
        ...,
        pattern=r"^[a-z_]{2,20}$",
        description="Zone ID (trusted, guest, iot, isolated)",
    )

    @field_validator("device_mac", mode="after")
    @classmethod
    def validate_mac_address(cls, v: str) -> str:
        from ...infrastructure.validation.validators.unified import validate_mac_address

        normalized_mac = validate_mac_address(v)
        if not normalized_mac:
            raise ValueError("Invalid MAC address format")
        return normalized_mac

    @field_validator("device_name", mode="after")
    @classmethod
    def validate_device_name(cls, v: str) -> str:
        return sanitize_device_name(v)


class AdminPasskeyClientErrorRequest(BaseModel):

    phase: str = Field(default="create", pattern=r"^[A-Za-z0-9_-]{1,32}$")
    error_name: str = Field(default="UnknownError", pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    error_message: str = Field(default="", max_length=256)
    page_host: str = Field(default="", pattern=r"^[A-Za-z0-9.:\[\]-]{0,128}$")
    rp_id: str = Field(default="", pattern=r"^[A-Za-z0-9.-]{0,128}$")
    elapsed_ms: int | None = Field(default=None, ge=0, le=600_000)
    client_capabilities: dict[str, StrictBool] | None = None
    platform: str | None = Field(default=None, pattern=r"^[A-Za-z0-9 ._-]{1,64}$")

    @field_validator("client_capabilities")
    @classmethod
    def _bounded_capabilities(
        cls, value: dict[str, bool] | None
    ) -> dict[str, bool] | None:
        if value is None:
            return None
        if len(value) > 8 or any(
            not (1 <= len(key) <= 40 and key.isalnum()) for key in value
        ):
            raise ValueError("client_capabilities: at most 8 short alphanumeric keys")
        return value


class WebAuthnSetupRequest(BaseModel):
    credential_name: str = "Biometric Authenticator"
    device_name: str | None = Field(
        None, min_length=1, max_length=64, description="Device name"
    )
    device_type: str | None = Field(
        None,
        pattern=r"^(phone|yubikey|security_key|tablet|desktop)$",
        description="Device type",
    )

    @field_validator("device_name", mode="after")
    @classmethod
    def validate_device_name(cls, v: str) -> str:
        if v is not None:
            return sanitize_device_name(v)
        return v


def _validate_recovery_username(v: str) -> str:
    from ...infrastructure.validation.validators.unified import (
        validate_username as unified_validate_username,
    )

    result = unified_validate_username(v, min_length=1)
    if result is None:
        raise ValueError("Invalid username format")
    return result


class AdminRecoveryRequest(BaseModel):

    username: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    seed_hash: str = Field(
        ..., min_length=64, max_length=64, pattern=r"^[a-fA-F0-9]{64}$"
    )

    @field_validator("username", mode="after")
    @classmethod
    def validate_username(cls, v: str) -> str:
        return _validate_recovery_username(v)

    @field_validator("seed_hash", mode="after")
    @classmethod
    def validate_seed_hash(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Seed hash cannot be empty")
        try:
            int(v.strip(), 16)
        except ValueError:
            raise ValueError("Seed hash must be a valid hexadecimal string")
        return v.strip().lower()


class AdminSeedGenerationRequest(BaseModel):

    username: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")

    @field_validator("username", mode="after")
    @classmethod
    def validate_username(cls, v: str) -> str:
        return _validate_recovery_username(v)


class UserCreationRequest(BaseModel):

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    email: str = Field(..., pattern=r"^[^@]+@[^@]+\.[^@]+$")
    full_name: str = Field(..., min_length=1, max_length=100)
    roles: list[str] = Field(default=["user"])
    initial_password: str | None = Field(None)

    @field_validator("initial_password", mode="after")
    @classmethod
    def validate_initial_password_length(cls, v: object) -> object:
        if v is None:
            return v
        from ...core.config import get_config

        cfg = get_config()
        if len(v) < cfg.security.MIN_PASSWORD_LENGTH:
            raise ValueError(
                f"Password must be at least {cfg.security.MIN_PASSWORD_LENGTH} characters"
            )
        if len(v) > cfg.security.MAX_PASSWORD_LENGTH:
            raise ValueError(
                f"Password must be at most {cfg.security.MAX_PASSWORD_LENGTH} characters"
            )
        return v

    @field_validator("username", mode="after")
    @classmethod
    def validate_username(cls, v: str) -> str:
        from ...infrastructure.validation.validators.unified import (
            validate_username as unified_validate_username,
        )

        result = unified_validate_username(v, min_length=3)
        if result is None:
            raise ValueError("Invalid username format")
        return result

    @field_validator("roles", mode="after")
    @classmethod
    def validate_roles(cls, v: object) -> object:
        allowed_roles = ["user", "admin", "operator", "viewer"]
        for role in v:
            if role not in allowed_roles:
                raise ValueError(
                    f"Invalid role: {role}. Allowed: {', '.join(allowed_roles)}"
                )
        return v

    @field_validator("full_name", mode="after")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        return sanitize_full_name(v)


CreateUserRequest = UserCreationRequest


ALLOWED_CONFIG_KEYS = frozenset(
    {
        "ui:device_types",
        "ui:timezones",
        "ui:holiday_calendars",
        "ui:session_modes",
        "ui:timeout_options",
        "ui:unauthorized_actions",
        "ui:qos_priorities",
        "ui:theme",
        "system:default_timezone",
        "system:default_session_duration",
        "system:max_devices_per_user",
        "network:dns_servers",
        "network:ntp_servers",
    }
)

READONLY_CONFIG_KEYS = frozenset(
    {
        "security:jwt_secret",
        "security:encryption_key",
        "security:allow_revocation_check_failure",
    }
)


class ConfigUpdateRequest(BaseModel):

    value: Any = Field(..., description="New configuration value")

    @field_validator("value", mode="before")
    @classmethod
    def validate_value_type(cls, v: object) -> object:
        if v is None:
            raise ValueError("Config value cannot be null")

        if isinstance(v, (str, int, float, bool)):
            return v

        if isinstance(v, list):
            if len(v) > 100:
                raise ValueError("Config list too long (max 100 items)")
            for item in v:
                if not isinstance(item, (str, int, float, bool)):
                    if isinstance(item, dict):
                        cls._validate_simple_dict(item)
                    else:
                        raise ValueError(
                            f"Config list contains invalid type: {type(item).__name__}"
                        )
            return v

        if isinstance(v, dict):
            raise ValueError("Dict values not allowed - use specific config endpoints")

        raise ValueError(f"Invalid config value type: {type(v).__name__}")

    @classmethod
    def _validate_simple_dict(cls, d: dict, depth: int = 0):
        if depth > 2:
            raise ValueError("Config dict too deeply nested (max 2 levels)")
        if len(d) > 20:
            raise ValueError("Config dict too many keys (max 20)")

        for key, value in d.items():
            if not isinstance(key, str):
                raise ValueError("Config dict keys must be strings")
            if key.startswith("_") or key.startswith("$"):
                raise ValueError(f"Config dict key '{key}' uses reserved prefix")
            if isinstance(value, dict):
                cls._validate_simple_dict(value, depth + 1)
            elif not isinstance(value, (str, int, float, bool, type(None), list)):
                raise ValueError(
                    f"Config dict contains invalid value type: {type(value).__name__}"
                )


class CredentialAddRequest(BaseModel):

    credential_id: str = Field(
        ..., max_length=512, description="Base64-encoded credential ID"
    )
    public_key: str = Field(
        ..., max_length=2048, description="Base64-encoded public key"
    )
    device_name: str = Field(
        ..., min_length=1, max_length=64, description="Device name"
    )
    device_type: str = Field(
        ..., pattern=r"^(phone|yubikey|security_key|tablet|desktop)$"
    )
    aaguid: str | None = Field(None, description="Authenticator AAGUID")
    transports: list[str] | None = Field(None, description="Supported transports")
    backup_eligible: bool = Field(False, description="Can be backed up")
    backup_state: bool = Field(False, description="Is backed up")
    user_agent: str | None = Field(None, description="User agent")
    device_fingerprint: str | None = Field(None, description="Device fingerprint")

    @field_validator("device_name", mode="after")
    @classmethod
    def validate_device_name(cls, v: str) -> str:
        return sanitize_device_name(v)


AddCredentialRequest = CredentialAddRequest


class CredentialRemoveRequest(BaseModel):

    credential_id: str = Field(
        ..., max_length=512, description="Credential ID to remove"
    )


RemoveCredentialRequest = CredentialRemoveRequest


class CredentialUpdateRequest(BaseModel):

    credential_id: str = Field(
        ..., min_length=1, max_length=512, description="Credential ID to update"
    )
    device_name: str = Field(
        ..., min_length=1, max_length=64, description="New device name"
    )

    @field_validator("device_name", mode="after")
    @classmethod
    def validate_device_name(cls, v: str) -> str:
        return sanitize_device_name(v)


class SetPrimaryRequest(BaseModel):

    credential_id: str = Field(
        ..., min_length=1, max_length=512, description="Credential ID to set as primary"
    )


class WiFiConfigRequest(BaseModel):

    ssid: str = Field(
        ..., min_length=1, max_length=32, description="WiFi network name (SSID)"
    )
    password: str = Field(
        ..., min_length=8, max_length=63, description="WiFi password (WPA2/WPA3)"
    )
    channel: int | None = Field(
        None, description="WiFi channel (1-13 for 2.4GHz, 36-165 for 5GHz)"
    )
    hidden: bool = Field(False, description="Hide SSID from broadcast")
    security_mode: str = Field(
        "wpa2_wpa3",
        pattern=r"^(wpa2|wpa3|wpa2_wpa3)$",
        description="Security mode: wpa2, wpa3, or wpa2_wpa3",
    )
    country_code: str = Field(
        "PL", pattern=r"^[A-Z]{2}$", description="Two-letter country code"
    )
    max_clients: int = Field(50, ge=1, le=200, description="Maximum connected clients")

    @field_validator("ssid", mode="after")
    @classmethod
    def validate_ssid(cls, v: str) -> str:
        sanitized = "".join(c for c in v if 32 <= ord(c) <= 126)
        if not sanitized:
            raise ValueError("SSID contains only invalid characters")
        return sanitized.strip()

    @field_validator("password", mode="after")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if not all(32 <= ord(c) <= 126 for c in v):
            raise ValueError("Password must contain only printable ASCII characters")
        return v

    @field_validator("channel", mode="after")
    @classmethod
    def validate_channel(cls, v: str) -> str:
        if v is None:
            return v
        valid_2ghz = list(range(1, 14))
        valid_5ghz = [
            36,
            40,
            44,
            48,
            52,
            56,
            60,
            64,
            100,
            104,
            108,
            112,
            116,
            120,
            124,
            128,
            132,
            136,
            140,
            144,
            149,
            153,
            157,
            161,
            165,
        ]
        if v not in valid_2ghz + valid_5ghz:
            raise ValueError(
                f"Invalid channel {v}. Valid 2.4GHz: 1-13, " f"Valid 5GHz: {valid_5ghz}"
            )
        return v

    band: str | None = Field(
        None,
        pattern=r"^(2\.4GHz|5GHz)$",
        description=(
            "Band to operate on. Only consulted when auto_channel is set - "
            "otherwise the band follows from the channel number."
        ),
    )
    auto_channel: bool = Field(
        False,
        description=(
            "Survey the band and pick the least congested permitted channel. "
            "Resolved server-side to a concrete channel, which is what lands "
            "in hostapd.conf."
        ),
    )
    channel_width: str = Field(
        "auto",
        pattern=r"^(auto|20|40|80)$",
        description=(
            "Channel width in MHz, or auto (20 on 2.4 GHz, 80 on 5 GHz). "
            "Downgraded automatically when the channel cannot carry it."
        ),
    )
    tx_power_dbm: int = Field(
        0,
        ge=0,
        le=30,
        description=(
            "Transmit power ceiling in dBm; 0 leaves the regulatory maximum. "
            "The regulatory domain still caps the effective value."
        ),
    )
    pmf_mode: str = Field(
        "auto",
        pattern=r"^(auto|disabled|optional|required)$",
        description=(
            "802.11w Protected Management Frames. auto follows the security "
            "mode; WPA3-SAE always enforces required regardless."
        ),
    )
    wmm_enabled: bool = Field(
        True,
        description=(
            "802.11e WMM/WME. Required for 802.11n/ac rates - disabling it "
            "drops the network to legacy 802.11a/g."
        ),
    )
    beacon_interval: int = Field(
        100, ge=15, le=65535, description="Beacon interval in TU (1 TU = 1.024 ms)"
    )
    dtim_period: int = Field(
        2,
        ge=1,
        le=255,
        description="Beacons between buffered-multicast (DTIM) deliveries",
    )
    ap_max_inactivity: int = Field(
        300,
        ge=10,
        le=86400,
        description="Idle seconds before a station is probed and deauthenticated",
    )
    rts_threshold: int = Field(
        -1,
        ge=-1,
        le=2347,
        description="RTS/CTS threshold in octets; -1 leaves the driver default",
    )
    fragm_threshold: int = Field(
        -1,
        ge=-1,
        le=2346,
        description="Fragmentation threshold in octets; -1 leaves the driver default",
    )
    disable_legacy_rates: bool = Field(
        False,
        description=(
            "Drop the 802.11b rate set (1/2/5.5/11 Mbit/s) on 2.4 GHz. Frees "
            "airtime, and refuses association to 802.11b-only devices."
        ),
    )

    @field_validator("fragm_threshold", mode="after")
    @classmethod
    def validate_fragm_threshold(cls, v: int) -> int:
        if v != -1 and v < 256:
            raise ValueError(
                "Fragmentation threshold must be -1 (off) or at least 256 octets"
            )
        return v


class WiFiConnectionProfileRequest(BaseModel):

    ssid: str = Field(
        ..., min_length=1, max_length=32, description="WiFi network name (SSID)"
    )
    password: str = Field(
        ..., min_length=8, max_length=63, description="WiFi password (WPA2/WPA3)"
    )
    hidden: bool = Field(False, description="Hide SSID from broadcast")
    security_mode: str = Field(
        "wpa2_wpa3",
        pattern=r"^(wpa2|wpa3|wpa2_wpa3)$",
        description="Security mode: wpa2, wpa3, or wpa2_wpa3",
    )
    platform: Literal["windows", "apple", "linux", "qr"] = Field(
        ...,
        description=(
            "Which import format to render: an OS profile, or `qr` for the "
            "standard WIFI: code as a PNG data URL (Android, second devices)"
        ),
    )

    @field_validator("ssid", mode="after")
    @classmethod
    def validate_ssid(cls, v: str) -> str:
        return WiFiConfigRequest.validate_ssid(v)

    @field_validator("password", mode="after")
    @classmethod
    def validate_password(cls, v: str) -> str:
        return WiFiConfigRequest.validate_password(v)


class ZoneCreateRequest(BaseModel):

    zone_id: str = Field(
        ...,
        min_length=2,
        max_length=10,
        pattern=r"^[a-z][a-z0-9_]*$",
        description="Unique zone identifier (lowercase, alphanumeric, underscore)",
    )
    zone_name: str = Field(
        ...,
        min_length=2,
        max_length=64,
        pattern=r"^[^\x00-\x1f\x7f,]{2,64}$",
        description="Human-readable zone name (no control characters or commas)",
    )
    zone_type: str | None = Field(
        None,
        pattern=r"^(admin|trusted|guest|iot|isolation|management|custom)$",
        description="Zone type (defaults to 'custom' if not provided)",
    )
    vlan_id: int | None = Field(
        None, ge=1, le=4094, description="VLAN ID (2-4094; omit in flat topology)"
    )
    subnet: str = Field(
        ...,
        pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$",
        description="Subnet in CIDR notation (e.g., 192.168.50.0/24)",
    )
    dhcp_enabled: bool = Field(True, description="Enable DHCP server for this zone")
    dhcp_range_start: str | None = Field(None, description="DHCP range start IP")
    dhcp_range_end: str | None = Field(None, description="DHCP range end IP")
    dns_servers: list[str] | None = None
    dhcp_lease_time: str = "12h"
    dhcp_domain_name: str | None = None
    dhcp_max_leases: int | None = Field(None, ge=1, le=65535)

    @field_validator("vlan_id", mode="after")
    @classmethod
    def refuse_default_vlan(cls, v: int | None) -> int | None:
        from ...network.zones.models import refuse_reserved_vlan_id

        return refuse_reserved_vlan_id(v)

    @model_validator(mode="after")
    def validate_dhcp_options(self) -> "ZoneCreateRequest":
        from ...network.zones.models import ZoneUpdateRequest

        ZoneUpdateRequest(
            dns_servers=self.dns_servers,
            dhcp_lease_time=self.dhcp_lease_time,
            dhcp_domain_name=self.dhcp_domain_name,
            bandwidth_limit_mbps=self.bandwidth_limit_mbps,
            upload_bandwidth_limit_mbps=self.upload_bandwidth_limit_mbps,
        )
        if (
            self.upload_bandwidth_limit_mbps is not None
            and self.bandwidth_limit_mbps is None
        ):
            raise ValueError("An upload limit requires a download limit")
        return self

    internet_access: bool = Field(
        True, description="Allow internet access from this zone"
    )
    inter_zone_access: dict[str, bool] | None = Field(
        None,
        description=(
            "Zones this zone may initiate traffic to. A list of zone ids "
            "(what the Zones page sends: every checked zone) is accepted and "
            "read as {id: True}; every other existing zone defaults to False "
            "when the zone is created."
        ),
    )
    qos_priority: int = Field(
        3, ge=0, le=7, description="QoS priority (0=lowest, 7=highest)"
    )

    @field_validator("inter_zone_access", mode="before")
    @classmethod
    def _coerce_inter_zone_access(cls, v):
        if isinstance(v, (list, tuple, set)):
            return {str(zone_id): True for zone_id in v}
        return v

    bandwidth_limit_mbps: int | None = Field(
        None, ge=1, description="Bandwidth limit in Mbps"
    )
    upload_bandwidth_limit_mbps: int | None = Field(
        None,
        ge=1,
        le=10000,
        description="Upload limit in Mbps; omitted means the download limit",
    )

    subnet_v6: str | None = Field(
        None,
        description=(
            "IPv6 subnet in CIDR notation (RFC 4193 ULA preferred, e.g. "
            "fd12:3456:789a:5::/64). Required for flat-topology zones to "
            "install per-zone IPv6 FORWARD rules; pass "
            "?accept_ipv6_unprotected=true to override and accept the "
            "warn-only flag instead."
        ),
    )
    gateway_v6: str | None = Field(
        None,
        description="IPv6 gateway address (e.g. fd12:3456:789a:5::1).",
    )
    ipv6_enabled: bool = Field(False, description="Enable IPv6 RA/SLAAC for this zone.")

    flat_mode_ip_start: str | None = Field(
        None,
        description=(
            "First IPv4 address of the zone's range on the shared bridge "
            "(flat topology only; required together with flat_mode_ip_end)."
        ),
    )
    flat_mode_ip_end: str | None = Field(
        None,
        description=(
            "Last IPv4 address of the zone's range on the shared bridge "
            "(flat topology only; required together with flat_mode_ip_start)."
        ),
    )

    @field_validator(
        "dhcp_range_start",
        "dhcp_range_end",
        "flat_mode_ip_start",
        "flat_mode_ip_end",
        mode="after",
    )
    @classmethod
    def validate_range_ip(cls, v: str | None) -> str | None:
        if v is None:
            return v
        import ipaddress as _ipaddress

        try:
            return str(_ipaddress.IPv4Address(v))
        except ValueError as e:
            raise ValueError(f"Invalid IPv4 address: {v}") from e

    @model_validator(mode="after")
    def validate_ranges(self) -> "ZoneCreateRequest":
        import ipaddress as _ipaddress

        flat_given = (self.flat_mode_ip_start, self.flat_mode_ip_end)
        if any(flat_given) and not all(flat_given):
            raise ValueError(
                "flat_mode_ip_start and flat_mode_ip_end must be given together"
            )
        if self.vlan_id is None and not all(flat_given):
            raise ValueError(
                "vlan_id is required unless flat_mode_ip_start and "
                "flat_mode_ip_end are given (flat topology)"
            )
        if all(flat_given):
            start = _ipaddress.IPv4Address(self.flat_mode_ip_start)
            end = _ipaddress.IPv4Address(self.flat_mode_ip_end)
            if start >= end:
                raise ValueError(
                    f"flat_mode_ip_start {start} must be lower than "
                    f"flat_mode_ip_end {end}"
                )

        dhcp_given = (self.dhcp_range_start, self.dhcp_range_end)
        if any(dhcp_given) and not all(dhcp_given):
            raise ValueError(
                "dhcp_range_start and dhcp_range_end must be given together"
            )
        if all(dhcp_given):
            start = _ipaddress.IPv4Address(self.dhcp_range_start)
            end = _ipaddress.IPv4Address(self.dhcp_range_end)
            if start >= end:
                raise ValueError(
                    f"dhcp_range_start {start} must be lower than dhcp_range_end {end}"
                )
            try:
                network = _ipaddress.IPv4Network(self.subnet, strict=True)
            except ValueError:
                return self
            if start not in network or end not in network:
                raise ValueError(
                    f"DHCP range {start}-{end} must lie inside subnet {self.subnet}"
                )

        return self

    @field_validator("zone_id", mode="after")
    @classmethod
    def validate_zone_id(cls, v: str) -> str:
        reserved_ids = [
            "admin",
            "trusted",
            "guest",
            "iot",
            "isolated",
            "isolation",
            "management",
            "setup",
        ]
        if v.lower() in reserved_ids:
            raise ValueError(f"Zone ID '{v}' is reserved. Choose a different name.")
        return v.lower()

    @field_validator("zone_name", mode="after")
    @classmethod
    def validate_zone_name(cls, v: str) -> str:
        return sanitize_zone_name(v)

    @field_validator("subnet", mode="after")
    @classmethod
    def validate_subnet(cls, v: str) -> str:
        import ipaddress as _ipaddress

        from ...infrastructure.validation.validators.unified import validate_ip_address

        validated = validate_ip_address(v, allow_cidr=True, allow_private=True)
        if not validated:
            raise ValueError(f"Invalid subnet CIDR notation: {v}")

        try:
            network = _ipaddress.IPv4Network(v, strict=True)
            if network.prefixlen < 8:
                raise ValueError(
                    f"Subnet prefix length must be >= 8 (got /{network.prefixlen}). Overly broad networks are not allowed."
                )
        except ValueError as e:
            raise ValueError(f"Invalid subnet: {e}")

        return v

    @field_validator("subnet_v6", mode="after")
    @classmethod
    def validate_subnet_v6(cls, v: str | None) -> str | None:
        if v is None:
            return v
        import ipaddress as _ipaddress

        try:
            network = _ipaddress.IPv6Network(v, strict=True)
            if network.prefixlen < 48:
                raise ValueError(
                    f"IPv6 subnet prefix must be >= /48 (got /{network.prefixlen})"
                )
        except ValueError as e:
            raise ValueError(f"Invalid IPv6 subnet: {e}")
        return v

    @field_validator("gateway_v6", mode="after")
    @classmethod
    def validate_gateway_v6(cls, v: str | None) -> str | None:
        if v is None:
            return v
        import ipaddress as _ipaddress

        try:
            _ipaddress.IPv6Address(v)
        except ValueError as e:
            raise ValueError(f"Invalid IPv6 gateway: {e}")
        return v


ZoneManagementRequest = ZoneCreateRequest


_NEW_USERNAME_RE = re.compile(r"[a-z][a-z0-9_-]{2,49}")
_NEW_USERNAME_ERROR = (
    "Username must be 3-50 characters: Latin letters a-z, digits, _ or -, "
    "starting with a letter; no spaces or accented letters"
)


def _clean_display_name(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    cleaned = "".join(c for c in value if not unicodedata.category(c).startswith("C"))
    cleaned = cleaned.strip()
    return cleaned or None


class UserCreateRequest(BaseModel):

    username: str = Field(..., min_length=3, max_length=50)
    display_name: str | None = Field(None, max_length=100)
    roles: list[str] = Field(default=["user"])
    policy_roles: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("username", mode="before")
    @classmethod
    def _normalise_username(cls, v: Any) -> Any:
        if not isinstance(v, str):
            return v
        v = v.strip().lower()
        if not _NEW_USERNAME_RE.fullmatch(v):
            raise ValueError(_NEW_USERNAME_ERROR)
        return v

    @field_validator("display_name", mode="before")
    @classmethod
    def _normalise_display_name(cls, v: Any) -> Any:
        return _clean_display_name(v)


class UserUpdateRequest(BaseModel):

    display_name: str | None = Field(None, max_length=100)
    roles: list[str] | None = None
    policy_roles: list[str] | None = Field(default=None, max_length=16)

    @field_validator("display_name", mode="before")
    @classmethod
    def _normalise_display_name(cls, v: Any) -> Any:
        cleaned = _clean_display_name(v)
        return "" if cleaned is None and isinstance(v, str) else cleaned


def _validate_vm_mac(v: str) -> str:
    from ...infrastructure.validation.validators.unified import (
        validate_mac_address,
    )

    result = validate_mac_address(v.strip())
    if not result:
        raise ValueError("Invalid MAC address format")
    return result


class VMCommandRequest(BaseModel):

    device_mac: str
    command: str

    @field_validator("device_mac", mode="after")
    @classmethod
    def validate_mac(cls, v: str) -> str:
        return _validate_vm_mac(v)

    @field_validator("command")
    @classmethod
    def validate_command(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Command cannot be empty")
        if len(v) > 200:
            raise ValueError("Command too long (max 200 characters)")
        return v.strip()


class VMBrowseRequest(BaseModel):

    device_mac: str
    url: str

    @field_validator("device_mac", mode="after")
    @classmethod
    def validate_mac(cls, v: str) -> str:
        return _validate_vm_mac(v)

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("URL cannot be empty")
        if len(v) > 500:
            raise ValueError("URL too long (max 500 characters)")
        return v.strip()


__all__ = [
    "DeviceAuthorizationRequest",
    "UserDevicePolicyRequest",
    "DeviceZoneAssignmentRequest",
    "WebAuthnSetupRequest",
    "AdminRecoveryRequest",
    "AdminSeedGenerationRequest",
    "UserCreationRequest",
    "CreateUserRequest",
    "UserCreateRequest",
    "UserUpdateRequest",
    "ConfigUpdateRequest",
    "ALLOWED_CONFIG_KEYS",
    "READONLY_CONFIG_KEYS",
    "CredentialAddRequest",
    "AddCredentialRequest",
    "CredentialRemoveRequest",
    "RemoveCredentialRequest",
    "CredentialUpdateRequest",
    "SetPrimaryRequest",
    "WiFiConfigRequest",
    "ZoneCreateRequest",
    "ZoneManagementRequest",
    "VMCommandRequest",
    "VMBrowseRequest",
    "DeviceTrustConfirmRequest",
    "DeviceBlockRequest",
    "DeviceOwnerRequest",
]


class DeviceTrustConfirmRequest(BaseModel):

    device_uuid: str
    action: Literal["confirm", "deny"]
    certificate_serial: str | None = Field(
        default=None,
        max_length=128,
        description=(
            "Optional fallback key for pending authorization lookup when "
            "device_uuid is unknown to the cert store. Backward-compat with "
            "P0-1 fix in handler."
        ),
    )


class DeviceOwnerRequest(BaseModel):

    username: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_-]+$",
        description="Username of the new owner; null makes the device unowned.",
    )


class DeviceBlockRequest(BaseModel):

    mac_address: str = Field(
        ...,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Device MAC address (aa:bb:cc:dd:ee:ff)",
    )
    reason: Literal["suspicious", "policy", "unknown", "unauthorized", "other"]
    duration: Literal["1h", "24h", "7d", "30d", "permanent"]
    notes: str | None = Field(None, max_length=256)
    revoke_est_certificates: bool = Field(
        default=False,
        description="Also revoke active EST certificates bound to this device.",
    )

    @field_validator("mac_address")
    @classmethod
    def normalize_mac(cls, v: str) -> str:
        from ...infrastructure.validation.validators.unified import (
            validate_mac_address,
        )

        normalized = validate_mac_address(v)
        if normalized is None:
            raise ValueError("Invalid MAC address")
        return normalized


class ScanRequest(BaseModel):

    profile: Literal["quick", "standard", "detailed"] = "quick"
    target: str | None = Field(
        default=None,
        description="Target IP or subnet (private ranges only); defaults to the configured LAN subnet when omitted",
    )

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str | None) -> str | None:
        from ...devices.scanner import _validate_scan_target

        if v is None:
            return v
        if not _validate_scan_target(v):
            raise ValueError("Only private IP ranges are allowed as scan targets")
        return v.strip()
