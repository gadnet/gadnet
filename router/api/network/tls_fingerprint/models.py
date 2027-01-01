#!/usr/bin/env python3

import os
import re
import uuid
from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field, field_validator, model_validator

class FingerprintType(str, Enum):

    JA3 = "ja3"
    JA4 = "ja4"


class FingerprintAction(str, Enum):

    BLOCK = "block"
    ALLOW = "allow"
    LOG = "log"


class EntrySource(str, Enum):

    MANUAL = "manual"
    FEED = "feed"
    AUTO = "auto"


class FeedFormat(str, Enum):

    TXT = "txt"
    JSON = "json"
    CSV = "csv"


class FeedStatus(str, Enum):

    ACTIVE = "active"
    ERROR = "error"
    DISABLED = "disabled"
    REFRESHING = "refreshing"


class EnforcementMode(str, Enum):

    BLOCK = "block"
    LOG_ONLY = "log_only"
    DISABLED = "disabled"


class CaptureStatus(str, Enum):

    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


def _normalize_fingerprint_hash(
    v: str, fingerprint_type: FingerprintType, ja4_pattern: re.Pattern
) -> str:
    if not v or not v.strip():
        raise ValueError("Hash value cannot be empty")
    v = v.strip().lower()
    if fingerprint_type == FingerprintType.JA4:
        if not ja4_pattern.match(v):
            raise ValueError(
                "JA4 hash must match format: " "t13d1516h2_8daaf6152771_e5627efa2ab1"
            )
    else:
        if not all(c in "0123456789abcdef" for c in v):
            raise ValueError("Hash value must be a hexadecimal string")
        if len(v) < 8 or len(v) > 128:
            raise ValueError("Hash value must be between 8 and 128 hex characters")
    return v


class TLSFingerprintEntry(BaseModel):

    entry_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    hash_value: str
    fingerprint_type: FingerprintType = FingerprintType.JA3
    action: FingerprintAction = FingerprintAction.BLOCK
    label: str = ""
    description: str | None = Field(default=None, max_length=500)
    source: EntrySource = EntrySource.MANUAL
    feed_id: str | None = None
    zone_id: str | None = None
    expires_at: datetime | None = None
    hit_count: int = 0
    last_seen: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    _JA4_PATTERN: re.Pattern = re.compile(
        r"^[a-z][0-9]{2}[a-z][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$"
    )

    @model_validator(mode="after")
    def validate_hash_value(self) -> "TLSFingerprintEntry":
        self.hash_value = _normalize_fingerprint_hash(
            self.hash_value, self.fingerprint_type, self._JA4_PATTERN
        )
        return self

    @field_validator("label")
    @classmethod
    def validate_label(cls, v: str) -> str:
        if len(v) > 200:
            raise ValueError("Label must be <= 200 characters")
        return v.strip()


class TLSFingerprintEntryCreate(BaseModel):

    hash_value: str
    fingerprint_type: FingerprintType = FingerprintType.JA3
    action: FingerprintAction = FingerprintAction.BLOCK
    label: str = ""
    description: str | None = Field(default=None, max_length=500)
    zone_id: str | None = None
    expires_at: datetime | None = None

    _JA4_PATTERN: re.Pattern = re.compile(
        r"^[a-z][0-9]{2}[a-z][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$"
    )

    @model_validator(mode="after")
    def validate_hash_value(self) -> "TLSFingerprintEntryCreate":
        self.hash_value = _normalize_fingerprint_hash(
            self.hash_value, self.fingerprint_type, self._JA4_PATTERN
        )
        return self


class TLSFingerprintEntryUpdate(BaseModel):

    action: FingerprintAction | None = None
    label: str | None = None
    description: str | None = Field(default=None, max_length=500)
    zone_id: str | None = None
    expires_at: datetime | None = None


class TLSFingerprintBulkCreate(BaseModel):

    hash_values: list[str] = Field(..., max_length=10000)
    fingerprint_type: FingerprintType = FingerprintType.JA3
    action: FingerprintAction = FingerprintAction.BLOCK
    label: str = ""
    zone_id: str | None = None


class TLSFingerprintFeed(BaseModel):

    feed_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    url: str = Field(..., max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    format: FeedFormat = FeedFormat.TXT
    fingerprint_type: FingerprintType = FingerprintType.JA3
    default_action: FingerprintAction = FingerprintAction.BLOCK
    refresh_interval_minutes: int = Field(default=1440, ge=15, le=10080)
    enabled: bool = True
    status: FeedStatus = FeedStatus.ACTIVE
    entry_count: int = 0
    last_refresh: datetime | None = None
    last_error: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Feed name cannot be empty")
        if len(v) > 100:
            raise ValueError("Feed name must be <= 100 characters")
        return v.strip()

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("URL cannot be empty")
        v = v.strip()
        if not v.startswith(("http://", "https://")):
            raise ValueError("URL must start with http:// or https://")
        from urllib.parse import urlparse

        parsed = urlparse(v)
        hostname = (parsed.hostname or "").lower()
        _blocked_hosts = (
            "localhost",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "[::1]",
        )
        if hostname in _blocked_hosts:
            raise ValueError("URL cannot point to localhost")
        if hostname.startswith("127."):
            raise ValueError("URL cannot point to localhost")
        try:
            import ipaddress

            addr = ipaddress.ip_address(hostname)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                raise ValueError(
                    "URL cannot point to private/loopback/link-local address"
                )
        except ValueError as e:
            if "cannot point to" in str(e):
                raise
        return v


class TLSFingerprintFeedCreate(BaseModel):

    name: str
    url: str = Field(..., max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    format: FeedFormat = FeedFormat.TXT
    fingerprint_type: FingerprintType = FingerprintType.JA3
    default_action: FingerprintAction = FingerprintAction.BLOCK
    refresh_interval_minutes: int = Field(default=1440, ge=15, le=10080)
    enabled: bool = True


class TLSFingerprintFeedUpdate(BaseModel):

    name: str | None = None
    url: str | None = Field(default=None, max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    format: FeedFormat | None = None
    fingerprint_type: FingerprintType | None = None
    default_action: FingerprintAction | None = None
    refresh_interval_minutes: int | None = Field(default=None, ge=15, le=10080)
    enabled: bool | None = None


class ZoneTLSFingerprintPolicy(BaseModel):

    zone_id: str
    enabled: bool = False
    enforcement_mode: EnforcementMode = EnforcementMode.LOG_ONLY
    log_blocked_only: bool = False
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ZoneTLSFingerprintPolicyUpdate(BaseModel):

    enabled: bool | None = None
    enforcement_mode: EnforcementMode | None = None
    log_blocked_only: bool | None = None


class ObservedFingerprint(BaseModel):

    hash_value: str
    fingerprint_type: FingerprintType
    source_ip: str
    destination_ip: str
    destination_port: int = 443
    server_name: str | None = None
    tls_version: str | None = None
    first_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))
    hit_count: int = 1
    matched_entry_id: str | None = None
    action_taken: FingerprintAction | None = None


class BlockedConnection(BaseModel):

    hash_value: str
    fingerprint_type: FingerprintType
    source_ip: str
    destination_ip: str
    destination_port: int
    server_name: str | None = None
    entry_id: str | None = None
    label: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class TLSFingerprintStatistics(BaseModel):

    total_entries: int = 0
    block_entries: int = 0
    allow_entries: int = 0
    log_entries: int = 0
    total_feeds: int = 0
    active_feeds: int = 0
    zones_enabled: int = 0
    observed_fingerprints_24h: int = 0
    blocked_connections_24h: int = 0
    capture_status: CaptureStatus = CaptureStatus.STOPPED


_CAPTURE_IFACE_RE = re.compile(r"^[a-z][a-z0-9.-]{0,14}$")
_CAPTURE_IFACE_MAX = 16
_CAPTURE_IFACE_DENY = frozenset({"any", "lo"})


def allowed_capture_interfaces() -> set[str]:
    allowed: set[str] = set()
    wan = ""
    try:
        from api.core.config import _get_system_value, get_config

        net = get_config().network
        allowed.add(net.ROUTER_INTERFACE)
        wan = net.WAN_INTERFACE
        allowed.add(str(_get_system_value("WLAN_INTERFACE", "wlan0")))
    except Exception:  # noqa: BLE001
        allowed.add("br-lan")
    try:
        from api.network.zones import zone_manager

        for zone_id, zone in getattr(zone_manager, "zones", {}).items():
            allowed.add(f"br-{zone_id}")
            bridge = getattr(zone, "bridge_name", "")
            if bridge:
                allowed.add(str(bridge))
    except Exception:  # noqa: BLE001
        pass
    allowed.discard(wan)
    allowed -= _CAPTURE_IFACE_DENY
    return {i for i in allowed if _CAPTURE_IFACE_RE.match(i)}


def _interface_exists(name: str) -> bool:
    return os.path.exists(f"/sys/class/net/{name}")


def default_capture_interfaces(exists=_interface_exists) -> list[str]:
    allowed = allowed_capture_interfaces()
    lan = "br-lan"
    try:
        from api.core.config import _get_system_value, get_config

        lan = str(get_config().network.ROUTER_INTERFACE or lan)
        raw = str(_get_system_value("TLS_FP_CAPTURE_INTERFACES", "") or "")
    except Exception:  # noqa: BLE001
        raw = ""
    wanted: list[str] = []
    if raw.strip():
        wanted = [n for n in raw.replace(",", " ").split() if n in allowed]
    else:
        candidates = [lan]
        try:
            from api.network.zones import zone_manager

            for zone in getattr(zone_manager, "zones", {}).values():
                bridge = str(getattr(zone, "bridge_name", "") or "")
                if bridge:
                    candidates.append(bridge)
        except Exception:  # noqa: BLE001
            pass
        for name in candidates:
            if name in allowed and name not in wanted and exists(name):
                wanted.append(name)
    wanted = list(dict.fromkeys(wanted))[:_CAPTURE_IFACE_MAX]
    return wanted or [lan]


class CaptureConfig(BaseModel):

    model_config = {"validate_assignment": True}

    interfaces: list[str] = Field(default_factory=list)
    max_rate: int = Field(default=50, ge=1, le=500)
    buffer_size: int = Field(default=100, ge=10, le=1000)
    flush_interval_seconds: int = Field(default=5, ge=1, le=60)

    @field_validator("interfaces")
    @classmethod
    def validate_interfaces(cls, v: list[str]) -> list[str]:
        if not v:
            return []
        if len(v) > _CAPTURE_IFACE_MAX:
            raise ValueError(
                f"At most {_CAPTURE_IFACE_MAX} capture interfaces are allowed"
            )
        allowed = allowed_capture_interfaces()
        seen: list[str] = []
        for raw in v:
            name = str(raw)
            if not _CAPTURE_IFACE_RE.match(name):
                raise ValueError(f"Invalid interface name: {name!r}")
            if name in _CAPTURE_IFACE_DENY:
                raise ValueError(f"Interface {name!r} may not be captured")
            if name not in allowed:
                raise ValueError(
                    f"Interface {name!r} is not a GADNET-managed LAN interface"
                )
            if name not in seen:
                seen.append(name)
        return seen


__all__ = [
    "FingerprintType",
    "FingerprintAction",
    "EntrySource",
    "FeedFormat",
    "FeedStatus",
    "EnforcementMode",
    "CaptureStatus",
    "TLSFingerprintEntry",
    "TLSFingerprintEntryCreate",
    "TLSFingerprintEntryUpdate",
    "TLSFingerprintBulkCreate",
    "TLSFingerprintFeed",
    "TLSFingerprintFeedCreate",
    "TLSFingerprintFeedUpdate",
    "ZoneTLSFingerprintPolicy",
    "ZoneTLSFingerprintPolicyUpdate",
    "ObservedFingerprint",
    "BlockedConnection",
    "TLSFingerprintStatistics",
    "CaptureConfig",
    "default_capture_interfaces",
]
