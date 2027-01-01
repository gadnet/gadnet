#!/usr/bin/env python3

import asyncio
import functools
import hashlib
import ipaddress
import math
import re
import time
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    computed_field,
    field_validator,
    model_validator,
)

from api.i18n import _

if TYPE_CHECKING:
    from ...certificates.network.ip_binding import CertificateIPBinding

from ...auth import User, get_current_user_from_request, require_roles
from ...auth.dependencies import require_admin, verify_csrf_token_state_changing
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...devices.identity import build_identity
from ...infrastructure.errors import ADMIN_RESPONSES, AUTH_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope, NotFoundEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ..reachability import DeviceReachabilityResponse


async def _broadcast_connections_event(
    event_type: str, payload: dict[str, Any]
) -> None:
    try:
        from ...admin.routes.websocket import broadcast

        await broadcast("connections", event_type, payload)
    except Exception:  # pragma: no cover
        get_module_logger(__name__).debug(
            "broadcast(connections, %s) failed", event_type, exc_info=True
        )


_TYPED_HTTP_ERRORS = (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)

_audit_silent_logger = get_module_logger(__name__)

from ...core.db_utils.persist_throttle import PersistThrottle  # noqa: E402

_infra_persist_throttle = PersistThrottle()


def _infra_persist_interval() -> float:
    try:
        from ...core.config import get_config

        return float(get_config().monitoring.NETWORK_MAP_INFRA_PERSIST_SEC)
    except Exception:
        return 300.0


MAC_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
_MAC_COLON_PATTERN = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_MAC_DASH_PATTERN = re.compile(r"^([0-9a-f]{2}-){5}[0-9a-f]{2}$")


def _normalize_mac(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    if _MAC_COLON_PATTERN.fullmatch(candidate):
        return candidate
    if _MAC_DASH_PATTERN.fullmatch(candidate):
        return candidate.replace("-", ":")
    return None


def wrap_internal_error(detail_message: str):

    def decorator(fn):
        @functools.wraps(fn)
        async def wrapper(*args, **kwargs):
            try:
                return await fn(*args, **kwargs)
            except (HTTPException, *_TYPED_HTTP_ERRORS):
                raise
            except Exception as exc:
                _audit_silent_logger.error(
                    "%s failed: %s", fn.__name__, exc, exc_info=True
                )
                raise HTTPInternalError(detail=_(detail_message)) from exc

        return wrapper

    return decorator


def _extract_client_ip(request: Request) -> str | None:
    try:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            first_hop = xff.split(",")[0].strip()
            if first_hop:
                return first_hop
        return get_client_ip(request)
    except Exception:
        return None


async def rebuild_rule_by_device_index() -> int:
    sentinel_key = "connection_rule_index_rebuilt"
    try:
        already_done = await db.exists(sentinel_key)
        if already_done:
            return 0

        rule_keys = await db.keys("connection_rule:*")
        rebuilt = 0
        for key in rule_keys:
            try:
                rule_data = await db.get(key)
                if not rule_data:
                    continue
                rule = ConnectionRule(**rule_data)
                for mac in (rule.from_device, rule.to_device):
                    if mac:
                        await db.sadd(
                            DatabaseKeys.connection_rule_by_device_key(mac),
                            rule.rule_id,
                        )
                rebuilt += 1
            except Exception as e:
                get_module_logger(__name__).warning(
                    "rule_by_device rebuild skipped %s: %s", key, e
                )
                continue

        await db.set(sentinel_key, {"rebuilt_count": rebuilt})
        get_module_logger(__name__).info(
            f"rule_by_device index rebuilt: {rebuilt} rules indexed"
        )
        return rebuilt
    except Exception as e:
        get_module_logger(__name__).error(f"rule_by_device rebuild failed: {e}")
        return 0


async def _enforce_connection_rule_rate_limit(action: str, username: str) -> None:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:connection_rule_mutate:{username}",
        max_requests=10,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="connection_rule_rate_limit_exceeded",
                username=username,
                details={
                    "action": action,
                    "remaining_seconds": remaining,
                    "limit": 10,
                    "window_seconds": 60,
                },
                severity="medium",
            )
        except Exception as audit_err:
            _audit_silent_logger.warning(
                "connection_rule_rate_limit_exceeded audit emission failed: %s",
                audit_err,
            )
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before performing another connection rule %(action)s."
            )
            % {"remaining": remaining, "action": action},
        )


async def validate_device_access(
    mac_address: str, current_user: User, required_permission: str = "read"
) -> bool:
    try:
        if current_user.is_admin() or "admin" in current_user.roles:
            return True

        device_key = DatabaseKeys.device_info_key(mac_address)
        device_data = await db.get(device_key)

        if not device_data:
            return False

        device_owner = device_data.get("owner") or device_data.get("username")
        if device_owner == current_user.username:
            return True

        permission_key = f"device_permission:{current_user.username}:{mac_address}"
        permissions = await db.get(permission_key)

        if permissions and required_permission in permissions.get("permissions", []):
            return True

        user_zones = await db.get(f"user_zones:{current_user.username}")
        device_zone = device_data.get("zone")

        if (
            user_zones
            and device_zone
            and device_zone in user_zones.get("allowed_zones", [])
        ):
            return required_permission == "read"

        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="idor_attempt_blocked",
                username=current_user.username,
                details={
                    "resource": "network_map_device",
                    "mac_address": mac_address,
                    "permission": required_permission,
                    "result": "denied",
                },
                severity="high",
            )
        except Exception as audit_err:
            _audit_silent_logger.warning(
                "idor_attempt_blocked audit emission failed: %s",
                audit_err,
            )

        return False

    except Exception as e:
        get_module_logger(__name__).error(f"Error validating device access: {e}")
        return False


class DeviceType(str, Enum):

    DESKTOP = "desktop"
    LAPTOP = "laptop"
    MOBILE = "mobile"
    TABLET = "tablet"
    IOT = "iot"
    CAMERA = "camera"
    ROUTER = "router"
    SWITCH = "switch"
    SERVER = "server"
    PRINTER = "printer"
    UNKNOWN = "unknown"


class DiscoveryMethod(str, Enum):

    DHCP = "dhcp"
    ARP = "arp"
    LLDP = "lldp"
    MANUAL = "manual"
    SCAN = "scan"


class ConnectionType(str, Enum):

    ALLOW_COMMUNICATION = "allow_communication"
    SEE_NETWORK = "see_network"
    BLOCK_COMMUNICATION = "block_communication"
    LOG_ONLY = "log_only"
    PRIORITY_TRAFFIC = "priority_traffic"
    RATE_LIMITED = "rate_limited"
    SCHEDULED_ACCESS = "scheduled_access"
    INTERNET_ONLY = "internet_only"
    HUB_ONLY = "hub_only"
    QUARANTINE = "quarantine"


def _action_for_connection_type(rt: "ConnectionType", *, warn: bool = True):
    from ..firewall import FirewallAction

    if rt == ConnectionType.ALLOW_COMMUNICATION:
        return FirewallAction.ACCEPT
    if rt == ConnectionType.LOG_ONLY:
        return FirewallAction.LOG
    if rt in (ConnectionType.BLOCK_COMMUNICATION, ConnectionType.QUARANTINE):
        return FirewallAction.DROP
    if not warn:
        return FirewallAction.DROP
    get_module_logger(__name__).warning(
        f"ConnectionType {rt.value} is not yet implemented per-pair; "
        f"falling back to DROP. Track follow-up in audit-reports."
    )
    return FirewallAction.DROP


class Protocol(str, Enum):

    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ESP = "esp"
    AH = "ah"


class TrafficDirection(str, Enum):

    BIDIRECTIONAL = "bidirectional"
    FROM_TO = "from_to"
    TO_FROM = "to_from"


class Position(BaseModel):

    x: float = Field(..., ge=0, description="X position on the map")
    y: float = Field(..., ge=0, description="Y position on the map")


class DeviceParameters(BaseModel):

    subnet: str | None = Field(None, max_length=18, description="Device subnet")
    vlan_id: int | None = Field(None, ge=1, le=4094, description="VLAN ID")
    firewall_rules: list[str] = Field(
        default_factory=list, description="Firewall rules"
    )
    bandwidth_limit: int | None = Field(
        None, ge=0, le=100000, description="Bandwidth limit in Mbps"
    )
    priority: int = Field(default=5, ge=1, le=10, description="QoS priority")
    custom_rules: dict[str, Any] = Field(
        default_factory=dict, description="Custom rules"
    )

    @field_validator("subnet")
    @classmethod
    def validate_subnet(cls, v):
        if v is not None:
            try:
                ipaddress.ip_network(v, strict=False)
            except ValueError:
                raise ValueError("Invalid subnet format")
        return v

    @field_validator("firewall_rules")
    @classmethod
    def validate_firewall_rules(cls, v):
        if len(v) > 50:
            raise ValueError("Too many firewall rules (max 50)")
        for rule in v:
            if len(rule) > 200:
                raise ValueError("Firewall rule too long (max 200 characters)")
        return v


class NetworkMapDevice(BaseModel):

    mac_address: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    ip_address: str | None = Field(None)

    target_ip: str | None = Field(
        None, description="Reserved IP the device will move to after a zone change"
    )
    pending_ip_change: bool = Field(
        default=False,
        description="True while target_ip is set and differs from the current IP",
    )

    @field_validator("ip_address", "target_ip", mode="before")
    @classmethod
    def validate_ip_address(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"Invalid IP address: {v}")
        return v

    device_uuid: str | None = Field(
        None, description="Unique device identifier for API routing"
    )

    name: str = Field(..., min_length=1, max_length=64)
    description: str | None = Field(None, max_length=256)
    device_type: DeviceType = Field(default=DeviceType.UNKNOWN)
    vendor: str | None = Field(
        None, max_length=64, description="Device brand/manufacturer"
    )
    nic_vendor: str | None = Field(
        None, max_length=64, description="Network adapter vendor (MAC OUI)"
    )
    name_source: str | None = Field(None, max_length=32)
    icon: str | None = Field(None, max_length=32)
    suggested_zone: str | None = Field(None, max_length=32)

    zone: str = Field(..., description="Network zone ID")
    zone_application: dict[str, Any] | None = Field(
        None, description="Requested and last successfully applied zone configuration"
    )
    connected_to: str | None = Field(None, description="Parent device MAC address")
    connection_inferred: bool = Field(
        False, description="Parent inferred from the shared wired LAN attachment"
    )

    position: Position = Field(default_factory=lambda: Position(x=0, y=0))

    online: bool = Field(default=False)
    last_seen: datetime = Field(default_factory=lambda: datetime.now(UTC))

    parameters: DeviceParameters = Field(default_factory=DeviceParameters)

    discovered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    discovery_method: DiscoveryMethod = Field(default=DiscoveryMethod.MANUAL)

    tags: list[str] = Field(default_factory=list, description="Device tags")
    connection_type: str | None = Field(
        None, max_length=32, description="ethernet / wifi as recorded by discovery"
    )
    hostname: str | None = None
    hostname_source: str | None = None
    os: str | None = None
    identity_source: str | None = None
    identity_confidence: float | None = None
    vendor_mismatch_status: str | None = None
    browser_only: bool = Field(
        default=False,
        description="'GADNET Browser only': forwards nothing but the OS allowlist and push",
    )

    @field_validator(
        "hostname",
        "hostname_source",
        "os",
        "identity_source",
        "vendor_mismatch_status",
        mode="before",
    )
    @classmethod
    def _cap_recognition_text(cls, v: object) -> str | None:
        if v is None:
            return None
        text = str(v).strip()
        if not text or text.lower() == "unknown":
            return None
        return text[:128]

    @field_validator("identity_confidence", mode="before")
    @classmethod
    def _confidence_or_none(cls, v: object) -> float | None:
        try:
            value = float(v)
        except (TypeError, ValueError):
            return None
        return value if 0 <= value <= 1 else None

    @field_validator("connected_to", mode="before")
    @classmethod
    def validate_connected_to(cls, v):
        if v is None:
            return v
        normalized = _normalize_mac(v)
        if not normalized:
            raise ValueError("Invalid MAC address format for connected_to")
        return normalized


class ConnectionRule(BaseModel):

    @field_validator("from_aliases", "to_aliases")
    @classmethod
    def _alias_macs(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for mac in value:
            if not re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", str(mac)):
                raise ValueError(f"alias is not a MAC address: {mac!r}")
            norm = str(mac).lower().replace("-", ":")
            if norm not in out:
                out.append(norm)
        return out

    rule_id: str = Field(..., min_length=1, max_length=64)

    from_device: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    to_device: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")

    from_device_uuid: str | None = Field(
        None, description="Source device UUID for permanent identification"
    )
    to_device_uuid: str | None = Field(
        None, description="Destination device UUID for permanent identification"
    )
    from_aliases: list[str] = Field(default_factory=list, max_length=8)
    to_aliases: list[str] = Field(default_factory=list, max_length=8)

    rule_type: ConnectionType = Field(...)
    ports: list[int] = Field(..., max_length=20)
    all_traffic: bool = Field(
        default=False,
        description="Explicitly allow all TCP, UDP and ICMP traffic between the selected devices",
    )
    protocols: list[Protocol] = Field(
        default_factory=lambda: [Protocol.TCP], max_length=5
    )
    direction: TrafficDirection = Field(default=TrafficDirection.BIDIRECTIONAL)

    temporary: bool = Field(default=False)
    expires_at: datetime | None = None

    user_specific: str | None = Field(None, max_length=64, description="Username")
    user_group: str | None = Field(None, max_length=64, description="User group")

    created_by: str = Field(..., max_length=64)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_modified: datetime = Field(default_factory=lambda: datetime.now(UTC))

    active: bool = Field(default=True)
    firewall_rule_ids: list[str] = Field(
        default_factory=list, description="iptables rule IDs"
    )
    enforced: bool = Field(
        default=True, description="Whether iptables actually carries this rule"
    )
    pending_flow_cut: bool = False
    scoped: bool = Field(
        default=False,
        description="Installed lines match the peer's address, not just the source",
    )
    scoped_addresses: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Peer MAC -> addresses the installed lines were rendered with",
    )
    unresolved_peers: list[str] = Field(
        default_factory=list,
        description=(
            "Peer MACs with no known address: the direction towards them "
            "installs nothing until the device holds a lease"
        ),
    )

    priority: int = Field(
        default=100,
        ge=1,
        le=10_000,
        description="Display + evaluation priority (lower = earlier).",
    )

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, v):
        deduped = list(dict.fromkeys(v))
        for port in deduped:
            if not (1 <= port <= 65535):
                raise ValueError(f"Port {port} out of valid range (1-65535)")
        return deduped

    @model_validator(mode="after")
    def validate_expires_at(self, info: ValidationInfo) -> "ConnectionRule":
        if self.expires_at is not None and self.temporary is False:
            raise ValueError("expires_at can only be set for temporary rules")
        if self.temporary is True and self.expires_at is None:
            raise ValueError("expires_at is required for temporary rules")
        stored = bool(info.context and info.context.get("stored"))
        if (
            not stored
            and self.expires_at is not None
            and self.expires_at <= datetime.now(UTC)
        ):
            raise ValueError("expires_at must be in the future")
        return self

    @classmethod
    def from_storage(cls, data: dict[str, Any]) -> "ConnectionRule":
        return cls.model_validate(data, context={"stored": True})


def effective_action_for(rt: ConnectionType) -> Literal["allow", "log", "block"]:
    from ..firewall import FirewallAction

    action = _action_for_connection_type(rt, warn=False)
    if action == FirewallAction.ACCEPT:
        return "allow"
    if action == FirewallAction.LOG:
        return "log"
    return "block"


class ConnectionRuleView(ConnectionRule):

    @computed_field  # type: ignore[prop-decorator]
    @property
    def effective_action(self) -> Literal["allow", "log", "block"]:
        return effective_action_for(self.rule_type)


class PhysicalConnection(BaseModel):

    from_device: str
    to_device: str
    interface_from: str | None = Field(None, description="Source interface")
    interface_to: str | None = Field(None, description="Destination interface")
    connection_type: str = Field(default="ethernet", description="Connection type")
    inferred: bool = Field(False, description="Attachment inferred from the LAN bridge")
    bandwidth: int | None = Field(None, description="Bandwidth in Mbps")


class ZoneInfo(BaseModel):

    name: str
    subnet: str
    vlan_id: int | None = None
    device_count: int = 0
    interface: str
    description: str | None = None


class NetworkTopology(BaseModel):

    root_devices: list[str] = Field(
        default_factory=list, description="Main router MACs"
    )
    switches: list[str] = Field(default_factory=list, description="Switch MACs")
    connections: list[PhysicalConnection] = Field(default_factory=list)

    zones: dict[str, ZoneInfo] = Field(default_factory=dict)

    discovered_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    discovery_methods: list[DiscoveryMethod] = Field(default_factory=list)
    confidence: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Topology confidence"
    )


class RuleAuditAction(str, Enum):

    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    EXPIRE = "expire"


class RuleAuditEntry(BaseModel):

    audit_id: str = Field(default_factory=lambda: str(uuid4()))
    rule_id: str
    action: RuleAuditAction
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    performed_by: str = Field(..., max_length=64)
    ip_address: str | None = None
    rule_snapshot: dict[str, Any] = Field(default_factory=dict)
    changes: dict[str, Any] | None = None
    reason: str | None = Field(None, max_length=256)
    metadata: dict[str, Any] = Field(default_factory=dict)


_EDITOR_DEVICE_TYPE_ALIASES = {"smart_tv": "tv", "gaming": "console"}
_STORABLE_DEVICE_TYPES = frozenset(t.value for t in DeviceType) | {
    "tv",
    "console",
    "nas",
    "speaker",
    "wearable",
}


class DeviceUpdateRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    @field_validator("device_type", mode="before")
    @classmethod
    def _storable_device_type(cls, v: object) -> str | None:
        if v is None:
            return None
        value = str(getattr(v, "value", v)).strip().lower()
        value = _EDITOR_DEVICE_TYPE_ALIASES.get(value, value)
        if value not in _STORABLE_DEVICE_TYPES:
            raise ValueError(f"Unknown device type: {value[:32]}")
        return value

    name: str | None = Field(None, min_length=1, max_length=64)
    description: str | None = Field(None, max_length=256)
    device_type: str | None = None
    zone: str | None = Field(
        None,
        description=(
            "Rejected. Change a device's zone via "
            "POST /admin/api/devices/{device_id}/assign-zone."
        ),
    )
    parameters: DeviceParameters | None = None
    tags: list[str] | None = Field(None, max_length=10)

    @field_validator("zone")
    @classmethod
    def reject_zone(cls, v: str | None) -> None:
        if v is not None:
            raise ValueError(
                "zone cannot be changed here — use "
                "POST /admin/api/devices/{device_id}/assign-zone"
            )

    @field_validator("tags")
    @classmethod
    def strip_tags(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        cleaned = [t.strip() for t in v if isinstance(t, str) and t.strip()]
        if any(len(t) > 32 for t in cleaned):
            raise ValueError("Tag too long (max 32 characters)")
        return list(dict.fromkeys(cleaned))


class DevicePositionUpdate(BaseModel):

    model_config = ConfigDict(extra="forbid")

    mac_address: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    position: Position


class ConnectionRuleRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    from_device: str | None = Field(
        None, pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"
    )
    to_device: str | None = Field(
        None, pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"
    )
    from_device_uuid: str | None = Field(None, description="Source device UUID")
    to_device_uuid: str | None = Field(None, description="Destination device UUID")
    rule_type: ConnectionType
    ports: list[int] = Field(default_factory=list)
    all_traffic: bool = Field(
        default=False,
        strict=True,
        description="Explicitly select all TCP, UDP and ICMP traffic between the selected devices",
    )
    protocols: list[Protocol] = Field(default_factory=lambda: [Protocol.TCP])
    direction: TrafficDirection = Field(default=TrafficDirection.BIDIRECTIONAL)
    temporary: bool = Field(default=False)
    duration_hours: int | None = Field(None, ge=1, le=8760)
    user_specific: str | None = None

    @field_validator("ports")
    @classmethod
    def dedupe_ports(cls, v: list[int]) -> list[int]:
        return list(dict.fromkeys(v))

    @model_validator(mode="after")
    def validate_device_identifiers(self) -> "ConnectionRuleRequest":
        if not self.from_device and not self.from_device_uuid:
            raise ValueError("Either from_device (MAC) or from_device_uuid required")
        if not self.to_device and not self.to_device_uuid:
            raise ValueError("Either to_device (MAC) or to_device_uuid required")
        return self

    @model_validator(mode="after")
    def default_deny_protocols(self) -> "ConnectionRuleRequest":
        if "protocols" in self.model_fields_set:
            return self
        if _action_for_connection_type(self.rule_type, warn=False).value != "DROP":
            return self
        self.protocols = (
            [Protocol.TCP, Protocol.UDP]
            if self.ports and self.ports != [0]
            else [Protocol.TCP, Protocol.UDP, Protocol.ICMP]
        )
        return self

    @model_validator(mode="after")
    def apply_all_traffic_scope(self) -> "ConnectionRuleRequest":
        if self.all_traffic:
            if self.ports:
                raise ValueError("All Traffic cannot be combined with specific ports")
            self.protocols = [Protocol.TCP, Protocol.UDP, Protocol.ICMP]
        return self


class BulkPositionUpdateRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    updates: list[DevicePositionUpdate] = Field(..., min_length=1, max_length=100)


class NetworkMapResponse(BaseModel):

    devices: list[NetworkMapDevice]
    connections: list[ConnectionRule]
    topology: NetworkTopology
    last_updated: datetime = Field(default_factory=lambda: datetime.now(UTC))


class NetworkMapStatsResponse(BaseModel):

    total_devices: int
    devices_by_zone: dict[str, int]
    devices_by_type: dict[str, int]
    active_connections: int
    topology_confidence: float
    last_discovery: datetime | None


DEFAULT_NETWORK_MAP_CACHE_KEY = "network_map:None:None:True"


def network_map_cached_at(entry: object) -> datetime | None:
    if not isinstance(entry, dict):
        return None
    raw = entry.get("last_updated", entry.get("timestamp"))
    try:
        stamp = raw if isinstance(raw, datetime) else datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None
    return stamp if stamp.tzinfo is not None else None


def rule_device_sides(
    rule: ConnectionRule, mac: str | None, device_uuid: str | None
) -> tuple[bool, bool]:
    mac_key = (mac or "").lower()
    uuid_key = (device_uuid or "").lower()

    def matches(rule_mac: str | None, rule_uuid: str | None) -> bool:
        return bool(
            (mac_key and rule_mac and rule_mac.lower() == mac_key)
            or (uuid_key and rule_uuid and rule_uuid.lower() == uuid_key)
        )

    return matches(rule.from_device, rule.from_device_uuid), matches(
        rule.to_device, rule.to_device_uuid
    )


from ...infrastructure.validation.core.base import ValidationResult
from ...network.utilities import get_client_ip


def create_validation_result_with_warnings(warnings: list[str]) -> ValidationResult:
    result = ValidationResult()
    for warning in warnings:
        result.add_warning(warning)
    return result


class BulkUpdateResult(BaseModel):

    updated_count: int
    updated_devices: list[str]
    failed_updates: dict[str, str] = Field(default_factory=dict)


class DevicePositionUpdateResponse(BaseModel):

    success: bool = Field(description="Whether the position was persisted")
    mac_address: str = Field(description="Device MAC address")
    position: Position = Field(description="Position now stored for the device")
    message: str = Field(description="Human-readable status")


class ConnectionRuleDeleteResponse(BaseModel):

    success: bool = Field(description="Whether the rule was deleted")
    rule_id: str = Field(description="ID of the deleted rule")
    message: str = Field(description="Human-readable status")


class ReorderConnectionRuleRequest(BaseModel):

    direction: str = Field(
        description="'up' moves the rule one slot earlier (lower priority "
        "number), 'down' one slot later.",
        pattern="^(up|down)$",
    )


class ReorderConnectionRuleResponse(BaseModel):

    rule_id: str = Field(description="Target rule id")
    swapped_with: str | None = Field(
        None, description="Rule id of the neighbor whose priority was swapped"
    )
    new_priority: int = Field(description="Priority of the target rule after the swap")
    message: str = Field(description="Human-readable status")


class NetworkSecurityValidator:

    MAC_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")

    ZONE_COMPATIBILITY = {
        ("trusted", "trusted"): True,
        ("trusted", "guest"): True,
        ("trusted", "iot"): True,
        ("trusted", "dmz"): True,
        ("trusted", "quarantine"): False,
        ("trusted", "infrastructure"): False,
        ("trusted", "isolation"): False,
        ("guest", "guest"): True,
        ("guest", "trusted"): False,
        ("guest", "iot"): False,
        ("guest", "dmz"): False,
        ("guest", "quarantine"): False,
        ("guest", "infrastructure"): False,
        ("guest", "isolation"): False,
        ("iot", "iot"): True,
        ("iot", "trusted"): False,
        ("iot", "guest"): False,
        ("iot", "dmz"): False,
        ("iot", "quarantine"): False,
        ("iot", "infrastructure"): False,
        ("iot", "isolation"): False,
        ("dmz", "dmz"): True,
        ("dmz", "trusted"): False,
        ("dmz", "guest"): False,
        ("dmz", "iot"): False,
        ("dmz", "quarantine"): False,
        ("dmz", "infrastructure"): False,
        ("dmz", "isolation"): False,
        ("quarantine", "quarantine"): False,
        ("quarantine", "trusted"): False,
        ("quarantine", "guest"): False,
        ("quarantine", "iot"): False,
        ("quarantine", "dmz"): False,
        ("quarantine", "infrastructure"): False,
        ("quarantine", "isolation"): False,
        ("infrastructure", "infrastructure"): True,
        ("infrastructure", "trusted"): True,
        ("infrastructure", "iot"): True,
        ("infrastructure", "guest"): True,
        ("infrastructure", "dmz"): True,
        ("infrastructure", "quarantine"): True,
        ("infrastructure", "isolation"): False,
        ("isolation", "isolation"): False,
        ("isolation", "trusted"): False,
        ("isolation", "guest"): False,
        ("isolation", "iot"): False,
        ("isolation", "dmz"): False,
        ("isolation", "quarantine"): False,
        ("isolation", "infrastructure"): False,
        ("isolation", "admin"): False,
        ("isolation", "management"): False,
        ("admin", "admin"): True,
        ("admin", "management"): True,
        ("admin", "infrastructure"): True,
        ("admin", "trusted"): False,
        ("admin", "guest"): False,
        ("admin", "iot"): False,
        ("admin", "dmz"): False,
        ("admin", "quarantine"): False,
        ("admin", "isolation"): False,
        ("management", "management"): True,
        ("management", "infrastructure"): True,
        ("management", "admin"): True,
        ("management", "trusted"): False,
        ("management", "guest"): False,
        ("management", "iot"): False,
        ("management", "dmz"): False,
        ("management", "quarantine"): False,
        ("management", "isolation"): False,
        ("trusted", "admin"): False,
        ("trusted", "management"): False,
        ("guest", "admin"): False,
        ("guest", "management"): False,
        ("iot", "admin"): False,
        ("iot", "management"): False,
        ("dmz", "admin"): False,
        ("dmz", "management"): False,
        ("quarantine", "admin"): False,
        ("quarantine", "management"): False,
        ("infrastructure", "admin"): True,
        ("infrastructure", "management"): True,
    }

    DANGEROUS_PORTS = {
        22,
        23,
        25,
        53,
        80,
        135,
        139,
        443,
        445,
        993,
        995,
        3389,
        5432,
        3306,
    }

    async def validate_connection_rule(self, rule: ConnectionRule) -> ValidationResult:
        warnings = []

        try:
            from_check = await self.validate_device_existence(
                rule.from_device, "from_device"
            )
            if not from_check.is_valid:
                return from_check

            to_check = await self.validate_device_existence(rule.to_device, "to_device")
            if not to_check.is_valid:
                return to_check

            zone_check = await self._validate_zone_compatibility(rule)
            if not zone_check.is_valid:
                return zone_check
            warnings.extend(zone_check.warnings)

            permissive_check = self._validate_permissiveness(rule)
            if not permissive_check.is_valid:
                return permissive_check
            warnings.extend(permissive_check.warnings)

            conflict_check = await self._check_rule_conflicts(rule)
            if not conflict_check.is_valid:
                return conflict_check
            warnings.extend(conflict_check.warnings)

            time_check = self._validate_time_constraints(rule)
            if not time_check.is_valid:
                return time_check
            warnings.extend(time_check.warnings)

            port_check = self._validate_port_security(rule)
            warnings.extend(port_check.warnings)

            return create_validation_result_with_warnings(warnings)

        except Exception as e:
            get_module_logger(__name__).error(f"Security validation error: {e}")
            return ValidationResult(is_valid=False, errors=[f"Validation error: {e!s}"])

    async def _validate_zone_compatibility(
        self, rule: ConnectionRule
    ) -> ValidationResult:
        try:
            from_device_data = await db.get(
                DatabaseKeys.device_info_key(rule.from_device)
            )
            to_device_data = await db.get(DatabaseKeys.device_info_key(rule.to_device))

            if not from_device_data or not to_device_data:
                return ValidationResult(
                    is_valid=False, errors=["One or both devices not found"]
                )

            from_zone = from_device_data.get("zone", "unknown")
            to_zone = to_device_data.get("zone", "unknown")

            dynamic_warnings = []
            dynamic_forward = None
            dynamic_reverse = None
            isolation_involved = "isolation" in (from_zone, to_zone)

            try:
                from_zone_config = await db.get(f"network_zone:{from_zone}")
                to_zone_config = await db.get(f"network_zone:{to_zone}")

                if from_zone_config and isinstance(from_zone_config, dict):
                    inter_zone = from_zone_config.get("inter_zone_access", {})
                    if inter_zone.get(to_zone) is True:
                        if isolation_involved:
                            await self._audit_isolation_override_blocked(
                                from_zone, to_zone, "forward"
                            )
                        else:
                            dynamic_forward = True
                            dynamic_warnings.append(
                                f"Cross-zone rule: {from_zone} -> {to_zone} (allowed by zone config)"
                            )

                if to_zone_config and isinstance(to_zone_config, dict):
                    inter_zone = to_zone_config.get("inter_zone_access", {})
                    if inter_zone.get(from_zone) is True:
                        if isolation_involved:
                            await self._audit_isolation_override_blocked(
                                to_zone, from_zone, "reverse"
                            )
                        else:
                            dynamic_reverse = True
                            dynamic_warnings.append(
                                f"Cross-zone rule: {to_zone} -> {from_zone} (allowed by zone config)"
                            )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            compatibility_key = (from_zone, to_zone)
            reverse_key = (to_zone, from_zone)

            if rule.direction == TrafficDirection.BIDIRECTIONAL:
                forward_allowed = (
                    dynamic_forward
                    if dynamic_forward is not None
                    else self.ZONE_COMPATIBILITY.get(compatibility_key, False)
                )
                reverse_allowed = (
                    dynamic_reverse
                    if dynamic_reverse is not None
                    else self.ZONE_COMPATIBILITY.get(reverse_key, False)
                )

                if not (forward_allowed and reverse_allowed):
                    return ValidationResult(
                        is_valid=False,
                        errors=[
                            f"Bidirectional communication not allowed between {from_zone} and {to_zone} zones"
                        ],
                    )
            else:
                if rule.direction == TrafficDirection.FROM_TO:
                    allowed = (
                        dynamic_forward
                        if dynamic_forward is not None
                        else self.ZONE_COMPATIBILITY.get(compatibility_key, False)
                    )
                else:
                    allowed = (
                        dynamic_reverse
                        if dynamic_reverse is not None
                        else self.ZONE_COMPATIBILITY.get(reverse_key, False)
                    )

                if not allowed:
                    return ValidationResult(
                        is_valid=False,
                        errors=[
                            f"Communication not allowed from {from_zone} to {to_zone} zone"
                        ],
                    )

            warnings = list(dynamic_warnings)

            if from_zone == "guest" and to_zone == "trusted":
                warnings.append(
                    "Guest to trusted communication should be carefully reviewed"
                )

            if from_zone == "iot" and to_zone == "trusted":
                warnings.append(
                    "IoT to trusted communication should be limited and monitored"
                )

            return create_validation_result_with_warnings(warnings)

        except Exception as e:
            get_module_logger(__name__).error(f"Zone validation error: {e}")
            return ValidationResult(
                is_valid=False, errors=[f"Zone validation failed: {e!s}"]
            )

    async def _audit_isolation_override_blocked(
        self, source_zone: str, target_zone: str, direction: str
    ) -> None:
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="isolation_override_blocked",
                details={
                    "source_zone": source_zone,
                    "target_zone": target_zone,
                    "direction": direction,
                    "reason": "isolation hard-floor in ZONE_COMPATIBILITY",
                },
                severity="high",
            )
        except Exception as audit_err:
            get_module_logger(__name__).warning(
                "isolation_override_blocked audit emission failed: %s",
                audit_err,
            )

    def _validate_permissiveness(self, rule: ConnectionRule) -> ValidationResult:
        warnings = []

        if len(rule.ports) > 20:
            return ValidationResult(
                is_valid=False,
                errors=[
                    f"Too many ports specified ({len(rule.ports)}). Maximum allowed: 20"
                ],
            )

        if len(rule.ports) > 10:
            warnings.append(f"Large number of ports specified ({len(rule.ports)})")

        if rule.rule_type == ConnectionType.ALLOW_COMMUNICATION and not (
            rule.ports or rule.all_traffic or set(rule.protocols) == {Protocol.ICMP}
        ):
            return ValidationResult(
                is_valid=False,
                errors=["ALLOW_COMMUNICATION rules must specify specific ports"],
            )

        return create_validation_result_with_warnings(warnings)

    async def _check_rule_conflicts(self, rule: ConnectionRule) -> ValidationResult:
        try:
            from_key = DatabaseKeys.connection_rule_by_device_key(rule.from_device)
            to_key = DatabaseKeys.connection_rule_by_device_key(rule.to_device)
            from_ids = await db.smembers(from_key) or set()
            to_ids = await db.smembers(to_key) or set()
            candidate_ids = set(from_ids) | set(to_ids)

            if not candidate_ids:
                return ValidationResult()

            rule_keys = [DatabaseKeys.connection_rule_key(rid) for rid in candidate_ids]
            rule_data_list = await db.mget(rule_keys)

            conflicts = []

            for rule_data in rule_data_list:
                if not rule_data:
                    continue

                try:
                    existing_rule = ConnectionRule(**rule_data)

                    same_devices = (
                        existing_rule.from_device == rule.from_device
                        and existing_rule.to_device == rule.to_device
                    ) or (
                        existing_rule.from_device == rule.to_device
                        and existing_rule.to_device == rule.from_device
                        and rule.direction == TrafficDirection.BIDIRECTIONAL
                    )

                    if same_devices:
                        if not existing_rule.ports or not rule.ports:
                            port_overlap = (
                                set(existing_rule.ports) | set(rule.ports)
                            ) or {"all"}
                        else:
                            port_overlap = set(existing_rule.ports) & set(rule.ports)
                        if port_overlap:
                            conflicts.append(
                                {
                                    "rule_id": existing_rule.rule_id,
                                    "conflicting_ports": list(port_overlap),
                                    "existing_type": existing_rule.rule_type,
                                }
                            )

                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Error parsing existing rule: {e}"
                    )
                    continue

            if conflicts:
                conflict_info = "; ".join(
                    [
                        f"Rule {c['rule_id']} (ports: {c['conflicting_ports']})"
                        for c in conflicts
                    ]
                )
                return ValidationResult(
                    is_valid=False,
                    errors=[f"Rule conflicts with existing rules: {conflict_info}"],
                )

            return ValidationResult()

        except Exception as e:
            get_module_logger(__name__).error(f"Conflict check error: {e}")
            return ValidationResult(
                is_valid=False, errors=[f"Conflict check failed: {e!s}"]
            )

    def _validate_time_constraints(self, rule: ConnectionRule) -> ValidationResult:
        warnings = []

        if rule.temporary:
            if not rule.expires_at:
                return ValidationResult(
                    is_valid=False, errors=["Temporary rules must have expiration time"]
                )

            max_duration = timedelta(days=30)
            if rule.expires_at > datetime.now(UTC) + max_duration:
                return ValidationResult(
                    is_valid=False,
                    errors=["Temporary rules cannot exceed 30 days duration"],
                )

            if rule.expires_at > datetime.now(UTC) + timedelta(days=7):
                warnings.append("Long-duration temporary rule (>7 days)")

        return create_validation_result_with_warnings(warnings)

    def _validate_port_security(self, rule: ConnectionRule) -> ValidationResult:
        warnings = []

        dangerous_ports = set(rule.ports) & self.DANGEROUS_PORTS
        if dangerous_ports:
            warnings.append(
                f"Rule includes sensitive system ports: {sorted(dangerous_ports)}"
            )

        high_ports = [p for p in rule.ports if p > 49152]
        if high_ports:
            warnings.append(f"Rule includes high-numbered ports: {high_ports}")

        return create_validation_result_with_warnings(warnings)

    async def validate_device_existence(
        self, device_identifier: str, field_name: str = "device"
    ) -> ValidationResult:
        try:
            if self.MAC_PATTERN.match(device_identifier):
                device_data = await db.get(
                    DatabaseKeys.device_info_key(device_identifier)
                )
                if not device_data:
                    return ValidationResult(
                        is_valid=False,
                        errors=[
                            f"{field_name}: Device with MAC '{device_identifier}' not found"
                        ],
                    )
                result = ValidationResult()
                result.data = {
                    "mac_address": device_identifier,
                    "device_uuid": device_data.get("device_uuid"),
                }
                return result
            uuid_data = await db.get(
                DatabaseKeys.device_uuid_key(device_identifier.lower())
            )
            if not uuid_data:
                return ValidationResult(
                    is_valid=False,
                    errors=[
                        f"{field_name}: Device with UUID '{device_identifier}' not found"
                    ],
                )
            result = ValidationResult()
            result.data = {
                "mac_address": uuid_data.get("mac_address"),
                "device_uuid": device_identifier,
            }
            return result
        except Exception as e:
            get_module_logger(__name__).error(f"Device existence validation error: {e}")
            return ValidationResult(
                is_valid=False, errors=[f"{field_name}: Validation failed - {e}"]
            )


@dataclass(frozen=True)
class _MapDeviceFilters:
    zone: str | None
    device_type: str | None
    include_offline: bool

    def accepts(self, device: NetworkMapDevice) -> bool:
        return (
            (not self.zone or device.zone == self.zone)
            and (not self.device_type or device.device_type.value == self.device_type)
            and (self.include_offline or device.online)
        )


@dataclass(frozen=True)
class _MapFallbacks:
    positions: dict[str, dict[str, Any]]
    info_by_ip: dict[str, dict[str, Any]]
    locked_macs: frozenset[str]

    @classmethod
    def from_records(cls, records: list[Any]) -> "_MapFallbacks":
        positions = {}
        by_ip = {}
        locked = set()
        for record in records:
            if not isinstance(record, dict):
                continue
            mac = record.get("mac_address")
            if mac and record.get("position_locked"):
                locked.add(str(mac).lower())
            position = record.get("position")
            if mac and isinstance(position, dict):
                positions[str(mac).lower()] = position
            ip = record.get("ip_address")
            if ip and ip not in by_ip:
                by_ip[ip] = record
        return cls(positions, by_ip, frozenset(locked))

    def position(self, mac: str | None, default_x: int, default_y: int) -> Position:
        saved = self.positions.get((mac or "").lower())
        if saved and (
            (mac or "").lower() in self.locked_macs
            or saved.get("x", 0) != 0
            or saved.get("y", 0) != 0
        ):
            return Position(x=saved.get("x", 0), y=saved.get("y", 0))
        return Position(x=default_x, y=default_y)


_LayoutBox = tuple[float, float, float, float]


@dataclass
class _AutoLayoutPlacement:
    locked_macs: set[str]
    gap: float
    boxes: list[_LayoutBox] = dataclass_field(default_factory=list)
    positions: list[tuple[NetworkMapDevice, float, float]] = dataclass_field(
        default_factory=list
    )

    def can_move(self, device: NetworkMapDevice) -> bool:
        return (device.mac_address or "").lower() not in self.locked_macs

    def overlaps(self, box: _LayoutBox) -> bool:
        gap = self.gap
        return any(
            box[0] < other[2] + gap
            and other[0] < box[2] + gap
            and box[1] < other[3] + gap
            and other[1] < box[3] + gap
            for other in self.boxes
        )

    def apply_positions(self, half_x: float, half_y: float) -> None:
        if not self.positions:
            return
        shift_x = max(0.0, half_x - min(x for _, x, _ in self.positions))
        shift_y = max(0.0, half_y - min(y for _, _, y in self.positions))
        for device, x, y in self.positions:
            device.position = Position(x=x + shift_x, y=y + shift_y)


class NetworkMapService:

    def __init__(self):
        self.security_validator = NetworkSecurityValidator()
        self._bulk_update_lock = asyncio.Lock()
        self._device_update_lock = asyncio.Lock()
        self._rule_creation_lock = asyncio.Lock()

    _LAYOUT_CENTER = (1600.0, 1400.0)
    _LAYOUT_UPSTREAM_GAP = 200.0
    _LAYOUT_CELL_X = 110.0
    _LAYOUT_CELL_Y = 100.0
    _LAYOUT_CARD_HALF = (50.0, 50.0)
    _LAYOUT_RING = 210.0
    _LAYOUT_CLUSTER_GAP = 60.0
    _LAYOUT_ANGLES = (0.0, 180.0, 90.0, -40.0, 220.0, 40.0, 140.0)
    _LAYOUT_ZONE_ORDER = (
        "trusted",
        "iot",
        "guest",
        "isolation",
        "admin",
        "dmz",
        "infrastructure",
    )

    def _transform_device_info_to_network_map(
        self,
        raw_data: dict,
        custom: dict | None = None,
    ) -> dict:
        transformed = raw_data.copy()

        identity = build_identity(
            transformed.get("mac_address"),
            raw_data,
            custom,
            ip=transformed.get("ip_address"),
        )
        transformed["name"] = identity.name[:64]
        transformed["name_source"] = identity.name_source
        transformed["icon"] = identity.icon
        if identity.suggested_zone:
            transformed["suggested_zone"] = identity.suggested_zone
        if identity.tags:
            transformed["tags"] = identity.tags

        if "online" not in transformed and "is_online" in transformed:
            transformed["online"] = transformed["is_online"]
        elif "online" not in transformed:
            transformed["online"] = False

        if "zone" not in transformed:
            transformed["zone"] = "isolation"

        pos = transformed.get("position")
        if not transformed.get("position_locked") or not isinstance(pos, dict):
            transformed["position"] = {"x": 0, "y": 0}

        type_mapping = {
            "mobile": "mobile",
            "desktop": "desktop",
            "laptop": "laptop",
            "tablet": "tablet",
            "iot": "iot",
            "camera": "camera",
            "router": "router",
            "switch": "switch",
            "server": "server",
            "printer": "printer",
            "media": "iot",
            "hub": "iot",
            "sensor": "iot",
            "phone": "mobile",
            "smartphone": "mobile",
            "tv": "iot",
            "speaker": "iot",
            "console": "iot",
            "wearable": "iot",
            "nas": "server",
            "unknown": "unknown",
        }
        device_type = str(transformed.get("device_type", "unknown")).lower()
        transformed["device_type"] = type_mapping.get(device_type, "unknown")

        if not transformed.get("vendor"):
            transformed["vendor"] = raw_data.get("vendor")

        if "tags" not in transformed or not isinstance(transformed["tags"], list):
            transformed["tags"] = []

        return transformed

    @staticmethod
    def _correlate_pending_ip_change(transformed_list: list[dict]) -> set[int]:
        by_current_ip: dict[str, dict] = {}
        for t in transformed_list:
            cur_ip = t.get("ip_address")
            if cur_ip:
                by_current_ip.setdefault(cur_ip, t)
        folded: set[int] = set()
        for t in transformed_list:
            tip = t.get("target_ip")
            cur_ip = t.get("ip_address")
            if tip and tip != cur_ip:
                t["pending_ip_change"] = True
                twin = by_current_ip.get(tip)
                if twin is not None and twin is not t and id(twin) not in folded:
                    if twin.get("online") and not t.get("online"):
                        t["online"] = True
                    folded.add(id(twin))
        return folded

    @wrap_internal_error("Failed to get network map")
    async def get_network_map(
        self,
        zone_filter: str | None = None,
        device_type_filter: str | None = None,
        include_offline: bool = True,
        force_refresh: bool = False,
    ) -> NetworkMapResponse:
        unfiltered = (
            zone_filter is None and device_type_filter is None and include_offline
        )
        cache_key = (
            DEFAULT_NETWORK_MAP_CACHE_KEY
            if unfiltered
            else f"network_map:{zone_filter}:{device_type_filter}:{include_offline}"
        )
        if not force_refresh:
            cached_result = await db.get(cache_key)
            if cached_result:
                get_module_logger(__name__).debug("Returning cached network map")
                return NetworkMapResponse(**cached_result)

        devices = await self._get_filtered_devices(
            zone_filter, device_type_filter, include_offline
        )
        get_module_logger(__name__).debug(
            f"Network map: {len(devices)} devices after filtering (zone={zone_filter}, type={device_type_filter}, offline={include_offline})"
        )

        connections = await self._get_active_connection_rules()

        connections = await self._filter_connections_by_zone(connections, devices)

        topology = await self._get_network_topology(
            devices=devices if unfiltered else None
        )

        result = NetworkMapResponse(
            devices=devices, connections=connections, topology=topology
        )

        await self._cache_network_map_result(cache_key, result.model_dump())

        get_module_logger(__name__).info(
            f"Retrieved network map: {len(devices)} devices, {len(connections)} connections"
        )
        return result

    async def get_filtered_devices(
        self,
        zone_filter: str | None = None,
        device_type_filter: str | None = None,
        include_offline: bool = True,
    ) -> list[NetworkMapDevice]:
        cache_key = (
            f"network_map:devices:{zone_filter}:{device_type_filter}:{include_offline}"
        )
        cached = await db.get(cache_key)
        if cached and isinstance(cached, list):
            try:
                return [NetworkMapDevice(**d) for d in cached]
            except Exception:
                pass
        devices = await self._get_filtered_devices(
            zone_filter, device_type_filter, include_offline
        )
        await self._cache_network_map_result(
            cache_key, [d.model_dump(mode="json") for d in devices]
        )
        return devices

    async def invalidate_cache(self) -> None:
        await self._invalidate_network_map_cache()

    async def get_active_connection_rules(self) -> list[ConnectionRule]:
        return await self._get_active_connection_rules()

    async def get_connection_rules_for_verification(self) -> list[ConnectionRule]:
        return await self._get_active_connection_rules(
            strict=True, cleanup_expired=False
        )

    async def read_saved_active_rules(self) -> list[ConnectionRule]:
        cursor = 0
        seen: set[str] = set()
        cursors: set[int] = set()
        rules: list[ConnectionRule] = []
        now = datetime.now(UTC)
        while True:
            if cursor in cursors:
                raise ValueError("Connection rule scan repeated a cursor")
            cursors.add(cursor)
            cursor, keys = await db.scan_primary(
                cursor, match="connection_rule:*", count=1000
            )
            keys = list(set(keys) - seen)
            seen.update(keys)
            for offset in range(0, len(keys), 100):
                batch = keys[offset : offset + 100]
                for key, raw in zip(batch, await db.mget_primary(batch), strict=True):
                    if raw is None and await db.absence_confirmed_primary(key):
                        continue
                    rule = ConnectionRule.from_storage(raw)
                    if DatabaseKeys.connection_rule_key(rule.rule_id) != key:
                        raise ValueError(
                            "Connection rule identity does not match the key"
                        )
                    if rule.active and (
                        rule.expires_at is None or rule.expires_at > now
                    ):
                        rules.append(rule)
            if cursor == 0:
                return rules

    async def read_cached_overview(self) -> NetworkMapResponse | None:
        (cached,) = await db.mget_primary([DEFAULT_NETWORK_MAP_CACHE_KEY])
        if not isinstance(cached, dict):
            return None
        stamp = network_map_cached_at(cached)
        if (
            stamp is None
            or not 0
            <= (datetime.now(UTC) - stamp).total_seconds()
            < self._network_map_cache_ttl()
        ):
            return None
        return NetworkMapResponse.model_validate({**cached, "last_updated": stamp})

    async def get_network_topology_data(self) -> NetworkTopology:
        return await self._get_network_topology()

    @staticmethod
    async def _load_map_device_records() -> tuple[list[str], list[Any]]:
        device_keys = await db.smembers("index:device_info")
        if device_keys:
            device_keys = [
                dk.decode() if isinstance(dk, bytes) else dk for dk in device_keys
            ]
        else:
            device_keys = await db.keys("device_info:*")
            if device_keys:
                await db.sadd("index:device_info", *device_keys)

        pipe = db.pipeline()
        for key in device_keys:
            pipe.get(key)

        device_data_list = await pipe.execute()
        return list(device_keys), device_data_list

    @staticmethod
    async def _load_map_custom_records(
        device_data_list: list[Any],
    ) -> dict[str, dict[str, Any]]:
        custom_by_mac = {}
        custom_lookups: list[tuple[str, str]] = []
        for data in device_data_list:
            if isinstance(data, dict):
                cmac = data.get("mac_address")
                if cmac:
                    try:
                        custom_lookups.append((cmac, DatabaseKeys.device_key(cmac)))
                    except ValueError:
                        continue
        if custom_lookups:
            cpipe = db.pipeline()
            for _cmac, ckey in custom_lookups:
                cpipe.get(ckey)
            custom_data_list_raw = await cpipe.execute()
            for (cmac, _ckey), cdata in zip(
                custom_lookups, custom_data_list_raw, strict=False
            ):
                if cdata and isinstance(cdata, dict):
                    custom_by_mac[cmac] = cdata
        return custom_by_mac

    def _map_device_candidates(
        self,
        device_keys: list[str],
        device_data_list: list[Any],
        custom_by_mac: dict[str, dict[str, Any]],
    ) -> tuple[list[tuple[str, dict[str, Any], dict[str, Any]]], set[str]]:
        candidates: list[tuple[str, dict, dict]] = []
        isolation_macs: set[str] = set()
        for device_key, data in zip(device_keys, device_data_list, strict=False):
            if not data:
                continue

            try:
                mac_addr = data.get("mac_address") if isinstance(data, dict) else None
                transformed_data = self._transform_device_info_to_network_map(
                    data,
                    custom=custom_by_mac.get(mac_addr) if mac_addr else None,
                )

                if transformed_data.get("zone") == "isolation":
                    mac_clean = (
                        transformed_data.get("mac_address", "").replace(":", "").lower()
                    )
                    if mac_clean:
                        isolation_macs.add(mac_clean)

                candidates.append((device_key, data, transformed_data))

            except Exception as e:
                mac = (
                    data.get("mac_address", "unknown")
                    if isinstance(data, dict)
                    else "unknown"
                )
                get_module_logger(__name__).warning(
                    f"Error parsing device data for {mac}: {e} | raw_keys={list(data.keys()) if isinstance(data, dict) else type(data).__name__}"
                )
                continue
        return candidates, isolation_macs

    @staticmethod
    async def _map_assignment_zones(isolation_macs: set[str]) -> dict[str, str]:
        assignment_zone_by_mac: dict[str, str] = {}
        if isolation_macs:
            try:
                all_assignment_keys = await db.smembers("index:zone_assignment")
                if all_assignment_keys:
                    all_assignment_keys = [
                        ak.decode() if isinstance(ak, bytes) else ak
                        for ak in all_assignment_keys
                    ]
                else:
                    all_assignment_keys = await db.keys("zone_assignment:*")
                    if all_assignment_keys:
                        await db.sadd("index:zone_assignment", *all_assignment_keys)
                wanted: list[tuple[str, str]] = []
                for akey in all_assignment_keys:
                    suffix = akey.split("zone_assignment:", 1)[-1]
                    mac_part = suffix.split("_", 1)[0]
                    if mac_part in isolation_macs:
                        wanted.append((mac_part, akey))
                if wanted:
                    apipe = db.pipeline()
                    for _mac_part, akey in wanted:
                        apipe.get(akey)
                    assignments = await apipe.execute()
                    for (mac_part, _akey), assignment in zip(
                        wanted, assignments, strict=False
                    ):
                        if (
                            mac_part not in assignment_zone_by_mac
                            and assignment
                            and isinstance(assignment, dict)
                            and assignment.get("zone_id")
                        ):
                            assignment_zone_by_mac[mac_part] = assignment["zone_id"]
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"zone_assignment fallback batch failed: {e}"
                )
        return assignment_zone_by_mac

    async def _materialize_map_devices(
        self,
        candidates: list[tuple[str, dict[str, Any], dict[str, Any]]],
        device_data_list: list[Any],
        assignment_zone_by_mac: dict[str, str],
    ) -> tuple[list[NetworkMapDevice], set[str]]:
        folded = self._correlate_pending_ip_change([t for _key, _data, t in candidates])

        devices = []
        pending_writes: dict[str, dict] = {}
        locked_macs: set[str] = {
            str(d.get("mac_address", "")).lower()
            for d in device_data_list
            if isinstance(d, dict) and d.get("position_locked")
        }
        for device_key, data, transformed_data in candidates:
            if id(transformed_data) in folded:
                continue
            try:
                delta: dict = {}

                if transformed_data.pop("position_locked", None):
                    locked_macs.add(
                        str(transformed_data.get("mac_address", "")).lower()
                    )

                if transformed_data.get("zone") == "isolation":
                    mac_clean = (
                        transformed_data.get("mac_address", "").replace(":", "").lower()
                    )
                    fixed_zone = assignment_zone_by_mac.get(mac_clean)
                    if fixed_zone:
                        transformed_data["zone"] = fixed_zone
                        data["zone"] = fixed_zone
                        delta["zone"] = fixed_zone

                if delta and device_key:
                    pending_writes[device_key] = delta

                device = NetworkMapDevice(**transformed_data)

                devices.append(device)

            except Exception as e:
                mac = (
                    data.get("mac_address", "unknown")
                    if isinstance(data, dict)
                    else "unknown"
                )
                get_module_logger(__name__).warning(
                    f"Error parsing device data for {mac}: {e} | raw_keys={list(data.keys()) if isinstance(data, dict) else type(data).__name__}"
                )
                continue

        if pending_writes:
            try:
                await self._flush_write_behind(db, pending_writes)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"device_info write-back (position/zone heal) failed: {e}"
                )
        return devices, locked_macs

    @staticmethod
    async def _persist_map_infra_device(
        mac: str, ip: str | None, name: str, connected_to: str | None = None
    ) -> None:
        device_type = "router"
        zone = "infrastructure"
        try:
            info_key = DatabaseKeys.device_info_key(mac)
            existing = await db.get(info_key)
            now_iso = datetime.now(UTC).isoformat()
            if existing:
                unchanged = (
                    existing.get("ip_address") == ip
                    and existing.get("zone") == zone
                    and existing.get("device_type") == device_type
                    and existing.get("is_online") is True
                    and (
                        connected_to is None
                        or existing.get("connected_to") == connected_to
                    )
                )
                if unchanged and not _infra_persist_throttle.should_persist(
                    info_key, _infra_persist_interval()
                ):
                    return
                existing["is_online"] = True
                existing["last_seen"] = now_iso
                existing["ip_address"] = ip
                existing["zone"] = zone
                existing["device_type"] = device_type
                if connected_to is not None:
                    existing["connected_to"] = connected_to
                await db.set(info_key, existing)
            else:
                await db.set(
                    info_key,
                    {
                        "mac_address": mac,
                        "ip_address": ip,
                        "hostname": name,
                        "device_type": device_type,
                        "zone": zone,
                        "status": "connected",
                        "is_online": True,
                        "connection_type": "ethernet",
                        "first_seen": now_iso,
                        "last_seen": now_iso,
                        "connected_to": connected_to,
                    },
                )
        except Exception as persist_err:
            get_module_logger(__name__).debug(
                f"Could not persist infra device {mac}: {persist_err}"
            )

    @staticmethod
    def _connect_map_lan_devices(
        devices: list[NetworkMapDevice],
        gadnet_mac: str,
        upstream_mac: str | None,
        gateway_ip: str | None,
    ) -> None:
        infra_macs = {gadnet_mac.lower()}
        if upstream_mac:
            infra_macs.add(upstream_mac.lower())

        gw_ip = gateway_ip

        def same_ipv4_prefix(ip1: str | None, ip2: str | None) -> bool:
            if not ip1 or not ip2:
                return False
            if "." in ip1 and "." in ip2:
                return ip1.rsplit(".", 1)[0] == ip2.rsplit(".", 1)[0]
            return False

        for d in devices:
            if not d.connected_to and d.mac_address.lower() not in infra_macs:
                if upstream_mac and same_ipv4_prefix(d.ip_address, gw_ip):
                    d.connected_to = upstream_mac
                else:
                    d.connected_to = gadnet_mac

    @staticmethod
    def _map_gadnet_ip(detected: str | None) -> str | None:
        if detected:
            return detected
        try:
            from ...core.config import get_config

            return get_config().network.ROUTER_IP
        except Exception:
            return None

    async def _append_map_infrastructure(
        self, devices: list[NetworkMapDevice], stored: _MapFallbacks
    ) -> str | None:
        gadnet_mac: str | None = None
        try:
            from ...network.gateway_detector import gateway_detector, get_gadnet_mac

            gw_info = await gateway_detector.get_cached_gateway()
            existing_macs = {d.mac_address.lower() for d in devices if d.mac_address}

            gadnet_mac = await get_gadnet_mac()
            upstream_mac = gw_info.gateway_mac if gw_info else None

            if gw_info and upstream_mac:
                if upstream_mac.lower() in existing_macs:
                    for d in devices:
                        if d.mac_address.lower() == upstream_mac.lower():
                            d.device_type = DeviceType.ROUTER
                            d.zone = "infrastructure"
                            d.connected_to = None
                            if not d.name or d.name == "unknown":
                                d.name = "Upstream Gateway"
                            if d.position.x == 0 and d.position.y == 0:
                                d.position = stored.position(upstream_mac, 400, 10)
                            break
                else:
                    upstream_device = NetworkMapDevice(
                        mac_address=upstream_mac,
                        ip_address=gw_info.gateway_ip,
                        name="Upstream Gateway",
                        description="ISP/Upstream Router",
                        device_type=DeviceType.ROUTER,
                        zone="infrastructure",
                        online=True,
                        last_seen=datetime.now(UTC),
                        discovered_at=datetime.now(UTC),
                        discovery_method=DiscoveryMethod.MANUAL,
                        connected_to=None,
                        position=stored.position(upstream_mac, 400, 10),
                    )
                    devices.append(upstream_device)
                await self._persist_map_infra_device(
                    mac=upstream_mac,
                    ip=gw_info.gateway_ip,
                    name="Upstream Gateway",
                    connected_to=None,
                )

            gadnet_ip = self._map_gadnet_ip(gw_info.gadnet_lan_ip if gw_info else None)

            if gadnet_mac.lower() in existing_macs:
                for d in devices:
                    if d.mac_address.lower() == gadnet_mac.lower():
                        d.device_type = DeviceType.ROUTER
                        d.zone = "infrastructure"
                        d.connected_to = upstream_mac
                        if not d.name or d.name == "unknown":
                            d.name = "GADNET Router"
                        if d.position.x == 0 and d.position.y == 0:
                            d.position = stored.position(gadnet_mac, 400, 50)
                        break
            else:
                gadnet_device = NetworkMapDevice(
                    mac_address=gadnet_mac,
                    ip_address=gadnet_ip or "0.0.0.0",
                    name="GADNET Router",
                    description="Zero Trust Network Router",
                    device_type=DeviceType.ROUTER,
                    zone="infrastructure",
                    online=True,
                    last_seen=datetime.now(UTC),
                    discovered_at=datetime.now(UTC),
                    discovery_method=DiscoveryMethod.MANUAL,
                    connected_to=upstream_mac,
                    position=stored.position(gadnet_mac, 400, 50),
                )
                devices.append(gadnet_device)
            await self._persist_map_infra_device(
                mac=gadnet_mac,
                ip=gadnet_ip or "0.0.0.0",
                name="GADNET Router",
                connected_to=upstream_mac,
            )

            self._connect_map_lan_devices(
                devices,
                gadnet_mac,
                upstream_mac,
                gw_info.gateway_ip if gw_info else None,
            )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not add infrastructure devices to map: {e}"
            )
        return gadnet_mac

    @staticmethod
    async def _resolve_map_admin_identity(
        mac: str | None,
        ip: str | None,
        hostname: str,
        info_by_ip: dict[str, dict[str, Any]],
    ) -> tuple[str | None, str]:
        if not mac and ip:
            try:
                from ...network.utilities import get_mac_from_ip

                mac = await get_mac_from_ip(ip)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
        if not mac and ip:
            di_data = info_by_ip.get(ip)
            if di_data:
                mac = di_data.get("mac_address")
                if not hostname or hostname == "Admin Laptop":
                    hostname = di_data.get("hostname") or hostname
        return mac, hostname

    @staticmethod
    async def _persist_map_admin_device(
        mac: str, ip: str | None, hostname: str
    ) -> None:
        try:
            info_key = DatabaseKeys.device_info_key(mac)
            existing_info = await db.get(info_key)
            now_iso = datetime.now(UTC).isoformat()
            if existing_info:
                unchanged = (
                    existing_info.get("zone") == "admin"
                    and existing_info.get("is_online") is True
                    and (not ip or existing_info.get("ip_address") == ip)
                )
                if unchanged and not _infra_persist_throttle.should_persist(
                    info_key, _infra_persist_interval()
                ):
                    return
                existing_info["is_online"] = True
                existing_info["last_seen"] = now_iso
                existing_info["zone"] = "admin"
                if ip:
                    existing_info["ip_address"] = ip
                await db.set(info_key, existing_info)
            else:
                await db.set(
                    info_key,
                    {
                        "mac_address": mac,
                        "ip_address": ip,
                        "hostname": hostname,
                        "device_type": "laptop",
                        "zone": "admin",
                        "status": "connected",
                        "is_online": True,
                        "connection_type": "unknown",
                        "auth_method": "certificate",
                        "first_seen": now_iso,
                        "last_seen": now_iso,
                    },
                )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    @staticmethod
    async def _map_admin_bindings() -> AsyncIterator["CertificateIPBinding"]:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        cursor = 0
        while True:
            bindings, cursor = await cert_ip_binding_manager.get_all_bindings(
                limit=100, cursor=cursor
            )
            for binding in bindings:
                yield binding
            if not cursor:
                return

    @staticmethod
    async def _map_gadnet_mac_fallback() -> str:
        try:
            from ...network.gateway_detector import get_gadnet_mac

            return await get_gadnet_mac() or "00:00:00:00:00:01"
        except Exception:
            return "00:00:00:00:00:01"

    async def _promote_map_admin_device(
        self, device: NetworkMapDevice, gadnet_mac: str, hostname: str
    ) -> None:
        was_offline = not device.online
        device.zone = "admin"
        device.online = True
        device.connected_to = gadnet_mac
        if not device.name or device.name == "unknown":
            device.name = hostname
        if was_offline:
            await self._persist_map_admin_device(
                device.mac_address, device.ip_address, hostname
            )

    async def _append_map_admin_devices(
        self,
        devices: list[NetworkMapDevice],
        stored: _MapFallbacks,
        gadnet_mac: str | None,
        filters: _MapDeviceFilters,
    ) -> None:
        try:

            if not gadnet_mac:
                gadnet_mac = await self._map_gadnet_mac_fallback()

            now = datetime.now(UTC)

            existing_ips: dict[str, int] = {}
            for i, d in enumerate(devices):
                if d.ip_address:
                    existing_ips[d.ip_address] = i

            existing_macs_idx: dict[str, int] = {}
            for i, d in enumerate(devices):
                if d.mac_address:
                    existing_macs_idx.setdefault(d.mac_address.lower(), i)

            async for binding in self._map_admin_bindings():
                if getattr(binding, "expires_at", None) and binding.expires_at <= now:
                    continue
                mac = getattr(binding, "mac_address", None)
                ip = getattr(binding, "ip_address", None)
                hostname = (
                    getattr(binding, "hostname", None)
                    or getattr(binding, "device_name", None)
                    or "Admin Laptop"
                )

                if ip and ip in existing_ips:
                    idx = existing_ips[ip]
                    await self._promote_map_admin_device(
                        devices[idx], gadnet_mac, hostname
                    )
                    continue

                mac, hostname = await self._resolve_map_admin_identity(
                    mac, ip, hostname, stored.info_by_ip
                )
                if not mac:
                    get_module_logger(__name__).debug(
                        f"Skipping admin cert binding without MAC (IP: {ip})"
                    )
                    continue

                mac_idx = existing_macs_idx.get(mac.lower())
                if mac_idx is not None:
                    await self._promote_map_admin_device(
                        devices[mac_idx], gadnet_mac, hostname
                    )
                    if ip:
                        existing_ips.setdefault(ip, mac_idx)
                    continue

                try:
                    admin_device = NetworkMapDevice(
                        mac_address=mac,
                        ip_address=ip,
                        name=hostname,
                        device_type=DeviceType.LAPTOP,
                        zone="admin",
                        online=True,
                        last_seen=datetime.now(UTC),
                        discovered_at=datetime.now(UTC),
                        discovery_method=DiscoveryMethod.MANUAL,
                        connected_to=gadnet_mac,
                        position=stored.position(mac, 0, 0),
                    )
                    if not filters.accepts(admin_device):
                        continue
                    devices.append(admin_device)
                    if ip:
                        existing_ips[ip] = len(devices) - 1
                    existing_macs_idx.setdefault(mac.lower(), len(devices) - 1)
                    await self._persist_map_admin_device(mac, ip, hostname)
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"Could not add admin device {mac} to map: {e}"
                    )
        except ImportError:
            get_module_logger(__name__).debug(
                "Certificate IP binding manager not available for network map"
            )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not add admin devices to map: {e}"
            )

    @staticmethod
    async def _append_map_switches(
        devices: list[NetworkMapDevice], gadnet_mac: str | None
    ) -> None:
        from ..ports.bridge_fdb import learned_ports
        from ..ports.loop_guard import wired_members
        from ..ports.service import bridge_name
        from ..switch.inventory import switch_inventory

        switches = await switch_inventory()
        by_mac = {device.mac_address.lower(): device for device in devices}
        for switch in switches:
            mac = switch.mac.lower()
            online = switch.connected or switch.router_port is not None
            if device := by_mac.get(mac):
                if device.device_type == DeviceType.ROUTER:
                    continue
                device.device_type = DeviceType.SWITCH
                device.icon = "network"
                device.online = device.online or online
                continue
            devices.append(
                NetworkMapDevice(
                    mac_address=mac,
                    ip_address=switch.ip,
                    name=switch.name[:64],
                    zone="infrastructure",
                    device_type=DeviceType.SWITCH,
                    icon="network",
                    connected_to=gadnet_mac,
                    online=online,
                )
            )

        if not gadnet_mac or not any(switch.router_port for switch in switches):
            return
        bridge = bridge_name()
        fdb, wired_ports = await asyncio.gather(
            asyncio.to_thread(learned_ports, bridge),
            asyncio.to_thread(wired_members, bridge),
        )
        if not fdb:
            return
        switches_by_port: dict[str, set[str]] = {}
        for switch in switches:
            port = fdb.get(switch.mac.lower()) or switch.router_port
            if port and port in wired_ports:
                switches_by_port.setdefault(port, set()).add(switch.mac.lower())
        router = gadnet_mac.lower()
        for device in devices:
            if device.device_type in (DeviceType.ROUTER, DeviceType.SWITCH):
                continue
            if (device.connected_to or router).lower() != router:
                continue
            port = fdb.get(device.mac_address.lower())
            if port and len(parents := switches_by_port.get(port, set())) == 1:
                device.connected_to = next(iter(parents))
                device.connection_inferred = True

    async def _get_filtered_devices(
        self,
        zone_filter: str | None = None,
        device_type_filter: str | None = None,
        include_offline: bool = True,
    ) -> list[NetworkMapDevice]:
        try:
            device_keys, device_data_list = await self._load_map_device_records()
            custom = await self._load_map_custom_records(device_data_list)
            candidates, isolation_macs = self._map_device_candidates(
                device_keys, device_data_list, custom
            )
            assignments = await self._map_assignment_zones(isolation_macs)
            devices, locked_macs = await self._materialize_map_devices(
                candidates, device_data_list, assignments
            )
            devices = self._dedupe_devices_by_mac(devices)
            stored = _MapFallbacks.from_records(device_data_list)
            filters = _MapDeviceFilters(
                zone_filter, device_type_filter, include_offline
            )
            gadnet_mac = await self._append_map_infrastructure(devices, stored)
            await self._append_map_admin_devices(devices, stored, gadnet_mac, filters)
            await self._append_map_switches(devices, gadnet_mac)
            devices = self._dedupe_devices_by_mac(devices)
            self._mark_browser_only(devices)
            devices = [device for device in devices if filters.accepts(device)]
            return self._apply_auto_layout(devices, locked_macs)
        except Exception as error:
            get_module_logger(__name__).error(
                "Error getting filtered devices (%s)", type(error).__name__
            )
            raise

    @staticmethod
    def _dedupe_devices_by_mac(
        devices: list[NetworkMapDevice],
    ) -> list[NetworkMapDevice]:
        by_mac: dict[str, int] = {}
        out: list[NetworkMapDevice] = []
        for device in devices:
            mac = (device.mac_address or "").lower()
            if not mac:
                out.append(device)
                continue
            idx = by_mac.get(mac)
            if idx is None:
                by_mac[mac] = len(out)
                out.append(device)
                continue
            incumbent = out[idx]
            if NetworkMapService._positioned(device) and not (
                NetworkMapService._positioned(incumbent)
            ):
                out[idx] = device
        return out

    @staticmethod
    def _positioned(device: NetworkMapDevice) -> bool:
        pos = getattr(device, "position", None)
        return bool(pos and (pos.x != 0 or pos.y != 0))

    @staticmethod
    def _mark_browser_only(devices: list[NetworkMapDevice]) -> None:
        try:
            from ..browser.mode_manager import get_browser_only_manager

            manager = get_browser_only_manager()
        except Exception:  # noqa: BLE001
            return
        if manager is None:
            return
        flagged = {m.lower() for m in manager.enforced_macs()}
        for device in devices:
            device.browser_only = (device.mac_address or "").lower() in flagged

    def _apply_auto_layout(
        self, devices: list[NetworkMapDevice], locked_macs: set[str]
    ) -> list[NetworkMapDevice]:
        half_x, half_y = self._LAYOUT_CARD_HALF
        layout = _AutoLayoutPlacement(locked_macs, self._LAYOUT_CLUSTER_GAP)

        routers = [d for d in devices if d.device_type == DeviceType.ROUTER]
        upstream = next((d for d in routers if not d.connected_to), None)
        gadnet = None
        if upstream is not None:
            up_mac = (upstream.mac_address or "").lower()
            gadnet = next(
                (d for d in routers if (d.connected_to or "").lower() == up_mac),
                None,
            )
            if gadnet is None:
                gadnet, upstream = upstream, None

        cx, cy = self._LAYOUT_CENTER
        if gadnet is not None:
            if layout.can_move(gadnet):
                layout.positions.append((gadnet, cx, cy))
            else:
                cx, cy = gadnet.position.x, gadnet.position.y
        layout.boxes.append((cx - half_x, cy - half_y, cx + half_x, cy + half_y))
        if upstream is not None:
            if layout.can_move(upstream):
                ux, uy = cx, cy - self._LAYOUT_UPSTREAM_GAP
                layout.positions.append((upstream, ux, uy))
            else:
                ux, uy = upstream.position.x, upstream.position.y
            layout.boxes.append((ux - half_x, uy - half_y, ux + half_x, uy + half_y))

        hub = {id(device) for device in (gadnet, upstream) if device is not None}
        branch_nodes = (
            self._layout_switch_branches(devices, gadnet, hub, (cx, cy), layout)
            if gadnet is not None
            else set()
        )
        self._layout_zone_groups(devices, hub | branch_nodes, (cx, cy), layout)

        layout.apply_positions(half_x, half_y)
        return devices

    def _layout_switch_branches(
        self,
        devices: list[NetworkMapDevice],
        gadnet: NetworkMapDevice,
        hub: set[int],
        center: tuple[float, float],
        layout: _AutoLayoutPlacement,
    ) -> set[int]:
        cell_x, cell_y = self._LAYOUT_CELL_X, self._LAYOUT_CELL_Y
        half_x, half_y = self._LAYOUT_CARD_HALF
        gap = self._LAYOUT_CLUSTER_GAP
        cx, cy = center
        branch_nodes: set[int] = set()

        router_mac = gadnet.mac_address.lower()
        switches = sorted(
            (
                device
                for device in devices
                if device.device_type == DeviceType.SWITCH
                and (device.connected_to or "").lower() == router_mac
            ),
            key=lambda device: device.mac_address.lower(),
        )
        if not switches:
            return branch_nodes

        children = self._layout_clients_by_switch(devices, switches, layout)
        for device in devices:
            if id(device) not in hub and not layout.can_move(device):
                x, y = device.position.x, device.position.y
                layout.boxes.append((x - half_x, y - half_y, x + half_x, y + half_y))

        widths = [
            max(1, min(4, len(children[switch.mac_address.lower()]))) * cell_x
            for switch in switches
        ]
        total = sum(widths) + gap * (len(widths) - 1)
        left = max(0.0, cx - total / 2)
        for switch, width in zip(switches, widths, strict=True):
            clients = sorted(
                children[switch.mac_address.lower()],
                key=lambda device: device.mac_address.lower(),
            )
            columns = max(1, min(4, len(clients)))
            rows = math.ceil(len(clients) / columns)
            x = left + width / 2
            y = cy + 2 * cell_y
            left += width + gap
            switch_is_free = layout.can_move(switch)
            if not switch_is_free:
                if not clients:
                    continue
                x, y = switch.position.x, switch.position.y
            x = max(x, (columns - 1) * cell_x / 2 + half_x)
            first_y = y if switch_is_free else y + 2 * cell_y
            height = max(0, rows - 1) * cell_y
            if switch_is_free and clients:
                height += 2 * cell_y
            bounds = (
                x - width / 2,
                first_y - half_y,
                x + width / 2,
                first_y + height + half_y,
            )
            while layout.overlaps(bounds):
                first_y += cell_y
                bounds = (
                    bounds[0],
                    bounds[1] + cell_y,
                    bounds[2],
                    bounds[3] + cell_y,
                )
            layout.boxes.append(bounds)

            if switch_is_free:
                layout.positions.append((switch, x, first_y))
            branch_nodes.add(id(switch))
            client_y = first_y + 2 * cell_y if switch_is_free else first_y
            for i, client in enumerate(clients):
                row, column = divmod(i, columns)
                row_count = min(columns, len(clients) - row * columns)
                client_x = x + (column - (row_count - 1) / 2) * cell_x
                layout.positions.append((client, client_x, client_y + row * cell_y))
                branch_nodes.add(id(client))
        return branch_nodes

    @staticmethod
    def _layout_clients_by_switch(
        devices: list[NetworkMapDevice],
        switches: list[NetworkMapDevice],
        layout: _AutoLayoutPlacement,
    ) -> dict[str, list[NetworkMapDevice]]:
        children: dict[str, list[NetworkMapDevice]] = {
            switch.mac_address.lower(): [] for switch in switches
        }
        for device in devices:
            parent = (device.connected_to or "").lower()
            if (
                parent in children
                and device.device_type not in (DeviceType.ROUTER, DeviceType.SWITCH)
                and layout.can_move(device)
            ):
                children[parent].append(device)
        return children

    def _layout_zone_groups(
        self,
        devices: list[NetworkMapDevice],
        excluded: set[int],
        center: tuple[float, float],
        layout: _AutoLayoutPlacement,
    ) -> None:
        cell_x, cell_y = self._LAYOUT_CELL_X, self._LAYOUT_CELL_Y
        half_x, half_y = self._LAYOUT_CARD_HALF
        cx, cy = center

        groups: dict[str, list[NetworkMapDevice]] = {}
        for device in devices:
            if id(device) in excluded or not layout.can_move(device):
                continue
            groups.setdefault(str(device.zone or "isolation").lower(), []).append(
                device
            )
        order = [z for z in self._LAYOUT_ZONE_ORDER if z in groups] + sorted(
            z for z in groups if z not in self._LAYOUT_ZONE_ORDER
        )

        if len(order) <= len(self._LAYOUT_ANGLES):
            angles = list(self._LAYOUT_ANGLES[: len(order)])
        else:
            angles = [-90 + (i + 1) * 360 / (len(order) + 1) for i in range(len(order))]
        for zone, angle_deg in zip(order, angles, strict=True):
            members = sorted(
                groups[zone],
                key=lambda d: (
                    d.device_type.value,
                    hashlib.sha1(
                        (d.mac_address or d.name or "").lower().encode()
                    ).hexdigest(),
                ),
            )
            count = len(members)
            cols = math.ceil(math.sqrt(count))
            rows = math.ceil(count / cols)
            ext_x = (cols - 1) * cell_x / 2 + half_x
            ext_y = (rows - 1) * cell_y / 2 + half_y
            angle = math.radians(angle_deg)
            dir_x, dir_y = math.cos(angle), math.sin(angle)
            reach = min(
                ext_x / abs(dir_x) if abs(dir_x) > 1e-9 else math.inf,
                ext_y / abs(dir_y) if abs(dir_y) > 1e-9 else math.inf,
            )
            radius = self._LAYOUT_RING + half_x + reach
            for _attempt in range(200):
                bx, by = cx + dir_x * radius, cy + dir_y * radius
                box = (bx - ext_x, by - ext_y, bx + ext_x, by + ext_y)
                if not layout.overlaps(box):
                    break
                radius += 30
            layout.boxes.append(box)
            left = bx - (cols - 1) * cell_x / 2
            top = by - (rows - 1) * cell_y / 2
            for k, device in enumerate(members):
                layout.positions.append(
                    (device, left + (k % cols) * cell_x, top + (k // cols) * cell_y)
                )

    async def _get_active_connection_rules(
        self, *, strict: bool = False, cleanup_expired: bool = True
    ) -> list[ConnectionRule]:
        try:
            rule_keys = [key async for key in db.scan_iter(match="connection_rule:*")]
            if not rule_keys:
                return []

            pipe = db.pipeline()
            for key in rule_keys:
                pipe.get(key)
            rule_data_list = await pipe.execute()
            if strict and len(rule_keys) != len(rule_data_list):
                raise ValueError("Incomplete connection rule storage response")

            rules = []

            for key, rule_data in zip(rule_keys, rule_data_list):
                if not rule_data:
                    if strict:
                        raise ValueError("Connection rule record unavailable")
                    continue

                try:
                    rule = ConnectionRule.from_storage(rule_data)

                    if rule.expires_at and rule.expires_at <= datetime.now(UTC):
                        if cleanup_expired:
                            await self._cleanup_expired_rule(rule)
                        continue

                    if rule.active:
                        rules.append(rule)

                except Exception as e:
                    if strict:
                        raise
                    get_module_logger(__name__).warning(
                        f"Error processing connection rule {key}: {e}"
                    )
                    continue

            return rules

        except Exception as e:
            if strict:
                raise
            get_module_logger(__name__).error(
                f"Error getting connection rules: {e}", exc_info=True
            )
            return []

    async def _filter_connections_by_zone(
        self, connections: list[ConnectionRule], devices: list[NetworkMapDevice]
    ) -> list[ConnectionRule]:
        device_map = {d.mac_address: d for d in devices}

        blocked_macs: set[str] = set()
        try:
            async for key in db.scan_iter(match="device_block:*"):
                mac = (
                    key.split("device_block:", 1)[-1] if "device_block:" in key else ""
                )
                if mac:
                    blocked_macs.add(mac.upper())
        except Exception as e:
            get_module_logger(__name__).warning(
                f"device_block scan failed; showing connections without block filtering: {e}"
            )

        filtered = []
        for conn in connections:
            from_dev = device_map.get(conn.from_device)
            to_dev = device_map.get(conn.to_device)

            if not from_dev or not to_dev:
                continue

            from_mac = conn.from_device.upper()
            to_mac = conn.to_device.upper()
            if from_mac in blocked_macs or to_mac in blocked_macs:
                if conn.rule_type != ConnectionType.BLOCK_COMMUNICATION:
                    continue

            filtered.append(conn)

        return filtered

    async def deactivate_device_connections(self, mac_address: str) -> int:
        async with self._get_scope_lock():
            return await self._deactivate_device_connections_unlocked(mac_address)

    async def _deactivate_device_connections_unlocked(self, mac_address: str) -> int:
        mac_upper = mac_address.upper()

        rule_ids = await db.smembers(
            DatabaseKeys.connection_rule_by_device_key(mac_address)
        )
        if not rule_ids:
            return 0

        rule_keys = [f"connection_rule:{rid}" for rid in rule_ids]
        read_pipe = db.pipeline()
        for key in rule_keys:
            read_pipe.get(key)
        rule_data_list = await read_pipe.execute()

        deactivated = 0
        write_pipe = db.pipeline()
        for key, rule_data in zip(rule_keys, rule_data_list):
            if not rule_data:
                continue
            if (
                rule_data.get("from_device", "").upper() == mac_upper
                or rule_data.get("to_device", "").upper() == mac_upper
            ):
                rule_data["active"] = False
                write_pipe.set(key, rule_data)
                deactivated += 1

        if deactivated:
            await write_pipe.execute()

        return deactivated

    async def _get_network_topology(
        self, devices: list[NetworkMapDevice] | None = None
    ) -> NetworkTopology:
        try:
            cached_topology = await db.get("network_topology")
            if cached_topology:
                return NetworkTopology(**cached_topology)

            topology = await self._discover_network_topology(devices=devices)

            await db.set("network_topology", topology.model_dump(), expire=300)

            return topology

        except Exception as e:
            get_module_logger(__name__).error(f"Error getting network topology: {e}")
            return NetworkTopology()

    async def _discover_network_topology(
        self, devices: list[NetworkMapDevice] | None = None
    ) -> NetworkTopology:
        try:
            if devices is None:
                devices = await self._get_filtered_devices()

            routers = [
                d.mac_address for d in devices if d.device_type == DeviceType.ROUTER
            ]
            switches = [
                d.mac_address for d in devices if d.device_type == DeviceType.SWITCH
            ]

            connections = []
            for device in devices:
                if device.connected_to:
                    connections.append(
                        PhysicalConnection(
                            from_device=device.mac_address,
                            to_device=device.connected_to,
                            connection_type="ethernet",
                            inferred=device.connection_inferred,
                        )
                    )

            zones = {}

            device_zone_names = {str(d.zone) for d in devices}
            all_zone_names = device_zone_names | {
                "trusted",
                "guest",
                "iot",
                "isolation",
            }

            zone_configs_from_redis = {}
            try:
                zone_keys = await db.smembers("index:network_zone")
                if not zone_keys:
                    zone_keys = await db.keys("network_zone:*")
                else:
                    zone_keys = list(
                        {
                            k.decode("utf-8") if isinstance(k, bytes) else k
                            for k in zone_keys
                        }
                    )
                for key in zone_keys:
                    zone_data = await db.get(key)
                    if zone_data and isinstance(zone_data, dict):
                        zid = zone_data.get("zone_id", "")
                        if zid:
                            zone_configs_from_redis[zid] = zone_data
                            all_zone_names.add(zid)
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to load zone configs from Redis: {e}"
                )

            for zone_name in all_zone_names:
                zone_devices = [d for d in devices if str(d.zone) == zone_name]
                redis_cfg = zone_configs_from_redis.get(zone_name, {})

                zones[zone_name] = ZoneInfo(
                    name=redis_cfg.get("zone_name", zone_name.title()),
                    subnet=redis_cfg.get("subnet", "unknown"),
                    device_count=len(zone_devices),
                    interface=redis_cfg.get("interface_name", f"br-{zone_name}"),
                    description=redis_cfg.get(
                        "description", f"{zone_name.title()} network zone"
                    ),
                )

            topology = NetworkTopology(
                root_devices=routers,
                switches=switches,
                connections=connections,
                zones=zones,
                discovery_methods=[DiscoveryMethod.DHCP, DiscoveryMethod.ARP],
                confidence=0.8,
            )

            return topology

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error discovering network topology: {e}"
            )
            return NetworkTopology()

    @staticmethod
    async def _validate_device_tags(tags: list[str]) -> None:
        if not tags:
            return
        try:
            from ...infrastructure.configuration.config_store import (
                get_config_store,
            )

            allowed = {
                str(entry.get("value"))
                for entry in await get_config_store().get_device_tags()
                if isinstance(entry, dict) and entry.get("value")
            }
        except Exception as exc:  # pragma: no cover
            get_module_logger(__name__).warning(
                "device tag catalogue unavailable, skipping validation: %s", exc
            )
            return
        unknown = [t for t in tags if t not in allowed]
        if unknown:
            raise HTTPValidationError(
                detail=_("Unknown device tags: %(tags)s")
                % {"tags": ", ".join(sorted(unknown))},
            )

    @wrap_internal_error("Failed to update device")
    async def update_device(
        self,
        mac_address: str,
        update_data: DeviceUpdateRequest,
        admin_user: str,
        admin_ip: str | None = None,
    ) -> NetworkMapDevice:
        device_key = DatabaseKeys.device_info_key(mac_address)
        device_data = await db.get(device_key)

        if not device_data or not isinstance(device_data, dict):
            raise HTTPNotFoundError(detail=_("Device not found"))
        previous_device_data = dict(device_data)

        update_dict = update_data.model_dump(exclude_unset=True, mode="json")
        audit_dict = dict(update_dict)

        custom_updates = {}
        new_tags = update_dict.pop("tags", None)
        if new_tags is not None:
            await self._validate_device_tags(new_tags)
            custom_updates.update(
                {
                    "tags": new_tags,
                    "tags_updated_at": datetime.now(UTC).isoformat(),
                    "tags_updated_by": admin_user,
                },
            )

        name_value = update_dict.pop("name", None)
        new_name = name_value.strip() if isinstance(name_value, str) else ""
        if new_name:
            custom_updates.update(
                {
                    "name": new_name,
                    "name_updated_at": datetime.now(UTC).isoformat(),
                    "name_updated_by": admin_user,
                },
            )

        custom_key = DatabaseKeys.device_key(mac_address)
        if custom_updates:
            custom_updates["mac_address"] = mac_address
            await db.update_fields_atomic(
                custom_key,
                custom_updates,
                default_data={"mac_address": mac_address},
            )
        if new_name:
            device_data.pop("name", None)
            try:
                from ...devices import device_manager

                device_manager.invalidate_devices_cache()
            except Exception as cache_exc:  # pragma: no cover
                get_module_logger(__name__).debug(
                    "devices cache invalidation skipped: %s", cache_exc
                )

        if "device_type" in update_dict:
            manual = update_dict["device_type"] not in (None, "unknown")
            update_dict["device_type_manual"] = manual
            if manual:
                update_dict["device_type_set_by"] = admin_user

        device_data.update(update_dict)
        device_data["last_modified"] = datetime.now(UTC).isoformat()
        await db.set(device_key, device_data)

        custom_record = await db.get(custom_key)
        device = NetworkMapDevice(
            **self._transform_device_info_to_network_map(
                device_data,
                custom=custom_record if isinstance(custom_record, dict) else None,
            )
        )

        await self._log_device_update(
            mac_address,
            audit_dict,
            admin_user,
            admin_ip=admin_ip,
            previous=previous_device_data,
        )

        await self._invalidate_network_map_cache()

        get_module_logger(__name__).info(
            f"Device {mac_address} updated by {admin_user}"
        )
        return device

    @wrap_internal_error("Failed to update position")
    async def update_device_position(
        self, mac_address: str, position: Position, admin_user: str
    ) -> bool:
        device_key = DatabaseKeys.device_info_key(mac_address)
        device_data = await db.get(device_key)

        if not device_data:
            raise HTTPNotFoundError(detail=_("Device not found"))

        device_data["position"] = position.model_dump()
        device_data["position_locked"] = True
        device_data["last_modified"] = datetime.now(UTC).isoformat()

        await db.set(device_key, device_data)

        await self._invalidate_network_map_cache()

        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.enqueue_security_event(
                event_type="device_position_updated",
                username=admin_user,
                details={
                    "mac_address": mac_address,
                    "position": position.model_dump(),
                },
                severity="low",
            )
        except Exception as audit_err:
            _audit_silent_logger.warning(
                "device_position_updated audit emission failed: %s", audit_err
            )

        get_module_logger(__name__).debug(
            f"Device {mac_address} position updated to {position.model_dump()}"
        )
        return True

    @staticmethod
    async def _flush_write_behind(database, pending: dict[str, dict]) -> int:
        keys = list(pending)
        fresh_list = await database.mget(keys) if keys else []

        pipe = database.pipeline()
        written = 0
        for key, fresh in zip(keys, fresh_list, strict=False):
            if not isinstance(fresh, dict):
                continue
            delta = dict(pending[key])
            if fresh.get("position_locked"):
                delta.pop("position", None)
            elif "position" in delta and fresh.get("position") not in (None, {}):
                existing = fresh.get("position")
                if isinstance(existing, dict) and (
                    existing.get("x", 0) != 0 or existing.get("y", 0) != 0
                ):
                    delta.pop("position", None)
            if not delta:
                continue
            fresh.update(delta)
            pipe.set(key, fresh)
            pipe.sadd("index:device_info", key)
            written += 1

        if written:
            await pipe.execute()
        return written

    @wrap_internal_error("Bulk update failed")
    async def bulk_update_positions(
        self, updates: list[DevicePositionUpdate], admin_user: str
    ) -> BulkUpdateResult:
        async with self._bulk_update_lock:
            updated_devices = []
            failed_updates: dict[str, str] = {}

            device_keys = [DatabaseKeys.device_info_key(u.mac_address) for u in updates]
            device_data_list = await db.mget(device_keys) if device_keys else []

            pipe = db.pipeline()

            for update, device_key, device_data in zip(
                updates, device_keys, device_data_list, strict=True
            ):
                try:
                    if not device_data:
                        failed_updates[update.mac_address] = "Device not found"
                        continue

                    device_data["position"] = update.position.model_dump()
                    device_data["position_locked"] = True
                    device_data["last_modified"] = datetime.now(UTC).isoformat()

                    pipe.set(device_key, device_data)
                    updated_devices.append(update.mac_address)

                except Exception as e:
                    failed_updates[update.mac_address] = str(e)

            await pipe.execute()

            await self._invalidate_network_map_cache()

            result = BulkUpdateResult(
                updated_count=len(updated_devices),
                updated_devices=updated_devices,
                failed_updates=failed_updates,
            )

            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="device_positions_bulk_updated",
                    username=admin_user,
                    details={
                        "count": len(updates),
                        "succeeded": result.updated_count,
                        "failed": len(failed_updates),
                    },
                    severity="low",
                )
            except Exception as audit_err:
                _audit_silent_logger.warning(
                    "device_positions_bulk_updated audit emission failed: %s",
                    audit_err,
                )

            get_module_logger(__name__).info(
                f"Bulk position update: {result.updated_count} successful, {len(failed_updates)} failed"
            )
            return result

    async def reset_positions(self, admin_user: str) -> BulkUpdateResult:
        async with self._bulk_update_lock:
            device_keys = await db.smembers("index:device_info")
            device_keys = [
                k.decode() if isinstance(k, bytes) else k for k in device_keys or []
            ] or await db.keys("device_info:*")
            records = await db.mget(device_keys) if device_keys else []
            pipe = db.pipeline()
            reset: list[str] = []
            for key, record in zip(device_keys, records, strict=False):
                if not isinstance(record, dict) or not record.get("position_locked"):
                    continue
                record.pop("position_locked", None)
                record.pop("position", None)
                record["last_modified"] = datetime.now(UTC).isoformat()
                pipe.set(key, record)
                reset.append(str(record.get("mac_address", key)))
            if reset:
                await pipe.execute()
            await self._invalidate_network_map_cache()
            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="device_positions_reset",
                    username=admin_user,
                    details={"count": len(reset)},
                    severity="low",
                )
            except Exception as audit_err:
                _audit_silent_logger.warning(
                    "device_positions_reset audit emission failed: %s", audit_err
                )
            return BulkUpdateResult(updated_count=len(reset), updated_devices=reset)

    async def create_connection_rule(
        self, rule_request: ConnectionRuleRequest, admin_user: str
    ) -> ConnectionRule:
        async with self._rule_creation_lock:
            try:
                rule_id = f"conn_{int(datetime.now(UTC).timestamp())}_{uuid4().hex[:8]}_{admin_user}"

                rule = await self._build_connection_rule(
                    rule_id, rule_request, admin_user
                )

                validation = await self.security_validator.validate_connection_rule(
                    rule
                )
                if not validation.is_valid:
                    raise HTTPValidationError(
                        detail=f"Security validation failed: {'; '.join(validation.errors) if validation.errors else 'Unknown error'}",
                    )

                async with self._get_scope_lock():
                    firewall_rules = await self._apply_connection_firewall_rules(rule)
                    rule.firewall_rule_ids = firewall_rules

                    rule_key = f"connection_rule:{rule_id}"
                    await db.set(rule_key, rule.model_dump())
                    await self._sync_scope_ip_index(rule_id, (), self._scope_ips(rule))

                    for mac in (rule.from_device, rule.to_device):
                        if mac:
                            try:
                                await db.sadd(
                                    DatabaseKeys.connection_rule_by_device_key(mac),
                                    rule_id,
                                )
                            except Exception as idx_err:
                                get_module_logger(__name__).warning(
                                    "rule_by_device index sadd failed for %s: %s",
                                    mac,
                                    idx_err,
                                )

                await self._log_rule_creation(rule, admin_user)

                await self._invalidate_network_map_cache()

                get_module_logger(__name__).info(
                    f"Connection rule {rule_id} created by {admin_user}"
                )
                if validation.warnings:
                    get_module_logger(__name__).warning(
                        f"Rule {rule_id} created with warnings: {validation.warnings}"
                    )

                return rule

            except HTTPException:
                raise
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Error creating connection rule: {e}"
                )
                raise HTTPInternalError(
                    detail=_("Failed to create connection rule"),
                ) from e

    @staticmethod
    async def _build_connection_rule(
        rule_id: str, rule_request: ConnectionRuleRequest, admin_user: str
    ) -> ConnectionRule:
        from_mac = rule_request.from_device
        from_uuid = rule_request.from_device_uuid
        to_mac = rule_request.to_device
        to_uuid = rule_request.to_device_uuid

        if from_uuid and not from_mac:
            uuid_data = await db.get(DatabaseKeys.device_uuid_key(from_uuid.lower()))
            if uuid_data and uuid_data.get("mac_address"):
                from_mac = uuid_data["mac_address"]
            else:
                raise HTTPValidationError(
                    detail=_(
                        "Cannot resolve from_device_uuid '%(from_uuid)s' to MAC address"
                    )
                    % {"from_uuid": from_uuid},
                )

        if to_uuid and not to_mac:
            uuid_data = await db.get(DatabaseKeys.device_uuid_key(to_uuid.lower()))
            if uuid_data and uuid_data.get("mac_address"):
                to_mac = uuid_data["mac_address"]
            else:
                raise HTTPValidationError(
                    detail=_(
                        "Cannot resolve to_device_uuid '%(to_uuid)s' to MAC address"
                    )
                    % {"to_uuid": to_uuid},
                )

        if from_mac and not from_uuid:
            device_data = await db.get(DatabaseKeys.device_info_key(from_mac))
            if device_data:
                from_uuid = device_data.get("device_uuid")

        if to_mac and not to_uuid:
            device_data = await db.get(DatabaseKeys.device_info_key(to_mac))
            if device_data:
                to_uuid = device_data.get("device_uuid")

        expires_at = None
        if rule_request.temporary and rule_request.duration_hours:
            expires_at = datetime.now(UTC) + timedelta(
                hours=rule_request.duration_hours
            )

        return ConnectionRule(
            rule_id=rule_id,
            from_device=from_mac,
            to_device=to_mac,
            from_device_uuid=from_uuid,
            to_device_uuid=to_uuid,
            rule_type=rule_request.rule_type,
            ports=rule_request.ports,
            all_traffic=rule_request.all_traffic,
            protocols=rule_request.protocols,
            direction=rule_request.direction,
            temporary=rule_request.temporary,
            expires_at=expires_at,
            user_specific=rule_request.user_specific,
            created_by=admin_user,
        )

    async def _apply_connection_firewall_rules(
        self,
        rule: ConnectionRule,
        *,
        addresses: Mapping[str, Sequence[str]] | None = None,
    ) -> list[str]:
        firewall_rule_ids: list[str] = []
        try:
            from ..firewall import firewall_manager

            if not firewall_manager.enabled:
                get_module_logger(__name__).info(
                    "Firewall disabled, storing rule %s unenforced", rule.rule_id
                )
                rule.enforced = False
                return []

            if addresses is None:
                addresses = await self._resolve_rule_addresses(rule)

            peer_bridges = await self._resolve_peer_bridges(rule)
            for fw_rule in self.plan_connection_firewall_rules(
                rule, addresses, peer_bridges=peer_bridges, browser_exceptions=True
            ):
                if not await self._persist_firewall_rule(fw_rule, firewall_manager):
                    raise RuntimeError(f"iptables refused rule {fw_rule.rule_id}")
                firewall_rule_ids.append(fw_rule.rule_id)

            self._record_scope(rule, addresses)
            if rule.unresolved_peers:
                get_module_logger(__name__).warning(
                    f"NM-A-08: connection {rule.rule_id} has no address for "
                    f"{', '.join(rule.unresolved_peers)}; the direction towards "
                    f"it installs nothing until the device holds a lease"
                )
            get_module_logger(__name__).info(
                f"Created {len(firewall_rule_ids)} firewall rules for connection {rule.rule_id}"
            )
            return firewall_rule_ids

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error applying firewall rules for connection: {e}"
            )
            await self._rollback_firewall_rules(firewall_rule_ids)
            raise HTTPServiceUnavailableError(
                detail=_("Could not apply the firewall rules for this connection"),
            ) from e

    @staticmethod
    def _connection_halves(rule: ConnectionRule, action) -> list[tuple[str, str, str]]:
        from ..firewall import FirewallAction

        deny = action not in {FirewallAction.ACCEPT, FirewallAction.LOG}
        froms = [rule.from_device] + (list(rule.from_aliases) if deny else [])
        tos = [rule.to_device] + (list(rule.to_aliases) if deny else [])
        halves: list[tuple[str, str, str]] = []
        if rule.direction in (TrafficDirection.BIDIRECTIONAL, TrafficDirection.FROM_TO):
            halves.extend((src, dst, "from_to") for src in froms for dst in tos)
        if rule.direction in (TrafficDirection.BIDIRECTIONAL, TrafficDirection.TO_FROM):
            halves.extend((src, dst, "to_from") for src in tos for dst in froms)
        return halves

    def plan_connection_firewall_rules(
        self,
        rule: ConnectionRule,
        addresses: Mapping[str, Sequence[str]],
        *,
        warn: bool = True,
        ipv6_failsafe: bool | None = None,
        peer_bridges: Mapping[str, Sequence[str]] | None = None,
        browser_exceptions: bool = False,
    ) -> list:
        from ..connection_rule_scope import ipv6_scoping_enabled, peer_addresses
        from ..firewall import FirewallAction, FirewallChain, FirewallRule

        action = _action_for_connection_type(rule.rule_type, warn=warn)
        if ipv6_failsafe is None:
            ipv6_failsafe = ipv6_scoping_enabled()
        add_failsafe = ipv6_failsafe and action == FirewallAction.DROP

        ports_to_iterate: list[int | None]
        if not rule.ports or rule.ports == [0]:
            ports_to_iterate = [None]
        else:
            ports_to_iterate = list(rule.ports)

        halves = self._connection_halves(rule, action)
        planned: list = []
        for protocol in rule.protocols:
            protocol_name = protocol.value.lower()
            protocol_ports = (
                ports_to_iterate if protocol in {Protocol.TCP, Protocol.UDP} else [None]
            )
            for port in protocol_ports:
                port_label = "all" if port is None else str(port)
                dest_port_value = None if port is None else str(port)
                for source_mac, other_mac, direction_label in halves:
                    targets: list[tuple[str | None, str | None]] = [
                        (ip, None) for ip in peer_addresses(addresses, other_mac)
                    ]
                    if add_failsafe:
                        bridges = self._failsafe_bridges(other_mac, peer_bridges)
                        bridge_targets: list[str | None] = (
                            list(bridges) if bridges else [None]
                        )
                        targets.extend((None, b) for b in bridge_targets)
                    for dest_ip, bridge in targets:
                        planned.append(
                            self._build_directional_firewall_rule(
                                rule=rule,
                                action=action,
                                source_mac=source_mac,
                                other_mac=other_mac,
                                protocol_name=protocol_name,
                                dest_port_value=dest_port_value,
                                port_label=port_label,
                                direction_label=direction_label,
                                firewall_rule_cls=FirewallRule,
                                firewall_chain=FirewallChain.FORWARD,
                                dest_ip=dest_ip,
                                interface_out=bridge,
                            )
                        )
        unique: dict[str, Any] = {}
        for fw_rule in planned:
            unique.setdefault(fw_rule.rule_id, fw_rule)
        rules = list(unique.values())
        if browser_exceptions and action == FirewallAction.ACCEPT:
            rules.extend(self._browser_exception_rules(rule, rules, addresses))
        return rules

    @staticmethod
    def _browser_exception_rules(
        rule: ConnectionRule, grants: list, addresses: Mapping[str, Sequence[str]]
    ) -> list:
        from ..connection_rule_scope import (
            address_family,
            address_slug,
            canonical_mac,
            peer_addresses,
        )

        peers = {
            canonical_mac(rule.from_device): rule.to_device,
            canonical_mac(rule.to_device): rule.from_device,
        }
        exceptions = []
        for grant in grants:
            for source_ip in peer_addresses(addresses, grant.source_mac):
                if address_family(source_ip) != grant.family:
                    continue
                suffix = address_slug(source_ip)
                exceptions.extend(
                    (
                        grant.model_copy(
                            update={
                                "rule_id": f"{grant.rule_id}_browser_o_{suffix}",
                                "source_ip": source_ip,
                                "browser_exception": "original",
                            }
                        ),
                        grant.model_copy(
                            update={
                                "rule_id": f"{grant.rule_id}_browser_r_{suffix}",
                                "source_mac": peers[canonical_mac(grant.source_mac)],
                                "source_ip": grant.dest_ip,
                                "dest_ip": source_ip,
                                "source_port": grant.dest_port,
                                "dest_port": None,
                                "browser_exception": "reply",
                            }
                        ),
                    )
                )
        return exceptions

    def unresolved_connection_peers(
        self, rule: ConnectionRule, addresses: Mapping[str, Sequence[str]]
    ) -> list[str]:
        from ..connection_rule_scope import canonical_mac, peer_addresses

        action = _action_for_connection_type(rule.rule_type, warn=False)
        missing: list[str] = []
        for _source, other_mac, _label in self._connection_halves(rule, action):
            mac = canonical_mac(other_mac)
            if not peer_addresses(addresses, other_mac) and mac not in missing:
                missing.append(mac)
        return missing

    @staticmethod
    def _rule_scope_view(
        rule: ConnectionRule, addresses: Mapping[str, Sequence[str]]
    ) -> dict[str, list[str]]:
        from ..connection_rule_scope import canonical_mac, peer_addresses

        return {
            canonical_mac(mac): peer_addresses(addresses, mac)
            for mac in (rule.from_device, rule.to_device)
        }

    def _record_scope(
        self, rule: ConnectionRule, addresses: Mapping[str, Sequence[str]]
    ) -> None:
        rule.scoped = True
        rule.scoped_addresses = self._rule_scope_view(rule, addresses)
        rule.unresolved_peers = self.unresolved_connection_peers(rule, addresses)

    @staticmethod
    def _lan_bridges() -> list[str]:
        from ..firewall import firewall_manager

        bridges: list[str] = []
        try:
            for zone in firewall_manager.zones.values():
                iface = getattr(zone, "interface", None)
                if iface and iface not in bridges:
                    bridges.append(str(iface))
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(f"netmap: LAN bridges unknown: {exc}")
        return bridges

    @classmethod
    def _failsafe_bridges(
        cls, other_mac: str, peer_bridges: Mapping[str, Sequence[str]] | None
    ) -> list[str]:
        from ..connection_rule_scope import canonical_mac

        known = (peer_bridges or {}).get(canonical_mac(other_mac))
        return list(known) if known else cls._lan_bridges()

    @staticmethod
    async def _resolve_peer_bridges(rule: ConnectionRule) -> dict[str, list[str]]:
        from ...core.database import db
        from ...core.database_keys import DatabaseKeys
        from ..connection_rule_scope import canonical_mac
        from ..firewall import firewall_manager

        out: dict[str, list[str]] = {}
        for mac in (rule.from_device, rule.to_device):
            key = canonical_mac(mac)
            try:
                info = await db.get(DatabaseKeys.device_info_key(key))
                zone_id = info.get("zone") if isinstance(info, dict) else None
                zone = firewall_manager.zones.get(zone_id) if zone_id else None
                if zone is not None and getattr(zone, "interface", None):
                    out[key] = [str(zone.interface)]
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).debug(
                    f"netmap: bridge of {key} unknown: {exc}"
                )
        return out

    @staticmethod
    async def _resolve_rule_addresses(
        rule: ConnectionRule, *, extra_pins: list | None = None
    ) -> dict[str, list[str]]:
        from ..connection_rule_scope import resolve_peer_addresses

        return await resolve_peer_addresses(
            (rule.from_device, rule.to_device, *rule.from_aliases, *rule.to_aliases),
            extra_pins=extra_pins,
        )

    def _build_directional_firewall_rule(
        self,
        rule: "ConnectionRule",
        action,
        source_mac: str,
        other_mac: str,
        protocol_name: str,
        dest_port_value: str | None,
        port_label: str,
        direction_label: str,
        firewall_rule_cls,
        firewall_chain,
        *,
        dest_ip: str | None,
        interface_out: str | None = None,
    ):
        from ..connection_rule_scope import address_family, address_slug

        if dest_ip is None:
            slug = f"v6-lan-{interface_out}" if interface_out else "v6-any"
            family = "ipv6"
        else:
            slug, family = address_slug(dest_ip), address_family(dest_ip)
        mac12 = source_mac.replace(":", "").replace("-", "").lower()
        fw_rule_id = (
            f"netmap_{rule.rule_id}_{protocol_name}_{port_label}_{mac12}"
            f"_{direction_label}_{slug}"
        )
        comment_to_from = (
            f"Netmap {rule.rule_id} {source_mac} to {other_mac} "
            f"{port_label}-{protocol_name}"
        )
        return firewall_rule_cls(
            rule_id=fw_rule_id,
            chain=firewall_chain,
            action=action,
            source_mac=source_mac,
            dest_ip=dest_ip,
            interface_out=interface_out if dest_ip is None else None,
            protocol=protocol_name,
            dest_port=dest_port_value,
            comment=comment_to_from,
            created_by=rule.created_by,
            priority=int(getattr(rule, "priority", 800) or 800),
            created_at=datetime.now(UTC),
            family=family,
        )

    def _get_scope_lock(self) -> asyncio.Lock:
        lock = getattr(self, "_scope_lock", None)
        if lock is None:
            lock = asyncio.Lock()
            self._scope_lock = lock
        return lock

    @staticmethod
    async def _sync_scope_ip_index(
        rule_id: str, before: Iterable[str], after: Iterable[str]
    ) -> None:
        old, new = set(before), set(after)
        for ip in old - new:
            try:
                await db.srem(DatabaseKeys.connection_rule_by_scope_ip_key(ip), rule_id)
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).debug(f"scope-ip srem {ip}: {exc}")
        for ip in new - old:
            try:
                await db.sadd(DatabaseKeys.connection_rule_by_scope_ip_key(ip), rule_id)
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).debug(f"scope-ip sadd {ip}: {exc}")

    @staticmethod
    def _scope_ips(rule: ConnectionRule) -> set[str]:
        return {ip for addrs in rule.scoped_addresses.values() for ip in addrs}

    _SCOPE_FIELDS = (
        "firewall_rule_ids",
        "pending_flow_cut",
        "enforced",
        "scoped",
        "scoped_addresses",
        "unresolved_peers",
    )

    async def resync_connection_rule_scope(
        self,
        rule_id: str,
        *,
        addresses: Mapping[str, Sequence[str]] | None = None,
        extra_pins: list | None = None,
        reason: str = "reconcile",
    ) -> bool:
        log = get_module_logger(__name__)
        async with self._get_scope_lock():
            rule_key = f"connection_rule:{rule_id}"
            data = await db.get(rule_key)
            if not data:
                return True
            try:
                rule = ConnectionRule(**data)
            except Exception as exc:
                log.warning(f"NM-A-08: cannot re-scope {rule_id}: {exc}")
                return False
            if not rule.active:
                return True

            from ..firewall import firewall_manager

            if not firewall_manager.enabled:
                return True

            if addresses is None:
                addresses = await self._resolve_rule_addresses(
                    rule, extra_pins=extra_pins
                )
            desired = self.plan_connection_firewall_rules(
                rule,
                addresses,
                warn=False,
                peer_bridges=await self._resolve_peer_bridges(rule),
                browser_exceptions=True,
            )
            desired_ids = [fw.rule_id for fw in desired]
            current = list(rule.firewall_rule_ids)
            current_ids = set(current)
            desired_id_set = set(desired_ids)
            before_ips = self._scope_ips(rule)
            before_addresses = {
                mac: list(ips) for mac, ips in rule.scoped_addresses.items()
            }
            before_unresolved = list(rule.unresolved_peers)
            was_scoped = rule.scoped

            added: list[str] = []
            for fw_rule in desired:
                if fw_rule.rule_id in current_ids:
                    continue
                if not await self._persist_firewall_rule(fw_rule, firewall_manager):
                    log.error(
                        f"NM-A-08: re-scope of {rule_id} ({reason}) failed installing "
                        f"{fw_rule.rule_id}; previous lines left in place"
                    )
                    await self._rollback_firewall_rules(added)
                    return False
                added.append(fw_rule.rule_id)

            stale_kept: list[str] = []
            removed: list[str] = []
            for old_id in current:
                if old_id in desired_id_set:
                    continue
                if await firewall_manager.remove_rule_by_id(old_id):
                    removed.append(old_id)
                else:
                    stale_kept.append(old_id)

            needs_cut = bool(removed) or rule.pending_flow_cut
            if needs_cut and firewall_manager.enabled:
                from ..connection_rule_flows import cut_connection_flows

                latest = await db.get(rule_key)
                pending = dict(latest if isinstance(latest, dict) else data)
                pending["firewall_rule_ids"] = desired_ids + stale_kept
                pending["pending_flow_cut"] = True
                pending["enforced"] = False
                await db.set(rule_key, pending)
                try:
                    await cut_connection_flows(rule)
                except Exception as exc:
                    log.warning(
                        "Connection %s flow withdrawal pending: %s", rule_id, exc
                    )
                    await self._invalidate_network_map_cache()
                    return False

            rule.firewall_rule_ids = desired_ids + stale_kept
            rule.pending_flow_cut = False
            rule.enforced = not bool(stale_kept)
            self._record_scope(rule, addresses)
            if stale_kept:
                for mac, old_ips in before_addresses.items():
                    rule.scoped_addresses[mac] = list(
                        dict.fromkeys([*rule.scoped_addresses.get(mac, []), *old_ips])
                    )
            after_ips = self._scope_ips(rule)
            changed = bool(
                added
                or needs_cut
                or stale_kept
                or removed
                or not was_scoped
                or before_unresolved != rule.unresolved_peers
                or before_ips != after_ips
            )
            if changed:
                fresh = await db.get(rule_key)
                if not isinstance(fresh, dict):
                    fresh = data
                dumped = rule.model_dump()
                fresh.update({field: dumped[field] for field in self._SCOPE_FIELDS})
                await db.set(rule_key, fresh)
                await self._sync_scope_ip_index(rule_id, before_ips, after_ips)
                await self._invalidate_network_map_cache()
                log.info(
                    f"NM-A-08: re-scoped connection {rule_id} ({reason}): "
                    f"+{len(added)} -{len(removed)} lines, "
                    f"addresses={rule.scoped_addresses}"
                )
            if rule.unresolved_peers:
                log.warning(
                    f"NM-A-08: connection {rule_id} has no address for "
                    f"{', '.join(rule.unresolved_peers)}; that direction installs "
                    f"nothing until the device holds a lease"
                )
            if stale_kept:
                log.error(
                    f"NM-A-08: connection {rule_id}: could not remove "
                    f"{', '.join(stale_kept)}; kept for the next pass"
                )
            return not stale_kept

    @staticmethod
    async def _rule_ids_in(key: str) -> set[str]:
        members = await db.smembers(key) or ()
        return {m.decode() if isinstance(m, bytes) else str(m) for m in members}

    async def _rescope_candidates(
        self,
        candidates: Iterable[str],
        *,
        extra_pins: list | None = None,
        exclude: Iterable[tuple[str, str]] = (),
        reason: str,
    ) -> int:
        from ..connection_rule_scope import resolve_peer_addresses

        rules: list[ConnectionRule] = []
        for rule_id in sorted(set(candidates)):
            data = await db.get(f"connection_rule:{rule_id}")
            if not isinstance(data, dict):
                continue
            try:
                rule = ConnectionRule(**data)
            except Exception:  # noqa: BLE001
                continue
            if rule.active:
                rules.append(rule)
        if not rules:
            return 0

        macs = {m for r in rules for m in (r.from_device, r.to_device)}
        addresses = await resolve_peer_addresses(
            macs, extra_pins=extra_pins, exclude=exclude
        )
        rescoped = 0
        for rule in rules:
            if (
                rule.scoped
                and not rule.pending_flow_cut
                and rule.scoped_addresses == self._rule_scope_view(rule, addresses)
            ):
                continue
            await self.resync_connection_rule_scope(
                rule.rule_id, addresses=addresses, reason=reason
            )
            rescoped += 1
        return rescoped

    def _only_held_by(self, data: dict, ip_address: str, mac: str) -> bool:
        scoped = data.get("scoped_addresses") or {}
        holders = {m for m, ips in scoped.items() if ip_address in (ips or [])}
        return holders <= {mac}

    async def rescope_address_reuse(self, mac_address: str, ip_address: str) -> int:
        from ..connection_rule_scope import canonical_mac

        mac = canonical_mac(mac_address)
        try:
            ids = await self._rule_ids_in(
                DatabaseKeys.connection_rule_by_scope_ip_key(ip_address)
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"NM-A-08: scope-ip lookup for lease {mac_address}: {exc}"
            )
            return 0
        foreign: list[str] = []
        for rule_id in ids:
            data = await db.get(f"connection_rule:{rule_id}")
            if isinstance(data, dict) and not self._only_held_by(data, ip_address, mac):
                foreign.append(rule_id)
        if not foreign:
            return 0
        return await self._rescope_candidates(
            foreign,
            extra_pins=[(mac_address.lower(), ip_address, None)],
            reason=f"address {ip_address} now leased to {mac_address}",
        )

    async def on_device_mac_rotated(
        self, cert_serial: str, mac_address: str, ip_address: str
    ) -> int:
        from ...core.db_utils.cert_macs import macs_per_cert
        from ..connection_rule_scope import canonical_mac

        new = canonical_mac(mac_address)
        log = get_module_logger(__name__)
        try:
            history = {
                canonical_mac(m)
                for m, _created in (await macs_per_cert(db)).get(cert_serial, [])
            }
            device_uuid = None
            try:
                from ...certificates.network.ip_binding import (
                    cert_ip_binding_manager,
                )

                device_uuid = await cert_ip_binding_manager.get_device_uuid_for_cert(
                    cert_serial
                )
            except Exception as exc:  # noqa: BLE001
                log.debug(f"netmap rotate: no device uuid for {cert_serial}: {exc}")
            old_macs = history - {new}
            rule_ids: set[str] = set()
            for old in old_macs:
                rule_ids |= await self._rule_ids_in(
                    DatabaseKeys.connection_rule_by_device_key(old)
                )
            if device_uuid:
                cursor = 0
                while True:
                    cursor, keys = await db.scan(
                        cursor, match="connection_rule:*", count=200
                    )
                    for key in keys:
                        key_str = key.decode() if isinstance(key, bytes) else str(key)
                        rule_ids.add(key_str.split(":", 1)[1])
                    if cursor == 0:
                        break
        except Exception as exc:  # noqa: BLE001
            log.warning(f"netmap rotate: lookup for {mac_address} failed: {exc}")
            return 0

        return await self.move_rules_to_mac(
            rule_ids,
            old_macs,
            mac_address,
            ip_address,
            device_uuid=device_uuid,
            reason=f"certificate {cert_serial[:16]}",
        )

    async def move_rules_to_mac(
        self,
        rule_ids: Iterable[str],
        old_macs: set[str],
        mac_address: str,
        ip_address: str,
        *,
        device_uuid: str | None = None,
        reason: str,
    ) -> int:
        from ..connection_rule_scope import canonical_mac

        new = canonical_mac(mac_address)
        moved: list[str] = []
        async with self._get_scope_lock():
            for rule_id in sorted(set(rule_ids)):
                rule_key = f"connection_rule:{rule_id}"
                data = await db.get(rule_key)
                if not isinstance(data, dict):
                    continue
                changed = False
                for side in ("from", "to"):
                    current = canonical_mac(data.get(f"{side}_device"))
                    aliases = list(data.get(f"{side}_aliases") or [])
                    if (
                        current
                        and current != new
                        and (
                            current in old_macs
                            or (
                                device_uuid is not None
                                and data.get(f"{side}_device_uuid") == device_uuid
                            )
                        )
                    ):
                        data[f"{side}_device"] = mac_address.lower()
                        if device_uuid and not data.get(f"{side}_device_uuid"):
                            data[f"{side}_device_uuid"] = device_uuid
                        await db.srem(
                            DatabaseKeys.connection_rule_by_device_key(current), rule_id
                        )
                        await db.sadd(
                            DatabaseKeys.connection_rule_by_device_key(new), rule_id
                        )
                        changed = True
                    kept = [
                        a for a in aliases if canonical_mac(a) not in old_macs | {new}
                    ]
                    if kept != aliases:
                        data[f"{side}_aliases"] = kept
                        changed = True
                if changed:
                    await db.set(rule_key, data)
                    moved.append(rule_id)
        for rule_id in moved:
            await self.resync_connection_rule_scope(
                rule_id,
                extra_pins=[(mac_address.lower(), ip_address, None)],
                reason=f"moved to {mac_address} ({reason})",
            )
        if moved:
            get_module_logger(__name__).info(
                f"Network Map: {len(moved)} rule(s) moved to MAC {mac_address} "
                f"({reason})"
            )
        return len(moved)

    async def add_deny_aliases(
        self, old_macs: set[str], mac_address: str, ip_address: str
    ) -> int:
        from ..connection_rule_scope import canonical_mac
        from ..firewall import FirewallAction

        new = canonical_mac(mac_address)
        rule_ids: set[str] = set()
        for old in old_macs:
            rule_ids |= await self._rule_ids_in(
                DatabaseKeys.connection_rule_by_device_key(old)
            )
        grown: list[str] = []
        async with self._get_scope_lock():
            for rule_id in sorted(rule_ids):
                rule_key = f"connection_rule:{rule_id}"
                data = await db.get(rule_key)
                if not isinstance(data, dict):
                    continue
                try:
                    rule_type = ConnectionType(data.get("rule_type"))
                except ValueError:
                    continue
                if (
                    _action_for_connection_type(rule_type, warn=False)
                    != FirewallAction.DROP
                ):
                    continue
                changed = False
                for side in ("from", "to"):
                    endpoint = canonical_mac(data.get(f"{side}_device"))
                    aliases = list(data.get(f"{side}_aliases") or [])
                    known = {endpoint} | {canonical_mac(a) for a in aliases}
                    if endpoint in old_macs and new not in known and len(aliases) < 8:
                        aliases.append(mac_address.lower())
                        data[f"{side}_aliases"] = aliases
                        await db.sadd(
                            DatabaseKeys.connection_rule_by_device_key(new), rule_id
                        )
                        changed = True
                if changed:
                    await db.set(rule_key, data)
                    grown.append(rule_id)
        for rule_id in grown:
            await self.resync_connection_rule_scope(
                rule_id,
                extra_pins=[(mac_address.lower(), ip_address, None)],
                reason=f"deny follows fingerprint -> {mac_address}",
            )
        if grown:
            get_module_logger(__name__).warning(
                f"Network Map: {len(grown)} BLOCK rule(s) now also cover "
                f"{mac_address} (same DHCP fingerprint as a blocked device)"
            )
        return len(grown)

    async def on_lease(self, mac_address: str, ip_address: str) -> None:
        from ..connection_rule_scope import canonical_mac, ipv6_scoping_enabled

        mac = canonical_mac(mac_address)
        try:
            by_device = await self._rule_ids_in(
                DatabaseKeys.connection_rule_by_device_key(mac_address)
            )
            by_ip = await self._rule_ids_in(
                DatabaseKeys.connection_rule_by_scope_ip_key(ip_address)
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"NM-A-08: rule lookup for lease {mac_address}: {exc}"
            )
            return

        check_v6 = ipv6_scoping_enabled()
        candidates: list[str] = []
        for rule_id in by_device | by_ip:
            data = await db.get(f"connection_rule:{rule_id}")
            if not isinstance(data, dict):
                continue
            own_v4 = [
                ip
                for ip in (data.get("scoped_addresses") or {}).get(mac) or []
                if ":" not in ip
            ]
            settled = (
                data.get("scoped")
                and not data.get("pending_flow_cut")
                and self._only_held_by(data, ip_address, mac)
                and (rule_id not in by_device or own_v4 == [ip_address])
            )
            if settled and not check_v6:
                continue
            candidates.append(rule_id)

        if candidates:
            await self._rescope_candidates(
                candidates,
                extra_pins=[(mac_address.lower(), ip_address, None)],
                reason=f"lease {mac_address} -> {ip_address}",
            )

    async def on_release(self, mac_address: str, ip_address: str) -> None:
        try:
            ids = await self._rule_ids_in(
                DatabaseKeys.connection_rule_by_scope_ip_key(ip_address)
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"NM-A-08: scope-ip lookup for release {mac_address}: {exc}"
            )
            return
        if ids:
            await self._rescope_candidates(
                ids,
                exclude=[(mac_address, ip_address)],
                reason=f"lease {mac_address} {ip_address} destroyed",
            )

    async def reconcile_connection_rule_scopes(self, reason: str = "boot") -> int:
        from ..connection_rule_scope import resolve_peer_addresses

        rules = await self._get_active_connection_rules()
        if not rules:
            return 0
        addresses = await resolve_peer_addresses(
            {m for r in rules for m in (r.from_device, r.to_device)}
        )
        for rule in rules:
            try:
                await asyncio.shield(
                    self.resync_connection_rule_scope(
                        rule.rule_id, addresses=addresses, reason=reason
                    )
                )
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).error(
                    f"NM-A-08: re-scope of {rule.rule_id} failed: {exc}"
                )
        return len(rules)

    @staticmethod
    async def _rollback_firewall_rules(firewall_rule_ids: list[str]) -> None:
        if not firewall_rule_ids:
            return
        try:
            from ..firewall import firewall_manager
        except Exception:  # pragma: no cover
            return
        for fw_rule_id in firewall_rule_ids:
            try:
                await firewall_manager.remove_rule_by_id(fw_rule_id)
            except Exception as exc:  # pragma: no cover
                get_module_logger(__name__).warning(
                    "rollback of firewall rule %s failed: %s", fw_rule_id, exc
                )

    async def _persist_firewall_rule(self, fw_rule, firewall_manager) -> bool:
        success = await firewall_manager._apply_rule(fw_rule)
        if not success:
            get_module_logger(__name__).error(
                f"Failed to apply firewall rule {fw_rule.rule_id}"
            )
            return False
        await db.set(f"firewall_rule:{fw_rule.rule_id}", fw_rule.model_dump())
        get_module_logger(__name__).debug(f"Created firewall rule {fw_rule.rule_id}")
        return True

    @wrap_internal_error("Failed to reorder connection rule")
    async def reorder_connection_rule(
        self, rule_id: str, direction: str, admin_user: str
    ) -> dict[str, Any]:
        rule_key = f"connection_rule:{rule_id}"
        rule_data = await db.get(rule_key)
        if not rule_data:
            raise HTTPNotFoundError(detail=_("Connection rule not found"))

        target = ConnectionRule(**rule_data)

        all_rules = await self._fetch_all_connection_rules()
        all_rules.sort(key=lambda r: (r.priority, r.rule_id))

        try:
            idx = next(
                i for i, r in enumerate(all_rules) if r.rule_id == target.rule_id
            )
        except StopIteration:
            raise HTTPNotFoundError(detail=_("Connection rule not found")) from None

        if direction == "up":
            neighbor_idx = idx - 1
        else:
            neighbor_idx = idx + 1

        if neighbor_idx < 0 or neighbor_idx >= len(all_rules):
            return {
                "rule_id": target.rule_id,
                "swapped_with": None,
                "new_priority": target.priority,
                "message": "Rule is already at the edge; no swap performed.",
            }

        neighbor = all_rules[neighbor_idx]

        if neighbor.priority == target.priority:
            if direction == "up":
                neighbor.priority = max(1, target.priority + 1)
                target.priority = max(1, target.priority - 1)
            else:
                neighbor.priority = target.priority - 1
                target.priority = target.priority + 1
        else:
            target.priority, neighbor.priority = neighbor.priority, target.priority

        target.last_modified = datetime.now(UTC)
        neighbor.last_modified = datetime.now(UTC)

        async with self._get_scope_lock():
            for changed in (target, neighbor):
                key = f"connection_rule:{changed.rule_id}"
                fresh = await db.get(key)
                if not isinstance(fresh, dict):
                    continue
                fresh["priority"] = changed.priority
                fresh["last_modified"] = changed.last_modified
                await db.set(key, fresh)
        await self._invalidate_network_map_cache()

        get_module_logger(__name__).info(
            "Connection rule %s reordered %s by %s (swapped priority with %s)",
            rule_id,
            direction,
            admin_user,
            neighbor.rule_id,
        )
        await self._log_rule_reorder(target, neighbor, direction, admin_user)

        return {
            "rule_id": target.rule_id,
            "swapped_with": neighbor.rule_id,
            "new_priority": target.priority,
            "message": "Reordered.",
        }

    async def _fetch_all_connection_rules(self) -> list[ConnectionRule]:
        rules: list[ConnectionRule] = []
        async for key in db.scan_iter(match="connection_rule:*"):
            try:
                raw = await db.get(key)
                if raw:
                    rules.append(ConnectionRule(**raw))
            except Exception:
                continue
        return rules

    @wrap_internal_error("Failed to delete connection rule")
    async def delete_connection_rule(self, rule_id: str, admin_user: str) -> bool:
        rule_key = f"connection_rule:{rule_id}"
        rule_data = await db.get(rule_key)

        if not rule_data:
            raise HTTPNotFoundError(detail=_("Connection rule not found"))

        rule = ConnectionRule.from_storage(rule_data)

        async with self._get_scope_lock():
            rule_data = await db.get(rule_key) or rule_data
            rule = ConnectionRule.from_storage(rule_data)

            await self._cleanup_connection_firewall_rules(rule)

            await db.delete(rule_key)
            await self._sync_scope_ip_index(rule_id, self._scope_ips(rule), ())

        for mac in (rule.from_device, rule.to_device):
            if mac:
                try:
                    await db.srem(
                        DatabaseKeys.connection_rule_by_device_key(mac), rule_id
                    )
                except Exception as idx_err:
                    get_module_logger(__name__).warning(
                        "rule_by_device index srem failed for %s: %s", mac, idx_err
                    )

        await self._log_rule_deletion(rule, admin_user)

        await self._invalidate_network_map_cache()

        get_module_logger(__name__).info(
            f"Connection rule {rule_id} deleted by {admin_user}"
        )
        return True

    async def _cleanup_connection_firewall_rules(self, rule: ConnectionRule):
        try:
            from ..firewall import firewall_manager

            if hasattr(rule, "firewall_rule_ids") and rule.firewall_rule_ids:
                for fw_rule_id in rule.firewall_rule_ids:
                    if not await firewall_manager.remove_rule_by_id(fw_rule_id):
                        raise RuntimeError("Firewall rule removal was not confirmed")
            else:
                prefix = f"firewall_rule:netmap_{rule.rule_id}_"
                async for key in db.scan_iter(match=prefix + "*"):
                    data = await db.get(key)
                    if not isinstance(data, dict):
                        continue
                    if not str(data.get("comment", "")).startswith(
                        f"Netmap {rule.rule_id} "
                    ):
                        raise RuntimeError("Legacy firewall rule ownership is unclear")
                    if not await firewall_manager.remove_rule_by_id(data["rule_id"]):
                        raise RuntimeError("Legacy firewall rule removal failed")

            if firewall_manager.enabled:
                from ..connection_rule_flows import cut_connection_flows

                await cut_connection_flows(rule)

        except Exception as e:
            get_module_logger(__name__).error(f"Error cleaning up firewall rules: {e}")
            raise HTTPServiceUnavailableError(
                detail=_("Could not remove the firewall rules for this connection"),
            ) from e

    async def _cleanup_expired_rule(self, rule: ConnectionRule):
        async with self._get_scope_lock():
            data = await db.get(f"connection_rule:{rule.rule_id}")
            if not isinstance(data, dict):
                return
            current = ConnectionRule.from_storage(data)
            if not current.expires_at or current.expires_at > datetime.now(UTC):
                return
            await self._retire_expired_rule(current)
            await db.delete(f"connection_rule:{rule.rule_id}")

    async def _retire_expired_rule(self, rule: ConnectionRule) -> None:
        try:
            await self._cleanup_connection_firewall_rules(rule)
            await self._sync_scope_ip_index(rule.rule_id, self._scope_ips(rule), ())

            for mac in (rule.from_device, rule.to_device):
                if mac:
                    try:
                        await db.srem(
                            DatabaseKeys.connection_rule_by_device_key(mac),
                            rule.rule_id,
                        )
                    except Exception as idx_err:
                        get_module_logger(__name__).warning(
                            "rule_by_device index srem (expired) failed for %s: %s",
                            mac,
                            idx_err,
                        )

            get_module_logger(__name__).info(f"Cleaned up expired rule {rule.rule_id}")

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error cleaning up expired rule {rule.rule_id}: {e}"
            )
            raise

    @wrap_internal_error("Failed to get network map stats")
    async def get_network_map_stats(self) -> NetworkMapStatsResponse:
        cache_key = "network_map:stats"
        cached_stats = await db.get(cache_key)
        if cached_stats:
            try:
                return NetworkMapStatsResponse(**cached_stats)
            except Exception:
                pass

        devices = await self._get_filtered_devices()
        connections = await self._get_active_connection_rules()
        topology = await self._get_network_topology()

        devices_by_zone = {}
        for device in devices:
            zone = device.zone
            devices_by_zone[zone] = devices_by_zone.get(zone, 0) + 1

        devices_by_type = {}
        for device in devices:
            device_type = device.device_type
            devices_by_type[device_type] = devices_by_type.get(device_type, 0) + 1

        last_discovery = None
        try:
            last_ts = await db.get("device_discovery:last_ts")
            if isinstance(last_ts, dict):
                last_ts = last_ts.get("ts")
            if isinstance(last_ts, str):
                last_discovery = datetime.fromisoformat(last_ts)
        except (ValueError, TypeError):
            last_discovery = None

        stats = NetworkMapStatsResponse(
            total_devices=len(devices),
            devices_by_zone=devices_by_zone,
            devices_by_type=devices_by_type,
            active_connections=len(connections),
            topology_confidence=topology.confidence,
            last_discovery=last_discovery,
        )

        try:
            from ...monitoring.metrics import (
                connection_rules_total,
                network_map_devices_total,
            )

            rules_by_type: dict[str, int] = {}
            for rule in connections:
                rule_type = getattr(rule, "rule_type", None)
                key = (
                    rule_type.value
                    if hasattr(rule_type, "value")
                    else str(rule_type or "unknown")
                )
                rules_by_type[key] = rules_by_type.get(key, 0) + 1

            for zone, count in devices_by_zone.items():
                network_map_devices_total.labels(zone=zone).set(count)
            for rule_type, count in rules_by_type.items():
                connection_rules_total.labels(rule_type=rule_type).set(count)
        except Exception as metrics_err:
            get_module_logger(__name__).debug(
                "Network Map gauge update skipped: %s", metrics_err
            )

        await self._cache_network_map_result(cache_key, stats.model_dump(mode="json"))
        return stats

    @wrap_internal_error("Search failed")
    async def search_devices(
        self,
        query: str | None = None,
        limit: int = 50,
        zone_id: str | None = None,
        device_type: str | None = None,
    ) -> list[NetworkMapDevice]:
        devices = await self._get_filtered_devices()

        if zone_id:
            devices = [d for d in devices if d.zone.lower() == zone_id.lower()]

        if device_type:
            devices = [
                d for d in devices if d.device_type.lower() == device_type.lower()
            ]

        if query:
            query_lower = query.lower()
            devices = [
                d
                for d in devices
                if (
                    query_lower in d.name.lower()
                    or (d.description and query_lower in d.description.lower())
                    or query_lower in d.mac_address.lower()
                    or (d.ip_address and query_lower in d.ip_address)
                    or query_lower in d.device_type.lower()
                    or query_lower in d.zone.lower()
                )
            ]

        result = devices[:limit]

        get_module_logger(__name__).debug(
            f"Search query='{query}' zone={zone_id} type={device_type} "
            f"returned {len(result)}/{len(devices)} devices"
        )
        return result

    async def prune_expired_rules(self) -> int:
        active = await self._get_active_connection_rules()
        return len(active)

    @wrap_internal_error("Topology discovery failed")
    async def force_topology_discovery(self, admin_user: str) -> NetworkTopology:
        await db.delete("network_topology")

        topology = await self._discover_network_topology()

        await self._log_topology_discovery(admin_user)

        get_module_logger(__name__).info(f"Topology discovery forced by {admin_user}")
        return topology

    @staticmethod
    def _network_map_cache_ttl() -> int:
        from ...core.config import _get_system_value

        return int(_get_system_value("NETWORK_MAP_CACHE_TTL_SEC", 45, int))

    async def _cache_network_map_result(
        self, cache_key: str, payload: dict | list
    ) -> None:
        try:
            await db.set(cache_key, payload, expire=self._network_map_cache_ttl())
            await db.sadd("index:network_map_cache", cache_key)
        except Exception as e:
            get_module_logger(__name__).debug(f"network map cache write failed: {e}")

    async def _invalidate_network_map_cache(self):
        try:
            cache_keys = await db.smembers("index:network_map_cache")
            if cache_keys:
                pipe = db.pipeline()
                for key in cache_keys:
                    pipe.delete(key.decode() if isinstance(key, bytes) else key)
                await pipe.execute()
                await db.delete("index:network_map_cache")

            get_module_logger(__name__).debug("Network map cache invalidated")

        except Exception as e:
            get_module_logger(__name__).error(f"Error invalidating cache: {e}")

    async def _log_device_update(
        self,
        mac_address: str,
        update_data: dict,
        admin_user: str,
        admin_ip: str | None = None,
        previous: dict | None = None,
    ):
        try:
            device_info = (
                previous
                if previous is not None
                else await db.get(DatabaseKeys.device_info_key(mac_address))
            )

            log_entry = {
                "timestamp": datetime.now(UTC).isoformat(),
                "event_type": "device_updated",
                "admin_user": admin_user,
                "device_mac": mac_address,
                "device_name": (
                    device_info.get("name", "Unknown") if device_info else "Unknown"
                ),
                "device_ip": (
                    device_info.get("ip_address", "Unknown")
                    if device_info
                    else "Unknown"
                ),
                "update_data": update_data,
                "security_context": {
                    "previous_zone": (
                        device_info.get("zone", "unknown") if device_info else "unknown"
                    ),
                    "new_zone": update_data.get("zone", "unchanged"),
                    "zone_changed": (
                        device_info.get("zone") != update_data.get("zone")
                        if device_info and "zone" in update_data
                        else False
                    ),
                    "critical_changes": self._identify_critical_changes(
                        device_info, update_data
                    ),
                    "risk_level": self._assess_update_risk(device_info, update_data),
                },
                "audit_metadata": {
                    "source": "network_map_service",
                    "session_id": f"admin_{admin_user}_{int(datetime.now(UTC).timestamp())}",
                    "admin_ip": admin_ip,
                    "compliance_flags": self._check_compliance_requirements(
                        update_data
                    ),
                },
            }

            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="device_update",
                    username=admin_user,
                    details=log_entry,
                    severity="medium",
                )
            except Exception as audit_err:
                get_module_logger(__name__).warning(
                    "device_update canonical audit emission failed: %s", audit_err
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging device update: {e}")

    async def _log_rule_creation(self, rule: ConnectionRule, admin_user: str):
        try:
            await self._log_rule_audit(rule, RuleAuditAction.CREATE, admin_user)

            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                severity = (
                    "high"
                    if (
                        rule.rule_type == ConnectionType.ALLOW_COMMUNICATION
                        and rule.from_device != rule.to_device
                    )
                    else "medium"
                )
                await audit_logger.log_security_event(
                    event_type="device_connection_rule_created",
                    username=admin_user,
                    details={
                        "rule_id": rule.rule_id,
                        "rule_type": rule.rule_type.value,
                        "from_device": rule.from_device,
                        "to_device": rule.to_device,
                        "ports": rule.ports,
                        "protocols": [p.value for p in rule.protocols],
                        "direction": rule.direction.value,
                        "temporary": rule.temporary,
                        "expires_at": (
                            rule.expires_at.isoformat() if rule.expires_at else None
                        ),
                    },
                    severity=severity,
                )
            except Exception as audit_err:
                get_module_logger(__name__).warning(
                    "device_connection_rule_created canonical audit emission "
                    "failed: %s",
                    audit_err,
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging rule creation: {e}")

    async def _log_rule_deletion(self, rule: ConnectionRule, admin_user: str):
        try:
            await self._log_rule_audit(rule, RuleAuditAction.DELETE, admin_user)

            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="device_connection_rule_deleted",
                    username=admin_user,
                    details={
                        "rule_id": rule.rule_id,
                        "rule_type": rule.rule_type.value,
                        "from_device": rule.from_device,
                        "to_device": rule.to_device,
                    },
                    severity="medium",
                )
            except Exception as audit_err:
                get_module_logger(__name__).warning(
                    "device_connection_rule_deleted canonical audit emission "
                    "failed: %s",
                    audit_err,
                )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging rule deletion: {e}")

    async def _log_rule_reorder(
        self,
        rule: ConnectionRule,
        neighbor: ConnectionRule,
        direction: str,
        admin_user: str,
    ) -> None:
        changes = {
            "direction": direction,
            "priority": rule.priority,
            "swapped_with": neighbor.rule_id,
            "neighbor_priority": neighbor.priority,
        }
        try:
            await self._log_rule_audit(
                rule, RuleAuditAction.UPDATE, admin_user, changes=changes
            )
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="device_connection_rule_reordered",
                username=admin_user,
                details={"rule_id": rule.rule_id, **changes},
                severity="medium",
            )
        except Exception as e:
            get_module_logger(__name__).error(f"Error logging rule reorder: {e}")

    async def _log_topology_discovery(self, admin_user: str):
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="topology_discovery_forced",
                username=admin_user,
                severity="low",
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging topology discovery: {e}")

    RULE_AUDIT_TTL = 86400 * 30

    async def _log_rule_audit(
        self,
        rule: ConnectionRule,
        action: RuleAuditAction,
        admin_user: str,
        changes: dict[str, Any] | None = None,
        reason: str | None = None,
    ) -> str:
        try:
            rule_dict = rule.model_dump()
            if "rule_type" in rule_dict and hasattr(rule_dict["rule_type"], "value"):
                rule_dict["rule_type"] = rule_dict["rule_type"].value
            if "direction" in rule_dict and hasattr(rule_dict["direction"], "value"):
                rule_dict["direction"] = rule_dict["direction"].value
            if "protocols" in rule_dict:
                rule_dict["protocols"] = [
                    p.value if hasattr(p, "value") else p
                    for p in rule_dict["protocols"]
                ]

            audit_entry = RuleAuditEntry(
                rule_id=rule.rule_id,
                action=action,
                performed_by=admin_user,
                rule_snapshot=rule_dict,
                changes=changes,
                reason=reason,
                metadata={
                    "source": "network_map_service",
                    "from_device": rule.from_device,
                    "to_device": rule.to_device,
                    "from_device_uuid": rule.from_device_uuid,
                    "to_device_uuid": rule.to_device_uuid,
                },
            )

            audit_key = DatabaseKeys.rule_audit_key(audit_entry.audit_id)
            await db.set(
                audit_key, audit_entry.model_dump(), expire=self.RULE_AUDIT_TTL
            )

            audits_list_key = DatabaseKeys.rule_audits_list_key(rule.rule_id)
            await db.zadd(
                audits_list_key,
                audit_entry.audit_id,
                audit_entry.timestamp.timestamp(),
            )
            await db.expire(audits_list_key, self.RULE_AUDIT_TTL)

            get_module_logger(__name__).info(
                f"Rule audit logged: {action.value} on rule {rule.rule_id} by {admin_user}"
            )

            return audit_entry.audit_id

        except Exception as e:
            get_module_logger(__name__).error(f"Error logging rule audit: {e}")
            return ""

    async def get_rule_audit_history(
        self, rule_id: str, limit: int = 50
    ) -> list[RuleAuditEntry]:
        try:
            rule_data = await db.get(DatabaseKeys.connection_rule_key(rule_id))
            audits_list_key = DatabaseKeys.rule_audits_list_key(rule_id)
            audit_ids = await db.zrevrange(audits_list_key, 0, limit - 1)
            if not rule_data and not audit_ids:
                raise HTTPNotFoundError(detail=_("Connection rule not found"))

            if not audit_ids:
                return []

            audit_keys = [
                DatabaseKeys.rule_audit_key(audit_id) for audit_id in audit_ids
            ]
            entries = []
            for audit_id, data in zip(
                audit_ids, await db.mget(audit_keys), strict=True
            ):
                if data:
                    try:
                        entries.append(RuleAuditEntry(**data))
                    except Exception as e:
                        get_module_logger(__name__).warning(
                            f"Error parsing audit entry {audit_id}: {e}"
                        )

            return sorted(entries, key=lambda x: x.timestamp, reverse=True)[:limit]

        except (HTTPException, *_TYPED_HTTP_ERRORS):
            raise
        except Exception as e:
            get_module_logger(__name__).error(f"Error getting rule audit history: {e}")
            return []

    def _identify_critical_changes(
        self, device_info: dict | None, update_data: dict
    ) -> list[str]:
        critical_changes = []

        if not device_info:
            return ["new_device_creation"]

        if "zone" in update_data and device_info.get("zone") != update_data["zone"]:
            critical_changes.append(
                f"zone_change:{device_info.get('zone')}->{update_data['zone']}"
            )

        if (
            "device_type" in update_data
            and device_info.get("device_type") != update_data["device_type"]
        ):
            critical_changes.append(
                f"type_change:{device_info.get('device_type')}->{update_data['device_type']}"
            )

        parameters = update_data.get("parameters", {})
        old_parameters = device_info.get("parameters", {})

        if parameters.get("subnet") != old_parameters.get("subnet"):
            critical_changes.append("subnet_modification")

        if parameters.get("vlan_id") != old_parameters.get("vlan_id"):
            critical_changes.append("vlan_modification")

        if parameters.get("firewall_rules") != old_parameters.get("firewall_rules"):
            critical_changes.append("firewall_rules_modified")

        return critical_changes

    def _assess_update_risk(self, device_info: dict | None, update_data: dict) -> str:
        if not device_info:
            return "medium"

        critical_changes = self._identify_critical_changes(device_info, update_data)

        if any("zone_change" in change for change in critical_changes):
            if update_data.get("zone") == "trusted":
                return "high"
            if device_info.get("zone") == "isolation":
                return "high"

        if "firewall_rules_modified" in critical_changes:
            return "high"

        if critical_changes:
            return "medium"

        return "low"

    def _check_compliance_requirements(self, update_data: dict) -> list[str]:
        flags = []

        if "description" in update_data:
            flags.append("personal_data_modification")

        if "zone" in update_data:
            flags.append("security_zone_modification")

        parameters = update_data.get("parameters", {})
        if parameters.get("firewall_rules"):
            flags.append("firewall_policy_change")

        if parameters.get("bandwidth_limit"):
            flags.append("qos_policy_change")

        return flags


network_map_router = APIRouter(
    prefix="/admin/api/network-map",
    tags=["Network Map"],
    dependencies=[
        Depends(require_admin),
        Depends(verify_csrf_token_state_changing),
    ],
)

network_map_service = NetworkMapService()

@network_map_router.get(
    "",
    response_model=NetworkMapResponse,
    responses=AUTH_RESPONSES,
    status_code=200,
    include_in_schema=False,
)
@network_map_router.get(
    "/",
    response_model=NetworkMapResponse,
    responses=AUTH_RESPONSES,
    status_code=200,
    summary="Get complete network map with optional filters",
)
async def get_network_map(
    zone: str | None = Query(None, description="Filter by zone"),
    device_type: str | None = Query(None, description="Filter by device type"),
    include_offline: bool = Query(True, description="Include offline devices"),
    current_user: User = Depends(get_current_user_from_request),
):
    return await network_map_service.get_network_map(zone, device_type, include_offline)


@network_map_router.get(
    "/devices",
    response_model=list[NetworkMapDevice],
    responses=AUTH_RESPONSES,
    status_code=200,
    summary="Get list of devices with optional filters (without fetching connections/topology)",
)
async def get_devices(
    zone: str | None = Query(None, description="Filter by zone"),
    device_type: str | None = Query(None, description="Filter by device type"),
    include_offline: bool = Query(True, description="Include offline devices"),
    current_user: User = Depends(get_current_user_from_request),
):
    return await network_map_service.get_filtered_devices(
        zone, device_type, include_offline
    )


@network_map_router.get(
    "/connections",
    response_model=list[ConnectionRuleView],
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get list of active connection rules (admin only)",
)
async def get_connections(current_user: User = Depends(require_roles(["admin"]))):
    return await network_map_service.get_active_connection_rules()


@network_map_router.get(
    "/connections/device/{device_identifier}",
    response_model=list[ConnectionRule],
    responses=AUTH_RESPONSES
    | {
        403: {"model": ErrorEnvelope, "description": "Access denied for this device."},
        404: {"model": NotFoundEnvelope, "description": "Device not found."},
    },
    status_code=200,
    summary="Get connection rules affecting a specific device (as source or target)",
)
async def get_device_connections(
    device_identifier: str, current_user: User = Depends(get_current_user_from_request)
):
    validation = await network_map_service.security_validator.validate_device_existence(
        device_identifier, "device"
    )

    if not validation.is_valid:
        raise HTTPNotFoundError(detail=validation.errors[0])

    mac_address = validation.data.get("mac_address")
    device_uuid = validation.data.get("device_uuid")

    if not await validate_device_access(mac_address, current_user, "read"):
        raise HTTPAuthorizationError(
            detail=_(
                "Access denied. You don't have permission to view this device's connections."
            ),
        )

    return [
        rule
        for rule in await network_map_service.get_active_connection_rules()
        if any(rule_device_sides(rule, mac_address, device_uuid))
    ]


@network_map_router.get(
    "/topology",
    response_model=NetworkTopology,
    responses=AUTH_RESPONSES,
    status_code=200,
    summary="Get network topology (without fetching devices/connections separately)",
)
async def get_topology(current_user: User = Depends(get_current_user_from_request)):
    return await network_map_service.get_network_topology_data()


@network_map_router.get(
    "/stats",
    response_model=NetworkMapStatsResponse,
    responses=AUTH_RESPONSES,
    status_code=200,
    summary="Get network map statistics",
)
async def get_network_map_stats(
    current_user: User = Depends(get_current_user_from_request),
):
    return await network_map_service.get_network_map_stats()


@network_map_router.get(
    "/search",
    response_model=list[NetworkMapDevice],
    responses=AUTH_RESPONSES,
    status_code=200,
    summary="Search devices by name, description, IP or MAC address",
)
async def search_devices(
    q: str | None = Query(None, max_length=100, description="Search query"),
    limit: int = Query(50, ge=1, le=200, description="Maximum results"),
    zone_id: str | None = Query(None, description="Filter by zone"),
    device_type: str | None = Query(None, description="Filter by device type"),
    current_user: User = Depends(get_current_user_from_request),
):
    return await network_map_service.search_devices(
        query=q, limit=limit, zone_id=zone_id, device_type=device_type
    )


@network_map_router.get(
    "/device/{mac_address}",
    response_model=NetworkMapDevice,
    responses=AUTH_RESPONSES
    | {
        403: {"model": ErrorEnvelope, "description": "Access denied for this device."},
        404: {"model": NotFoundEnvelope, "description": "Device not found."},
        500: {"model": ErrorEnvelope, "description": "Internal error reading device."},
    },
    status_code=200,
    summary="Get specific device details",
)
@wrap_internal_error("Failed to get device")
async def get_device(
    mac_address: str, current_user: User = Depends(get_current_user_from_request)
):
    if not await validate_device_access(mac_address, current_user, "read"):
        raise HTTPAuthorizationError(
            detail=_("Access denied. You don't have permission to view this device."),
        )

    device_key = DatabaseKeys.device_info_key(mac_address)
    device_data = await db.get(device_key)

    if not device_data:
        raise HTTPNotFoundError(detail=_("Device not found"))

    if not (current_user.is_admin() or "admin" in current_user.roles):
        sensitive_fields = [
            "internal_ip",
            "credentials",
            "api_keys",
            "security_config",
        ]
        for field in sensitive_fields:
            device_data.pop(field, None)

    custom_record = await db.get(DatabaseKeys.device_key(mac_address))
    return NetworkMapDevice(
        **network_map_service._transform_device_info_to_network_map(
            device_data,
            custom=custom_record if isinstance(custom_record, dict) else None,
        )
    )


@network_map_router.put(
    "/device/{mac_address}",
    response_model=NetworkMapDevice,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Device not found."},
        422: {"model": ErrorEnvelope, "description": "Request body failed validation."},
    },
    status_code=200,
    summary="Update device (admin only)",
)
async def update_device(
    mac_address: str,
    update_data: DeviceUpdateRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    admin_ip = _extract_client_ip(request)
    return await network_map_service.update_device(
        mac_address, update_data, current_user.username, admin_ip=admin_ip
    )


@network_map_router.post(
    "/device/{mac_address}/position",
    response_model=DevicePositionUpdateResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Device not found."},
    },
    status_code=200,
    summary="Update device position on the map (admin only)",
)
async def update_device_position(
    mac_address: str,
    position: Position,
    current_user: User = Depends(require_roles(["admin"])),
):
    success = await network_map_service.update_device_position(
        mac_address, position, current_user.username
    )
    return DevicePositionUpdateResponse(
        success=success,
        mac_address=mac_address,
        position=position,
        message="Position updated successfully",
    )


@network_map_router.post(
    "/positions/bulk",
    response_model=BulkUpdateResult,
    responses=ADMIN_RESPONSES
    | {
        422: {"model": ErrorEnvelope, "description": "Request body failed validation."},
    },
    status_code=200,
    summary="Bulk update device positions (admin only)",
)
async def bulk_update_positions(
    updates: BulkPositionUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    return await network_map_service.bulk_update_positions(
        updates.updates, current_user.username
    )


@network_map_router.post(
    "/positions/reset",
    response_model=BulkUpdateResult,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Return every device to the automatic layout (admin only)",
)
async def reset_positions(
    current_user: User = Depends(require_roles(["admin"])),
):
    return await network_map_service.reset_positions(current_user.username)


@network_map_router.post(
    "/connection-rules",
    response_model=ConnectionRule,
    status_code=201,
    responses=ADMIN_RESPONSES
    | {
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid rule payload or unresolved UUID.",
        },
        503: {
            "model": ErrorEnvelope,
            "description": (
                "The firewall refused the rule. Nothing is stored and any "
                "partially applied iptables entries are rolled back, so the "
                "map never shows a rule that enforces nothing."
            ),
        },
    },
    summary="Create connection rule between devices (admin only)",
)
async def create_connection_rule(
    rule_request: ConnectionRuleRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_connection_rule_rate_limit("create", current_user.username)
    rule = await network_map_service.create_connection_rule(
        rule_request, current_user.username
    )
    await _broadcast_connections_event(
        "rule_added",
        {"rule_id": getattr(rule, "rule_id", None), "actor": current_user.username},
    )
    return rule


@network_map_router.delete(
    "/connection-rules/{rule_id}",
    response_model=ConnectionRuleDeleteResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Connection rule not found."},
    },
    status_code=200,
    summary="Delete connection rule (admin only)",
)
async def delete_connection_rule(
    rule_id: str, current_user: User = Depends(require_roles(["admin"]))
):
    await _enforce_connection_rule_rate_limit("delete", current_user.username)
    success = await network_map_service.delete_connection_rule(
        rule_id, current_user.username
    )
    if success:
        await _broadcast_connections_event(
            "rule_removed",
            {"rule_id": rule_id, "actor": current_user.username},
        )
    return ConnectionRuleDeleteResponse(
        success=success,
        rule_id=rule_id,
        message="Connection rule deleted successfully",
    )


@network_map_router.patch(
    "/connection-rules/{rule_id}/reorder",
    response_model=ReorderConnectionRuleResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Connection rule not found."},
        422: {"model": ErrorEnvelope, "description": "Invalid direction."},
    },
    status_code=200,
    summary="Reorder connection rule by swapping priority with neighbor (admin only)",
)
async def reorder_connection_rule(
    rule_id: str,
    payload: ReorderConnectionRuleRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_connection_rule_rate_limit("reorder", current_user.username)
    result = await network_map_service.reorder_connection_rule(
        rule_id, payload.direction, current_user.username
    )
    if result.get("swapped_with"):
        await _broadcast_connections_event(
            "rule_reordered",
            {
                "rule_id": result["rule_id"],
                "swapped_with": result["swapped_with"],
                "actor": current_user.username,
            },
        )
    return ReorderConnectionRuleResponse(**result)


@network_map_router.get(
    "/connection-rules/{rule_id}/audit",
    response_model=list[RuleAuditEntry],
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Connection rule not found."},
    },
    status_code=200,
    summary="Get audit history for a connection rule (admin only)",
)
async def get_connection_rule_audit(
    rule_id: str,
    limit: int = Query(50, ge=1, le=200, description="Maximum audit entries to return"),
    current_user: User = Depends(require_roles(["admin"])),
):
    return await network_map_service.get_rule_audit_history(rule_id, limit)


@network_map_router.post(
    "/discover",
    response_model=NetworkTopology,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Force network topology rediscovery (admin only)",
)
async def force_topology_discovery(
    current_user: User = Depends(require_roles(["admin"])),
):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:topology_discover:{current_user.username}",
        max_requests=1,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before triggering another topology discovery."
            )
            % {"remaining": remaining},
        )
    return await network_map_service.force_topology_discovery(current_user.username)


@network_map_router.get(
    "/reachability/{mac_address}",
    response_model=DeviceReachabilityResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": NotFoundEnvelope, "description": "Device not on the map."},
        422: {"model": ErrorEnvelope, "description": "Malformed MAC address."},
    },
    status_code=200,
    summary="Which devices this device can reach, and which can reach it",
)
async def get_device_reachability(
    mac_address: str, current_user: User = Depends(require_admin)
) -> DeviceReachabilityResponse:
    from ..reachability import (
        NoteCode,
        build_reachability_context,
        compute_device_reachability,
    )

    normalized = _normalize_mac(mac_address)
    if not normalized:
        raise HTTPValidationError(detail=_("Invalid MAC address format"))

    context = await build_reachability_context()
    report = compute_device_reachability(normalized, context)
    if report is None:
        raise HTTPNotFoundError(detail=_("Device not found"))
    from ..dhcp_verification import check_device_dhcp_dns, dhcp_dns_notes
    from ..firewall_verification import check_forward_structure

    report.firewall_structure, report.dhcp_dns = await asyncio.gather(
        check_forward_structure(enforced=context.enforced, device_mac=normalized),
        check_device_dhcp_dns(
            normalized, report.recorded_zone, enforced=context.enforced
        ),
    )
    if context.enforced and report.recorded_zone != "infrastructure":
        report.notes.extend(dhcp_dns_notes(report.dhcp_dns))
    structure_notes: dict[str, NoteCode] = {
        "matches": "firewall_structure_matches",
        "mismatch": "firewall_structure_mismatch",
        "unknown": "firewall_structure_unknown",
        "unsupported": "firewall_structure_unsupported",
    }
    if note := structure_notes.get(report.firewall_structure.status):
        report.notes.append(note)
    owner_notes: dict[str, NoteCode] = {
        "matches": "firewall_owner_order_matches",
        "mismatch": "firewall_owner_order_mismatch",
        "unknown": "firewall_owner_order_unknown",
    }
    if report.firewall_structure.status not in ("not_applicable", "unsupported"):
        report.notes.append(
            owner_notes[report.firewall_structure.owner_dispatch_status]
        )
    if evidence := report.firewall_structure.connection_rules:
        record_notes: dict[str, NoteCode] = {
            "present": "firewall_records_present",
            "mismatch": "firewall_records_mismatch",
            "unknown": "firewall_records_unknown",
        }
        if note := record_notes.get(evidence.status):
            report.notes.append(note)
        condition_notes: dict[str, NoteCode] = {
            "matches": "firewall_conditions_matches",
            "mismatch": "firewall_conditions_mismatch",
            "unknown": "firewall_conditions_unknown",
        }
        if note := condition_notes.get(evidence.condition_status):
            report.notes.append(note)
    return report
