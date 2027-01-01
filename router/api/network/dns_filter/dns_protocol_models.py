#!/usr/bin/env python3

import ipaddress
import re
import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from ...core.config import _get_system_value
from .encrypted_dns_zones import ENCRYPTED_DNS_ZONE_IDS, normalize_zone_ids

_TLS_HOSTNAME_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
_TLS_HOSTNAME_PATTERN = re.compile(
    rf"^{_TLS_HOSTNAME_LABEL}(?:\.{_TLS_HOSTNAME_LABEL})*$", re.IGNORECASE
)

_DOH_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]{0,255}$")


class UpstreamProtocol(str, Enum):

    DOT = "dot"
    PLAIN = "plain"
    DOQ = "doq"


class DNSSECMode(str, Enum):

    STRICT = "strict"
    PERMISSIVE = "permissive"


class ResolverPreset(str, Enum):

    CLOUDFLARE = "cloudflare"
    GOOGLE = "google"
    QUAD9 = "quad9"
    CUSTOM = "custom"


class UpstreamResolver(BaseModel):

    resolver_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1, max_length=100)
    address: str
    port: int = Field(default=853, ge=1, le=65535)
    tls_hostname: str | None = None
    protocol: UpstreamProtocol = UpstreamProtocol.DOT
    preset: ResolverPreset = ResolverPreset.CUSTOM
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=1000)

    @field_validator("address")
    @classmethod
    def validate_address(cls, v: str) -> str:
        v = v.strip()
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"Invalid IP address: {v}")
        return v

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Resolver name cannot be empty")
        return v.strip()

    @field_validator("tls_hostname")
    @classmethod
    def validate_tls_hostname(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip()
        if not v:
            return None
        if len(v) > 253:
            raise ValueError("TLS hostname too long (max 253 characters)")
        if not _TLS_HOSTNAME_PATTERN.match(v):
            raise ValueError(f"Invalid TLS hostname: {v}")
        for label in v.split("."):
            if len(label) > 63:
                raise ValueError(f"TLS hostname label too long: {label} (max 63)")
        return v

    @model_validator(mode="after")
    def _enforce_dot_authentication(self) -> "UpstreamResolver":
        if (
            self.protocol in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ)
            and not self.tls_hostname
        ):
            raise ValueError(
                "DoT/DoQ (RFC 8310, RFC 9250) requires tls_hostname for ADN-based "
                "authentication. Provide tls_hostname or use protocol='plain'."
            )
        return self


def _is_public_ip(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


class UpstreamResolverCreate(BaseModel):

    name: str = Field(..., min_length=1, max_length=100)
    address: str
    port: int = Field(default=853, ge=1, le=65535)
    tls_hostname: str | None = None
    protocol: UpstreamProtocol = UpstreamProtocol.DOT
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=1000)
    confirm_external: bool = False

    @field_validator("address")
    @classmethod
    def validate_address(cls, v: str) -> str:
        v = v.strip()
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ValueError(f"Invalid IP address: {v}")
        return v

    @model_validator(mode="after")
    def _enforce_dot_authentication(self) -> "UpstreamResolverCreate":
        if self.protocol in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ) and not (
            self.tls_hostname and self.tls_hostname.strip()
        ):
            raise ValueError(
                "DoT/DoQ (RFC 8310, RFC 9250) requires tls_hostname for ADN-based "
                "authentication. Provide tls_hostname or use protocol='plain'."
            )
        return self

    @model_validator(mode="after")
    def _enforce_external_confirmation(self) -> "UpstreamResolverCreate":
        if _is_public_ip(self.address) and not self.confirm_external:
            raise ValueError(
                f"Resolver address {self.address} is on the public internet. "
                "Set confirm_external=true to acknowledge that this host will "
                "see every DNS query the router makes."
            )
        return self


class UpstreamResolverUpdate(BaseModel):

    name: str | None = Field(default=None, min_length=1, max_length=100)
    address: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    tls_hostname: str | None = None
    protocol: UpstreamProtocol | None = None
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=1000)
    confirm_external: bool = False

    @model_validator(mode="after")
    def _enforce_dot_authentication(self) -> "UpstreamResolverUpdate":
        if (
            self.protocol in (UpstreamProtocol.DOT, UpstreamProtocol.DOQ)
            and self.tls_hostname is not None
            and not self.tls_hostname.strip()
        ):
            raise ValueError(
                "DoT/DoQ (RFC 8310, RFC 9250) requires non-empty tls_hostname for ADN-based "
                "authentication."
            )
        return self

    @model_validator(mode="after")
    def _enforce_external_confirmation_on_address_change(
        self,
    ) -> "UpstreamResolverUpdate":
        if (
            self.address is not None
            and _is_public_ip(self.address)
            and not self.confirm_external
        ):
            raise ValueError(
                f"Resolver address {self.address} is on the public internet. "
                "Set confirm_external=true to acknowledge that this host will "
                "see every DNS query the router makes."
            )
        return self


def _default_insecure_domains() -> list[str]:
    from ...core.config import legacy_router_hostname, router_hostname

    return [d for d in (router_hostname(), legacy_router_hostname()) if d]


class DNSProtocolSettings(BaseModel):

    upstream_protocol: UpstreamProtocol = UpstreamProtocol.DOT
    upstream_resolvers: list[UpstreamResolver] = Field(default_factory=list)

    allow_plain_fallback: bool = Field(
        default_factory=lambda: _get_system_value("ALLOW_PLAIN_FALLBACK", False, bool)
    )

    doh_server_enabled: bool = False
    doh_server_zones: list[str] = Field(default_factory=list)
    doh_server_port: int = Field(
        default_factory=lambda: _get_system_value("DOH_SERVER_PORT", 443, int),
        ge=1,
        le=65535,
    )
    doh_server_endpoint: str = "/dns-query"
    doh_response_padding_enabled: bool = Field(
        default_factory=lambda: _get_system_value(
            "DOH_RESPONSE_PADDING_ENABLED", True, bool
        )
    )
    doh_discovery_enabled: bool = Field(
        default_factory=lambda: _get_system_value("DOH_DISCOVERY_ENABLED", True, bool)
    )

    doq_server_enabled: bool = False
    doq_server_zones: list[str] = Field(default_factory=list)
    doq_server_port: int = Field(
        default_factory=lambda: _get_system_value("DOQ_SERVER_PORT", 853, int),
        ge=1,
        le=65535,
    )

    dot_tls_idle_timeout_sec: int = Field(
        default_factory=lambda: _get_system_value("DOT_TLS_IDLE_TIMEOUT_SEC", 10, int),
        ge=1,
        le=3600,
    )

    dot_health_probe_name: str = Field(
        default_factory=lambda: _get_system_value(
            "DOT_HEALTH_PROBE_NAME", "dns.quad9.net"
        ),
        max_length=253,
    )

    dnssec_enabled: bool = True
    dnssec_mode: DNSSECMode = DNSSECMode.STRICT
    harden_dnssec_stripped: bool = True
    domain_insecure_list: list[str] = Field(
        default_factory=lambda: _default_insecure_domains()
    )

    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _migrate_global_listener_flags(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        data = dict(data)
        for proto in ("doh", "doq"):
            zones_key = f"{proto}_server_zones"
            flag_key = f"{proto}_server_enabled"
            if data.get(zones_key) is None:
                data[zones_key] = (
                    list(ENCRYPTED_DNS_ZONE_IDS) if data.get(flag_key) else []
                )
        return data

    @field_validator("doh_server_zones", "doq_server_zones")
    @classmethod
    def _validate_listener_zones(cls, v: list[str]) -> list[str]:
        return normalize_zone_ids(v, strict=False)

    @model_validator(mode="after")
    def _derive_listener_flags(self) -> "DNSProtocolSettings":
        self.doh_server_enabled = bool(self.doh_server_zones)
        self.doq_server_enabled = bool(self.doq_server_zones)
        return self

    @field_validator("doh_server_endpoint")
    @classmethod
    def _validate_doh_path(cls, v: str) -> str:
        if not _DOH_PATH_PATTERN.match(v):
            raise ValueError(
                "DoH endpoint must be an absolute path (RFC 8484 §4.1): "
                "start with '/', contain only RFC 3986 unreserved/sub-delims "
                "characters, exclude '?' and '#', length ≤256."
            )
        return v

    @field_validator("dot_health_probe_name")
    @classmethod
    def _validate_dot_probe_name(cls, v: str) -> str:
        if not v:
            return v
        from .models import _DOMAIN_PATTERN

        v = v.strip().lower().strip(".")
        if not v:
            return v
        if len(v) > 253:
            raise ValueError("DoT probe target too long (max 253 characters)")
        if not _DOMAIN_PATTERN.match(v):
            raise ValueError(f"Invalid DoT probe hostname: {v}")
        return v

    @model_validator(mode="after")
    def _validate_strict_no_plain_fallback(self) -> "DNSProtocolSettings":
        if (
            self.dnssec_mode == DNSSECMode.STRICT
            and self.allow_plain_fallback
            and self.upstream_protocol == UpstreamProtocol.DOT
        ):
            raise ValueError(
                "Inconsistent DNS protocol settings (RFC-C-03): "
                "dnssec_mode=STRICT cannot coexist with "
                "allow_plain_fallback=True under DoT — STRICT promises a "
                "no-silent-downgrade transport guarantee, plain-DNS "
                "fallback breaks it. Set dnssec_mode=PERMISSIVE if you "
                "want plain-DNS fallback, or keep STRICT and accept "
                "DoT-or-fail."
            )
        return self


class DNSProtocolSettingsUpdate(BaseModel):

    upstream_protocol: UpstreamProtocol | None = None
    doh_server_enabled: bool | None = None
    doh_server_zones: list[str] | None = None
    doh_server_port: int | None = Field(default=None, ge=1, le=65535)
    doh_server_endpoint: str | None = None
    doh_response_padding_enabled: bool | None = None
    doh_discovery_enabled: bool | None = None
    doq_server_enabled: bool | None = None
    doq_server_zones: list[str] | None = None
    doq_server_port: int | None = Field(default=None, ge=1, le=65535)
    dnssec_enabled: bool | None = None
    dnssec_mode: DNSSECMode | None = None
    harden_dnssec_stripped: bool | None = None
    domain_insecure_list: list[str] | None = None
    allow_plain_fallback: bool | None = None
    dot_tls_idle_timeout_sec: int | None = Field(default=None, ge=1, le=3600)
    dot_health_probe_name: str | None = Field(default=None, max_length=253)

    @field_validator("doh_server_zones", "doq_server_zones")
    @classmethod
    def _validate_listener_zones(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        return normalize_zone_ids(v)

    @field_validator("doh_server_endpoint")
    @classmethod
    def _validate_doh_path(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not _DOH_PATH_PATTERN.match(v):
            raise ValueError(
                "DoH endpoint must be an absolute path (RFC 8484 §4.1): "
                "start with '/', contain only RFC 3986 unreserved/sub-delims "
                "characters, exclude '?' and '#', length ≤256."
            )
        return v

    @field_validator("dot_health_probe_name")
    @classmethod
    def _validate_dot_probe_name(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return v
        from .models import _DOMAIN_PATTERN

        v = v.strip().lower().strip(".")
        if not v:
            return v
        if not _DOMAIN_PATTERN.match(v):
            raise ValueError(f"Invalid DoT probe hostname: {v}")
        return v


class ResolverReorder(BaseModel):

    resolver_ids: list[str] = Field(
        ..., min_length=1, description="Ordered list of resolver IDs"
    )


class ResolverHealthStatus(BaseModel):

    resolver_id: str
    address: str
    reachable: bool
    latency_ms: float | None = None
    tls_valid: bool | None = None
    resolves: bool | None = None
    probe_status: Literal["ok", "failed", "disabled", "skipped"] = "skipped"
    last_checked: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DNSSECStatus(BaseModel):

    enabled: bool
    mode: DNSSECMode
    trust_anchor_file: str = "/var/lib/unbound/root.key"
    trust_anchor_exists: bool = False
    trust_anchor_age_hours: float | None = None
    domain_insecure_count: int = 0
    num_queries_validated: int = 0
    num_queries_bogus: int = 0
    num_queries_insecure: int = 0


class BridgeListenerStatus(BaseModel):

    bridge_label: str
    gateway_ip: str | None = None
    subnet_cidr: str | None = None
    active: bool = False
    missing_key: str | None = None


class DNSProtocolStatus(BaseModel):

    active_protocol: UpstreamProtocol
    doh_server_active: bool = False
    doq_server_active: bool = False
    doh_listener_bridges: list[BridgeListenerStatus] = Field(default_factory=list)
    doq_listener_bridges: list[BridgeListenerStatus] = Field(default_factory=list)
    encrypted_dns_zone_ids: list[str] = Field(
        default_factory=lambda: list(ENCRYPTED_DNS_ZONE_IDS)
    )
    doq_server_supported: bool = False
    network_mode: Literal["flat", "vlan"] = "vlan"
    upstream_resolvers: list[ResolverHealthStatus] = Field(default_factory=list)
    dnssec: DNSSECStatus
    unbound_running: bool = False
    unbound_version: str | None = None


class DNSApplyAuditEventResponse(BaseModel):

    event_type: str
    severity: str
    username: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: float | None = None


class DNSApplyAuditEventsResponse(BaseModel):

    success: bool = True
    events: list[DNSApplyAuditEventResponse] = Field(default_factory=list)


class InsecureDomainAdd(BaseModel):

    domain: str

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v: str) -> str:
        from .models import _DOMAIN_PATTERN

        v = v.strip().lower().strip(".")
        if not v:
            raise ValueError("Domain cannot be empty")
        if len(v) > 253:
            raise ValueError("Domain too long (max 253 characters)")
        if not _DOMAIN_PATTERN.match(v):
            raise ValueError(f"Invalid domain format: {v}")
        for label in v.split("."):
            if len(label) > 63:
                raise ValueError(f"Domain label too long: {label} (max 63)")
        if "." not in v:
            raise ValueError(
                f"Single-label domains rejected: '{v}' would disable "
                "DNSSEC for an entire TLD. Use a specific subdomain "
                "(e.g. 'gadnet.local', 'internal.example.org')."
            )
        return v


from .api_envelopes import _SuccessEnvelope  # noqa: E402


class DNSProtocolSettingsResponse(_SuccessEnvelope):

    settings: DNSProtocolSettings


class DNSProtocolSettingsUpdateResponse(_SuccessEnvelope):

    message: str
    settings: DNSProtocolSettings


class UpstreamResolverListResponse(_SuccessEnvelope):

    resolvers: list[UpstreamResolver]
    total: int


class UpstreamResolverResponse(_SuccessEnvelope):

    message: str
    resolver: UpstreamResolver


class UpstreamResolverBatchResponse(_SuccessEnvelope):

    message: str
    resolvers: list[UpstreamResolver]


class ResolverPresetsResponse(_SuccessEnvelope):

    presets: dict[str, list[dict]] = Field(
        ..., description="Preset name → list of resolver definitions."
    )


class ApplyResponse(_SuccessEnvelope):

    success: bool = Field(
        ...,
        description="True if the operation succeeded; may be False on partial apply.",
    )
    message: str


class DNSProtocolStatusResponse(_SuccessEnvelope):

    status: DNSProtocolStatus


class ResolverHealthResponse(_SuccessEnvelope):

    resolvers: list[ResolverHealthStatus]


class DNSSECStatusResponse(_SuccessEnvelope):

    dnssec: DNSSECStatus


class InsecureDomainListResponse(_SuccessEnvelope):

    domains: list[str]
    total: int


class InsecureDomainResponse(_SuccessEnvelope):

    message: str
    domains: list[str]


__all__ = [
    "UpstreamProtocol",
    "DNSSECMode",
    "ResolverPreset",
    "UpstreamResolver",
    "UpstreamResolverCreate",
    "UpstreamResolverUpdate",
    "DNSProtocolSettings",
    "DNSProtocolSettingsUpdate",
    "ResolverReorder",
    "ResolverHealthStatus",
    "DNSSECStatus",
    "DNSProtocolStatus",
    "InsecureDomainAdd",
    "DNSProtocolSettingsResponse",
    "DNSProtocolSettingsUpdateResponse",
    "UpstreamResolverListResponse",
    "UpstreamResolverResponse",
    "UpstreamResolverBatchResponse",
    "ResolverPresetsResponse",
    "ApplyResponse",
    "DNSProtocolStatusResponse",
    "ResolverHealthResponse",
    "DNSSECStatusResponse",
    "InsecureDomainListResponse",
    "InsecureDomainResponse",
    "_is_public_ip",
]
