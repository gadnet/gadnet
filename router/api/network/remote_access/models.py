from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)

from ..address_ranges import PRIVATE_IPV4_NETWORKS
from ..wireguard.models import wg_key


def peer_name_key(name: str) -> str:
    return unicodedata.normalize("NFC", name.strip()).casefold()


def normalize_hostname(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not value:
        return value
    if (
        len(value) > 253
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in value.split(".")
        )
        or "." not in value
    ):
        raise ValueError("Use a fully qualified DNS name")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("Use a DNS name")


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DdnsConfig(StrictModel):
    enabled: bool = False
    provider: Literal["duckdns", "cloudflare", "dynu", "desec", "noip"] = "duckdns"
    hostname: str = ""
    zone_id: str = ""
    record_id: str = ""
    username: str = Field(default="", max_length=128, pattern=r"^[^:\s\x00-\x1f\x7f]*$")
    user_agent: str = Field(default="", max_length=200, pattern=r"^[\x20-\x7e]*$")
    token: SecretStr | None = None

    _hostname = field_validator("hostname")(normalize_hostname)

    @field_validator("zone_id", "record_id")
    @classmethod
    def identifiers(cls, value: str) -> str:
        if value and not re.fullmatch(r"[a-f0-9]{32}", value):
            raise ValueError("Use a Cloudflare identifier")
        return value

    @field_validator("token")
    @classmethod
    def secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and (
            not 1 <= len(value.get_secret_value()) <= 256
            or any(ord(c) < 33 or ord(c) == 127 for c in value.get_secret_value())
        ):
            raise ValueError("Invalid provider token")
        return value

    @model_validator(mode="after")
    def ready(self):
        if self.token is not None and self.provider in (
            "duckdns",
            "cloudflare",
            "desec",
        ):
            if not re.fullmatch(
                r"[A-Za-z0-9_.-]{16,256}", self.token.get_secret_value()
            ):
                raise ValueError("Invalid provider token")
        if self.enabled:
            if not self.hostname:
                raise ValueError("Enter a DNS name")
            if self.provider == "duckdns" and not re.fullmatch(
                r"[a-z0-9-]+\.duckdns\.org", self.hostname
            ):
                raise ValueError("Use one DuckDNS subdomain")
            if self.provider == "cloudflare" and not all(
                (self.zone_id, self.record_id)
            ):
                raise ValueError("Enter zone and record identifiers")
            if self.provider in ("dynu", "noip") and not self.username:
                raise ValueError("Enter the DDNS update username")
            if self.provider == "noip" and not self.user_agent.strip():
                raise ValueError("Enter the User-Agent assigned by No-IP")
        return self

    def public(self) -> dict:
        return {
            **self.model_dump(exclude={"token"}),
            "has_token": self.token is not None,
        }


class ServerSettings(StrictModel):
    enabled: bool = False
    endpoint: str = ""
    listen_port: int = Field(default=51821, ge=1024, le=65535)
    address: str = ""
    mtu: int = Field(default=1380, ge=1280, le=1420)

    @field_validator("endpoint")
    @classmethod
    def endpoint_host(cls, value: str) -> str:
        if not value:
            return value
        try:
            address = ipaddress.IPv4Address(value)
        except ValueError:
            return normalize_hostname(value)
        if not address.is_global:
            raise ValueError("Use a public endpoint")
        return str(address)

    @field_validator("address")
    @classmethod
    def network(cls, value: str) -> str:
        if not value:
            return value
        address = ipaddress.IPv4Interface(value)
        if (
            not 24 <= address.network.prefixlen <= 28
            or not any(address.ip in network for network in PRIVATE_IPV4_NETWORKS)
            or address.ip.is_loopback
            or address.ip.is_link_local
            or address.ip.is_reserved
        ):
            raise ValueError("Use a private /24 to /28 tunnel subnet")
        if address.ip in (
            address.network.network_address,
            address.network.broadcast_address,
        ):
            raise ValueError("Use a host address")
        return str(address)

    @model_validator(mode="after")
    def ready(self):
        if self.enabled and not all((self.endpoint, self.address)):
            raise ValueError("Enter the public endpoint and tunnel address")
        return self


class GrantInput(StrictModel):
    device_mac: str
    protocol: Literal["tcp", "udp"] = "tcp"
    port: int = Field(ge=1, le=65535)

    @field_validator("device_mac")
    @classmethod
    def mac(cls, value: str) -> str:
        value = value.lower()
        if (
            not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value)
            or int(value[:2], 16) & 1
        ):
            raise ValueError("Invalid device MAC")
        return value


class Grant(GrantInput):
    assignment_id: str
    assigned_at: str
    zone_id: str


class PeerInput(StrictModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[^\x00-\x1f\x7f]+$")
    public_key: str = ""
    grants: list[GrantInput] = Field(min_length=1, max_length=32)

    @field_validator("public_key")
    @classmethod
    def key(cls, value: str) -> str:
        return wg_key(value) if value else value


class Peer(StrictModel):
    id: str
    name: str = Field(min_length=1, max_length=64, pattern=r"^[^\x00-\x1f\x7f]+$")
    public_key: str
    address: str
    grants: list[Grant] = Field(max_length=32)

    @field_validator("id")
    @classmethod
    def identifier(cls, value: str) -> str:
        return str(UUID(value))

    _key = field_validator("public_key")(wg_key)

    @field_validator("address")
    @classmethod
    def ip(cls, value: str) -> str:
        return str(ipaddress.IPv4Address(value))


class ServerPlan(StrictModel):
    settings: ServerSettings = Field(default_factory=ServerSettings)
    peers: list[Peer] = Field(default_factory=list, max_length=64)

    @model_validator(mode="after")
    def unique_peers(self):
        for key in ("id", "public_key", "address"):
            values = [getattr(peer, key) for peer in self.peers]
            if len(values) != len(set(values)):
                raise ValueError("Duplicate peer")
        if self.peers:
            iface = ipaddress.IPv4Interface(self.settings.address)
            for peer in self.peers:
                ip = ipaddress.IPv4Address(peer.address)
                if ip not in iface.network or ip in (
                    iface.ip,
                    iface.network.network_address,
                    iface.network.broadcast_address,
                ):
                    raise ValueError("Peer address outside the tunnel pool")
        return self


class AccessRule(StrictModel):
    source: str
    destination: str
    protocol: Literal["tcp", "udp"]
    port: int = Field(ge=1, le=65535)

    @field_validator("source", "destination")
    @classmethod
    def ip(cls, value: str) -> str:
        return str(ipaddress.IPv4Address(value))


class ApplyRequest(StrictModel):
    plan: ServerPlan
    rules: list[AccessRule] = Field(default_factory=list, max_length=2048)
    actor: str = Field(min_length=1, max_length=128)


def allocate_address(plan: ServerPlan) -> str:
    interface = ipaddress.IPv4Interface(plan.settings.address)
    used = {interface.ip, *(ipaddress.IPv4Address(peer.address) for peer in plan.peers)}
    for address in interface.network.hosts():
        if address not in used:
            return str(address)
    raise ValueError("Tunnel address pool is full")
