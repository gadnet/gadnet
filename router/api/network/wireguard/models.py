from __future__ import annotations

import base64
import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator


def wg_key(value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise ValueError("Invalid WireGuard key") from exc
    if len(raw) != 32 or not any(raw):
        raise ValueError("WireGuard keys must be nonzero 32-byte values")
    return value


class WireGuardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    scope: Literal["all", "selected"] = "selected"
    users: list[str] = Field(default_factory=list, max_length=256)
    devices: list[str] = Field(default_factory=list, max_length=1024)
    private_key: SecretStr | None = None
    preshared_key: SecretStr | None = None
    clear_preshared_key: bool = Field(default=False, exclude=True)
    peer_public_key: str = ""
    endpoint_ip: str = ""
    endpoint_port: int = Field(default=51820, ge=1, le=65535)
    address: str = ""
    mtu: int = Field(default=1380, ge=1280, le=1420)
    keepalive: int = Field(default=25, ge=0, le=120)

    @field_validator("private_key", "preshared_key")
    @classmethod
    def validate_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            wg_key(value.get_secret_value())
        return value

    @field_validator("peer_public_key")
    @classmethod
    def validate_peer(cls, value: str) -> str:
        return wg_key(value) if value else value

    @field_validator("endpoint_ip")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        if not value:
            return value
        address = ipaddress.IPv4Address(value)
        if not address.is_global:
            raise ValueError("Use a public IPv4 endpoint address, not a hostname")
        return str(address)

    @field_validator("address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        if not value:
            return value
        address = ipaddress.IPv4Interface(value)
        if (
            address.ip.is_unspecified
            or address.ip.is_multicast
            or address.ip.is_loopback
        ):
            raise ValueError("Invalid tunnel IPv4 address")
        return str(address)

    @field_validator("devices")
    @classmethod
    def validate_devices(cls, values: list[str]) -> list[str]:
        result = set()
        for value in values:
            value = value.lower().replace("-", ":")
            if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value):
                raise ValueError("Invalid device MAC address")
            if int(value[:2], 16) & 1:
                raise ValueError("A device MAC must be unicast")
            result.add(value)
        return sorted(result)

    @field_validator("users")
    @classmethod
    def validate_users(cls, values: list[str]) -> list[str]:
        if any(not v or len(v) > 128 or any(ord(c) < 32 for c in v) for v in values):
            raise ValueError("Invalid user name")
        return sorted(set(values))

    def public(self) -> dict:
        value = self.model_dump(exclude={"private_key", "preshared_key"})
        value["has_private_key"] = self.private_key is not None
        value["has_preshared_key"] = self.preshared_key is not None
        return value

    def stored(self) -> dict:
        value = self.model_dump(exclude={"private_key", "preshared_key"})
        value["private_key"] = (
            self.private_key.get_secret_value() if self.private_key else None
        )
        value["preshared_key"] = (
            self.preshared_key.get_secret_value() if self.preshared_key else None
        )
        return value

    def ready(self) -> None:
        if self.enabled and not all(
            (self.private_key, self.peer_public_key, self.endpoint_ip, self.address)
        ):
            raise ValueError("Complete the tunnel address, endpoint and keys first")


class KernelPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    config: WireGuardConfig
    macs: list[str] = Field(default_factory=list, max_length=4096)

    @field_validator("macs")
    @classmethod
    def validate_macs(cls, values: list[str]) -> list[str]:
        return WireGuardConfig.validate_devices(values)

    def stored(self) -> dict:
        return {"config": self.config.stored(), "macs": self.macs}
