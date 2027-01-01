from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..core.config import _get_system_value
from ..network.address_ranges import PRIVATE_IPV4_NETWORKS
from .remote_identity import IDENTITY_KIND, IDENTITY_REQUIRED, IdentityPin

RESOURCE_PREFIX = "browser:remote:resource:"
SETTINGS_KEY = "browser:remote:settings"
TRANSPORT_KEY = "browser:remote:transport"

LOOPBACK_HOST = "127.0.0.1"
_DEFAULT_RELAY_URL = "wss://updates.gadnet.pl/remote/v1"
_RELAY_URL_MAX = 256
_PACKAGE_RE = r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$"
EXCLUDED_ZONES = frozenset({"admin", "isolation"})


def _int_setting(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(_get_system_value(name, default, int))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(value, hi))


def normalise_relay_url(value: object) -> str | None:
    from urllib.parse import urlsplit

    if not isinstance(value, str):
        return None
    text = value.strip().rstrip("/")
    if not text or len(text) > _RELAY_URL_MAX or any(c in text for c in '"$`\\@'):
        return None
    if any(c.isspace() or ord(c) < 32 or ord(c) > 126 for c in text):
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "wss" or not parts.hostname or "@" in parts.netloc:
        return None
    if parts.query or parts.fragment or "?" in text or "#" in text:
        return None
    if port == 0:
        return None
    return text


def relay_url() -> str:
    value = _get_system_value("BROWSER_REMOTE_RELAY_URL", _DEFAULT_RELAY_URL)
    return normalise_relay_url(value) or _DEFAULT_RELAY_URL


def registration_url(relay: str | None = None) -> str:
    return "https://" + (relay or relay_url())[len("wss://") :] + "/register"


def max_streams() -> int:
    return _int_setting("BROWSER_REMOTE_MAX_STREAMS", 64, 1, 512)


def streams_per_app() -> int:
    return _int_setting("BROWSER_REMOTE_STREAMS_PER_APP", 8, 1, 64)


def stream_max_seconds() -> int:
    return _int_setting("BROWSER_REMOTE_STREAM_MAX_SECONDS", 3600, 60, 3600)


def sensitive_session_seconds() -> int:
    return _int_setting("BROWSER_REMOTE_SENSITIVE_SESSION_SECONDS", 900, 60, 3600)


def idle_seconds() -> int:
    return _int_setting("BROWSER_REMOTE_IDLE_SECONDS", 900, 60, 3600)


def probe_timeout_seconds() -> int:
    return _int_setting("BROWSER_REMOTE_PROBE_TIMEOUT_SECONDS", 6, 2, 30)


def snapshot_ttl_seconds() -> int:
    return _int_setting("BROWSER_REMOTE_SNAPSHOT_TTL_SECONDS", 2, 1, 60)


def recheck_failure_ticks() -> int:
    return _int_setting("BROWSER_REMOTE_RECHECK_FAILURE_TICKS", 2, 1, 5)


def device_grant_max_hours() -> int:
    return _int_setting("BROWSER_REMOTE_DEVICE_GRANT_MAX_HOURS", 24, 1, 168)


def mux_streams() -> int:
    return _int_setting("BROWSER_REMOTE_MUX_STREAMS", 32, 1, 128)


def mux_window_bytes() -> int:
    return _int_setting("BROWSER_REMOTE_MUX_WINDOW_BYTES", 262144, 65536, 4194304)


class RemoteSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requested_enabled: bool = False
    relay_url: str = Field(default_factory=relay_url)
    unlock_minutes: int = Field(default=30, ge=1, le=60)
    sensitive_unlock_minutes: int = Field(default=5, ge=1, le=15)

    @field_validator("relay_url")
    @classmethod
    def configured_relay_only(cls, value: str) -> str:
        if value != relay_url():
            raise ValueError("The relay URL is set in system.conf")
        return value

    @model_validator(mode="after")
    def sensitive_is_shorter(self) -> RemoteSettings:
        if self.sensitive_unlock_minutes > self.unlock_minutes:
            raise ValueError("Sensitive access cannot outlast ordinary access")
        return self


class ResourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=1, max_length=80)
    device_mac: str = Field(pattern=r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
    service: Literal["https", "http", "ssh", "sftp", "rdp", "vnc", "smb", "tcp"]
    port: int = Field(ge=1, le=65535, strict=True)
    users: list[str] = Field(min_length=1, max_length=64)
    enabled: bool = False
    sensitive: bool = True
    expires_at: datetime | None = None
    identity: IdentityPin | None = None
    extra_ports: list[int] = Field(default_factory=list, max_length=7)
    native_access: bool = False
    allowed_packages: list[str] = Field(default_factory=list, max_length=8)
    device_grant_hours: int = Field(default=8, ge=1, le=168, strict=True)

    @field_validator("label")
    @classmethod
    def clean_label(cls, value: str) -> str:
        value = value.strip()
        if not value or any(ord(c) < 32 for c in value):
            raise ValueError("Invalid resource name")
        return value

    @field_validator("device_mac")
    @classmethod
    def normalise_mac(cls, value: str) -> str:
        return value.lower()

    @field_validator("users")
    @classmethod
    def unique_users(cls, value: list[str]) -> list[str]:
        import re

        if any(not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{2,49}", u) for u in value):
            raise ValueError("Invalid username")
        return sorted(set(value))

    @field_validator("expires_at")
    @classmethod
    def aware_expiry(cls, value: datetime | None) -> datetime | None:
        if value is not None:
            if value.tzinfo is None or value <= datetime.now(UTC):
                raise ValueError("Expiry must be a future date with a timezone")
        return value

    @field_validator("extra_ports")
    @classmethod
    def exact_ports(cls, value: list[int]) -> list[int]:
        if any(type(p) is not int or not 1 <= p <= 65535 for p in value):
            raise ValueError("Invalid port")
        return sorted(set(value))

    @field_validator("allowed_packages")
    @classmethod
    def android_packages(cls, value: list[str]) -> list[str]:
        import re

        value = [v.strip() for v in value]
        if any(len(v) > 128 or not re.fullmatch(_PACKAGE_RE, v) for v in value):
            raise ValueError("Invalid Android application id")
        return sorted(set(value))

    @model_validator(mode="after")
    def native_access_fits(self) -> ResourceInput:
        if self.port in self.extra_ports:
            self.extra_ports = [p for p in self.extra_ports if p != self.port]
        if not self.native_access:
            if self.extra_ports or self.allowed_packages:
                raise ValueError("Further ports and apps need phone app access")
            return self
        if self.sensitive:
            raise ValueError("A sensitive resource cannot be opened by phone apps")
        if not self.allowed_packages:
            raise ValueError("Name the phone apps that may use this access")
        if self.device_grant_hours > device_grant_max_hours():
            raise ValueError("The device grant is longer than system.conf allows")
        return self

    @model_validator(mode="after")
    def identity_fits_service(self) -> ResourceInput:
        expected = IDENTITY_KIND.get(self.service)
        if self.identity is not None and self.identity.kind != expected:
            raise ValueError("The saved device identity does not fit this service")
        if self.identity is None and self.service in IDENTITY_REQUIRED:
            raise ValueError("Read the device's SSH host key before saving")
        return self


class IdentityProbeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device_mac: str = Field(pattern=r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
    service: Literal["https", "ssh", "sftp"]
    port: int = Field(ge=1, le=65535, strict=True)

    @field_validator("device_mac")
    @classmethod
    def normalise_mac(cls, value: str) -> str:
        return value.lower()


def resource_ports(record: dict) -> list[int]:
    extra = (record.get("extra_ports") or []) if record.get("native_access") else []
    return sorted({int(record["port"]), *(int(p) for p in extra)})


def resource_key(resource_id: str) -> str:
    return RESOURCE_PREFIX + str(UUID(resource_id))


def safe_target(address: str, router_addresses: set[str]) -> bool:
    try:
        ip = ipaddress.IPv4Address(address)
        lan = any(ip in network for network in PRIVATE_IPV4_NETWORKS)
        return lan and str(ip) not in router_addresses
    except ValueError:
        return False


async def get_settings() -> RemoteSettings:
    from ..core.database import db

    data = await db.get(SETTINGS_KEY)
    if isinstance(data, dict):
        data = {k: v for k, v in data.items() if k != "relay_url"}
    return RemoteSettings.model_validate(data or {})


async def list_resources() -> list[dict]:
    from ..core.database import db

    result = []
    for key in sorted(await db.keys(RESOURCE_PREFIX + "*") or []):
        record = await db.get(key)
        if isinstance(record, dict):
            result.append(record)
    return result
