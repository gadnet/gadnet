#!/usr/bin/env python3
# pylint: disable=no-self-argument

import re
import secrets
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..infrastructure.validation.core.sanitizers import (
    sanitize_device_name as _sanitize_device_name,
)


class User(BaseModel):

    uuid: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., min_length=3, max_length=50)
    full_name: str = Field(..., min_length=1, max_length=100)
    email: str = Field(
        ..., pattern=r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"
    )
    hashed_password: str
    roles: list[str] = Field(default=["user"])
    policy_roles: list[str] = Field(default_factory=list)
    is_active: bool = True
    mobile_devices: list[str] = Field(default=[])
    registered_devices: list[str] = Field(default=[])
    last_login: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("username", mode="before")
    def validate_username(cls, v):
        if not re.match(r"^[a-zA-Z0-9_-]+$", v):
            raise ValueError("Username contains invalid characters")
        return v

    @field_validator("roles", mode="before")
    def validate_roles(cls, v):
        allowed_roles = ["user", "admin", "operator", "viewer"]
        for role in v:
            if role not in allowed_roles:
                raise ValueError(f"Invalid role: {role}")
        return v

    @field_validator("policy_roles", mode="before")
    def validate_policy_roles(cls, v):
        from .constants import POLICY_ROLE_SLUG_PATTERN, POLICY_ROLES_HARD_CAP

        if not v:
            return []
        if not isinstance(v, list | tuple | set):
            return []
        kept: list[str] = []
        for slug in v:
            if not isinstance(slug, str):
                continue
            slug = slug.strip().lower()
            if not re.match(POLICY_ROLE_SLUG_PATTERN, slug):
                continue
            if slug not in kept:
                kept.append(slug)
        return kept[:POLICY_ROLES_HARD_CAP]

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_policy_role(self, slug: str) -> bool:
        return slug in self.policy_roles

    def is_admin(self) -> bool:
        return self.has_role("admin")


class AuthRequest(BaseModel):

    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(...)
    certificate: str | None = None
    device_fingerprint: str | None = None
    webauthn_response: dict[str, Any] | None = None

    @field_validator("password", mode="after")
    @classmethod
    def validate_password_length(cls, v):
        from ..core.config import get_config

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


class UnlockRequest(BaseModel):

    pin: str | None = Field(
        None,
        min_length=4,
        max_length=8,
        pattern=r"^\d+$",
        description="PIN for certificate-based authentication unlock",
    )

    credential_id: str | None = Field(
        None, description="Base64-encoded WebAuthn credential ID"
    )
    client_data_json: str | None = Field(
        None, description="Base64-encoded clientDataJSON from WebAuthn assertion"
    )
    authenticator_data: str | None = Field(
        None, description="Base64-encoded authenticatorData from WebAuthn assertion"
    )
    signature: str | None = Field(
        None, description="Base64-encoded signature from WebAuthn assertion"
    )


class SecureDeviceRequest(BaseModel):

    device_name: str = Field(
        ..., min_length=1, max_length=100, pattern=r"^[a-zA-Z0-9\s\-_\.]+$"
    )
    device_type: str = Field(
        ..., pattern=r"^(mobile|desktop|tablet|iot|server|router|unknown)$"
    )
    mac_address: str | None = Field(
        None, pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"
    )
    zone: str | None = Field(None, pattern=r"^(trusted|guest|iot|isolated)$")

    @field_validator("device_name", mode="before")
    def validate_device_name(cls, v):
        return _sanitize_device_name(v)


class UserInfo(BaseModel):

    username: str
    roles: list[str]
    email: str
    is_active: bool


class TokenResponse(BaseModel):

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserInfo


class Device(BaseModel):

    device_id: str = Field(..., min_length=10, max_length=100)
    mac_address: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    device_name: str = Field(
        ..., min_length=1, max_length=64
    )
    device_type: str = Field(default="unknown")
    owner_username: str = Field(..., min_length=3, max_length=50)
    owner_uuid: str | None = Field(
        default=None
    )
    public_key: str | None = None
    device_fingerprint: str = Field(
        ..., min_length=16, max_length=128, pattern=r"^[a-fA-F0-9]+$"
    )
    allowed_zones: list[str] = Field(default=["guest"])
    is_active: bool = True
    is_trusted: bool = False
    registration_date: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_used: datetime | None = None
    last_ip: str | None = None

    @field_validator("device_id", mode="before")
    def validate_device_id(cls, v):
        if not re.match(r"^[a-zA-Z0-9_-]+$", v):
            raise ValueError("Device ID contains invalid characters")
        return v

    @field_validator("allowed_zones", mode="before")
    def validate_zones(cls, v):
        from api.infrastructure.validation.validators.unified import validate_zone

        validated = []
        for zone in v:
            result = validate_zone(zone)
            if result is None:
                raise ValueError(f"Invalid zone: {zone}")
            validated.append(result)
        return validated


class MobileDevice(Device):

    totp_secret: str
    webauthn_credentials: list[dict[str, Any]] = Field(default=[])
    push_token: str | None = None


class Session(BaseModel):

    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    device_id: str | None = None
    ip_address: str
    user_agent: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_activity: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    is_active: bool = True
    session_type: str = "web"

    @field_validator("expires_at", mode="before")
    def validate_expires_at(cls, v, info):
        if v is None and info.data.get("created_at"):
            return info.data["created_at"] + timedelta(hours=8)
        return v


class DeviceSession(BaseModel):

    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_uuid: str | None = Field(
        default=None,
        description="Device UUID - permanent identifier embedded in certificate SAN (urn:gadnet:device:{uuid})",
    )
    mac_address: str | None = Field(
        default=None,
        description="MAC address - for logging and legacy compatibility only",
    )
    username: str
    zone: str
    ip_address: str
    start_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    last_activity: datetime = Field(default_factory=lambda: datetime.now(UTC))
    is_active: bool = True

    @property
    def device_identifier(self) -> str:
        if self.device_uuid:
            return f"device:{self.device_uuid}"
        if self.mac_address:
            return f"mac:{self.mac_address}"
        return f"session:{self.session_id}"


class AuthorizationToken(BaseModel):

    token_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_mac: str
    device_ip: str
    device_hostname: str
    requested_zone: str = "guest"
    token_value: str = Field(default_factory=lambda: str(uuid.uuid4()).replace("-", ""))
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC) + timedelta(minutes=10)
    )
    used_at: datetime | None = None
    authorized_by: str | None = None
    is_used: bool = False

    @property
    def is_expired(self) -> bool:
        return datetime.now(UTC) > self.expires_at

    @property
    def is_valid(self) -> bool:
        return not self.is_used and not self.is_expired


class DevicePolicy(BaseModel):

    policy_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_mac: str
    device_name: str
    username: str
    allowed_zones: list[str] = Field(default=["guest"])
    session_duration_hours: int = Field(default=8, ge=1, le=168)
    auto_approve: bool = False
    require_approval: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_modified: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str


class WebAuthnCredential(BaseModel):

    credential_id: str
    public_key: str
    sign_count: int = 0
    user_id: str = (
        ""
    )
    account_uuid: str | None = None
    device_id: str | None = None
    name: str = "Biometric Authenticator"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_used: datetime | None = None
    is_active: bool = True

    algorithm: int = (
        -7
    )
    algorithm_hash: str | None = None
    public_key_hash: str | None = None
    authenticator_attachment: str | None = None

    device_name: str = "Biometric Authenticator"
    device_type: str = (
        "platform"
    )
    device_mac: str | None = None
    aaguid: str | None = None
    transports: list[str] | None = None

    backup_eligible: bool = False
    backup_state: bool = False

    user_agent: str | None = None
    device_fingerprint: str | None = None

    is_primary: bool = False
    transfer_pending: bool = False
    transferred_from: str | None = None

    @property
    def credential_name(self) -> str:
        return self.name

    def to_dict(self) -> dict[str, Any]:
        data = self.model_dump()
        if isinstance(data.get("created_at"), datetime):
            data["created_at"] = data["created_at"].isoformat()
        if isinstance(data.get("last_used"), datetime):
            data["last_used"] = (
                data["last_used"].isoformat() if data["last_used"] else None
            )
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WebAuthnCredential":
        if isinstance(data.get("created_at"), str):
            data["created_at"] = datetime.fromisoformat(
                data["created_at"].replace("Z", "+00:00")
            )
        if isinstance(data.get("last_used"), str) and data["last_used"]:
            data["last_used"] = datetime.fromisoformat(
                data["last_used"].replace("Z", "+00:00")
            )
        if data.get("device_name") in (None, "Biometric Authenticator") and data.get(
            "name"
        ) not in (None, "Biometric Authenticator"):
            data["device_name"] = data["name"]
        return cls(**data)


class AuthAttempt(BaseModel):

    model_config = ConfigDict(extra="forbid")

    attempt_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str
    ip_address: str
    user_agent: str | None = None
    auth_method: str
    success: bool
    failure_reason: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    device_fingerprint: str | None = None
    user_uuid: str | None = None
    additional_context: dict[str, Any] | None = None


class QRSetupRequest(BaseModel):

    request_id: str = Field(default_factory=lambda: secrets.token_urlsafe(32))
    device_info: dict[str, Any]
    ip_address: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC) + timedelta(minutes=5)
    )
    completed: bool = False

    @property
    def is_expired(self) -> bool:
        return datetime.now(UTC) > self.expires_at


def _default_schedule_timezone() -> str:
    try:
        from ..core.config import _get_system_value

        return _get_system_value("TIMEZONE", "Europe/Warsaw", str)
    except Exception:
        return "Europe/Warsaw"


class TimeRange(BaseModel):

    start: str = Field(..., pattern=r"^([0-1][0-9]|2[0-3]):[0-5][0-9]$")
    end: str = Field(..., pattern=r"^([0-1][0-9]|2[0-3]):[0-5][0-9]$")

    @field_validator("end")
    @classmethod
    def validate_end_after_start(cls, v, info):
        if "start" in info.data:
            start_parts = info.data["start"].split(":")
            end_parts = v.split(":")
            start_minutes = int(start_parts[0]) * 60 + int(start_parts[1])
            end_minutes = int(end_parts[0]) * 60 + int(end_parts[1])

            if end_minutes <= start_minutes:
                raise ValueError("End time must be after start time")
        return v


class WeeklySchedule(BaseModel):

    monday: list[TimeRange] = Field(default=[])
    tuesday: list[TimeRange] = Field(default=[])
    wednesday: list[TimeRange] = Field(default=[])
    thursday: list[TimeRange] = Field(default=[])
    friday: list[TimeRange] = Field(default=[])
    saturday: list[TimeRange] = Field(default=[])
    sunday: list[TimeRange] = Field(default=[])
    timezone: str = Field(default_factory=_default_schedule_timezone)

    @field_validator(
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
        mode="before",
    )
    @classmethod
    def _accept_legacy_string_format(cls, v):
        if not isinstance(v, list):
            return v
        converted: list = []
        for item in v:
            if isinstance(item, str) and "-" in item:
                start, _, end = item.partition("-")
                converted.append({"start": start.strip(), "end": end.strip()})
            else:
                converted.append(item)
        return converted

    @field_validator("timezone")
    @classmethod
    def validate_timezone(cls, v):
        try:
            import pytz

            pytz.timezone(v)
        except (pytz.exceptions.UnknownTimeZoneError, KeyError, AttributeError):
            raise ValueError(f"Invalid timezone: {v}")
        return v

    def is_active(self, check_time: datetime | None = None) -> bool:
        from ..scheduling.schedule_validator import ScheduleValidator

        allowed, _reason = ScheduleValidator.is_access_allowed(
            schedule=self,
            calendar_restrictions=None,
            check_time=check_time,
        )
        return allowed


class DateRange(BaseModel):

    start_date: date
    end_date: date

    @field_validator("end_date")
    @classmethod
    def validate_end_after_start(cls, v, info):
        if "start_date" in info.data and v < info.data["start_date"]:
            raise ValueError("End date must be after or equal to start date")
        return v


class CalendarRestrictions(BaseModel):

    allowed_dates: list[DateRange] = Field(default=[])

    blocked_dates: list[date] = Field(default=[])

    respect_holidays: bool = False
    holiday_calendar: str | None = Field(default="PL", pattern=r"^(PL|EU|US|GB|DE|FR)$")

    @field_validator("blocked_dates")
    @classmethod
    def validate_blocked_dates(cls, v):
        return sorted(list(set(v)))


def validate_session_policy_zones(zones: list[str]) -> list[str]:
    from api.core.config import get_config
    from api.infrastructure.validation.validators.unified import validate_zone
    from api.network.zones.models import canonical_zone_id

    allowed = list(get_config().network.allowed_zones() - {"admin"})
    validated: list[str] = []
    for zone in zones:
        normalized = validate_zone(zone, allowed_zones=allowed)
        if normalized is None:
            raise ValueError(f"Invalid zone: {zone}")
        normalized = canonical_zone_id(normalized)
        if normalized not in validated:
            validated.append(normalized)
    return validated


class UserSessionPolicy(BaseModel):

    policy_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    username: str = Field(..., min_length=3, max_length=50)
    device_mac: str | None = Field(
        None,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Optional - modern devices randomize MAC addresses for privacy",
    )
    device_name: str = Field(
        ..., min_length=1, max_length=64
    )

    session_mode: Literal[
        "disabled", "per_device", "per_user", "per_user_with_schedule"
    ] = "per_device"

    timeout_minutes: int = Field(default=480, ge=0, le=10080)
    require_reauthentication: bool = True

    allowed_zones: list[str] = Field(default=["guest"])

    schedule: WeeklySchedule | None = None
    calendar_restrictions: CalendarRestrictions | None = None

    unauthorized_action: Literal["block", "quarantine", "isolation"] = "quarantine"

    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    created_by: str
    is_active: bool = True

    @field_validator("allowed_zones")
    @classmethod
    def validate_zones(cls, v: list[str]) -> list[str]:
        return validate_session_policy_zones(v)


class ActiveUserSession(BaseModel):

    session_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_mac: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    username: str
    windows_username: str | None = None

    zone: str
    ip_address: str
    login_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_heartbeat: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None

    policy_id: str

    is_active: bool = True

    @property
    def is_expired(self) -> bool:
        if self.expires_at:
            return datetime.now(UTC) > self.expires_at
        return False

    @property
    def heartbeat_expired(self) -> bool:
        return datetime.now(UTC) > (self.last_heartbeat + timedelta(minutes=10))


class UserContextLoginRequest(BaseModel):

    device_mac: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    username: str = Field(..., min_length=3, max_length=50)
    windows_username: str | None = Field(None, max_length=50)

    certificate: str | None = None
    token: str | None = None

    ip_address: str
    hostname: str | None = None
    device_fingerprint: str | None = None


class UserContextHeartbeatRequest(BaseModel):

    device_mac: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    session_id: str


class UserContextLogoutRequest(BaseModel):

    device_mac: str = Field(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")
    session_id: str | None = None
