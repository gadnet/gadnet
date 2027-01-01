from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

from ...auth.models import WeeklySchedule
from ...infrastructure.validation.validators.unified import validate_mac_address
from . import sets

InternetMode = Literal["allow_all", "allowlist", "block_all", "games_vod"]
InternetScope = Literal["zone", "role", "user", "device"]

SCOPE_RANK: dict[str, int] = {"zone": 1, "role": 2, "user": 3, "device": 4}

MAX_RULES = 300
MAX_PROFILES = 64
MAX_DNS_LISTS = 16
_LIST_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_ZONE_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")
_ID_RE = re.compile(r"^[0-9a-f]{16}$")
TEMPLATE_ID_PATTERN = r"^[a-z][a-z0-9-]{0,47}$"
_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")


class InternetDestinationPreview(BaseModel):

    verdict: Literal["allowed", "blocked", "unknown"]
    reason: Literal[
        "zone_off",
        "rule_blocks",
        "profile_matches",
        "outside_profiles",
        "no_restriction",
        "unavailable",
    ]
    rule_id: str | None = None
    profile_id: str | None = None


class InternetPreviewResponse(BaseModel):

    success: bool
    mode: Literal["allow_all", "allowlist", "block_all"]
    rule_id: str | None
    profiles: list[str]
    destination: InternetDestinationPreview | None = None


def _new_id() -> str:
    return uuid.uuid4().hex[:16]


class InternetProfile(BaseModel):

    profile_id: str = Field(default_factory=_new_id)
    template_id: str | None = Field(default=None, pattern=TEMPLATE_ID_PATTERN)
    name: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=300)
    domains: list[str] = Field(default_factory=list)
    dns_lists: list[str] = Field(default_factory=list, max_length=MAX_DNS_LISTS)
    cidrs: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = None

    @field_validator("dns_lists")
    @classmethod
    def _dns_lists(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for item in v:
            lid = str(item).strip()
            if not _LIST_ID_RE.fullmatch(lid):
                raise ValueError(f"Invalid list id: {item!r}")
            if lid not in out:
                out.append(lid)
        return out

    @field_validator("profile_id")
    @classmethod
    def _profile_id(cls, v: str) -> str:
        if not _ID_RE.fullmatch(v):
            raise ValueError("profile_id must be 16 hex characters")
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v or any(ord(c) < 32 for c in v):
            raise ValueError("Invalid profile name")
        return v

    @field_validator("domains", mode="before")
    @classmethod
    def _domains(cls, v: object) -> list[str]:
        return sets.normalise_domains(v if isinstance(v, list) else [])

    @field_validator("cidrs", mode="before")
    @classmethod
    def _cidrs(cls, v: object) -> list[str]:
        return sets.normalise_cidrs(v if isinstance(v, list) else [])

    @field_validator("ports", mode="before")
    @classmethod
    def _ports(cls, v: object) -> list[int]:
        return sets.normalise_ports(v if isinstance(v, list) else [])


class InternetRule(BaseModel):

    rule_id: str = Field(default_factory=_new_id)
    scope: InternetScope
    target: str
    mode: InternetMode
    profiles: list[str] = Field(default_factory=list, max_length=MAX_PROFILES)
    services: list[str] = Field(default_factory=list, max_length=64)
    schedule: WeeklySchedule | None = None
    learn: bool = False
    enabled: bool = True
    note: str = Field(default="", max_length=200)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = None

    @field_validator("rule_id")
    @classmethod
    def _rule_id(cls, v: str) -> str:
        if not _ID_RE.fullmatch(v):
            raise ValueError("rule_id must be 16 hex characters")
        return v

    @field_validator("profiles")
    @classmethod
    def _profiles(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for item in v:
            pid = str(item).strip().lower()
            if not _ID_RE.fullmatch(pid):
                raise ValueError(f"Invalid profile id: {item!r}")
            if pid not in out:
                out.append(pid)
        return out

    @field_validator("services")
    @classmethod
    def _services(cls, values: list[str]) -> list[str]:
        if any(not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", value) for value in values):
            raise ValueError("Invalid Games/VOD service id")
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def _target(self) -> InternetRule:
        if self.scope == "device":
            mac = validate_mac_address(str(self.target or "").strip().lower())
            if not mac:
                raise ValueError("A device rule targets a device MAC address")
            self.target = mac
        elif self.scope == "zone":
            if not _ZONE_RE.fullmatch(str(self.target or "")):
                raise ValueError("A zone rule needs a valid zone id")
        elif not _NAME_RE.fullmatch(str(self.target or "")):
            raise ValueError(f"A {self.scope} rule needs a valid target")
        if self.mode == "games_vod":
            if self.scope != "device" or not self.enabled:
                raise ValueError("Games and VOD requires an enabled device rule")
            if not self.profiles and not self.services:
                raise ValueError("Choose at least one games or VOD profile")
            self.services = list(dict.fromkeys(self.services))
        else:
            self.services = []
        if self.mode not in ("allowlist", "games_vod"):
            self.profiles = []
        return self

    @property
    def key(self) -> tuple[str, str]:
        return (self.scope, self.target)


class InternetPolicy(BaseModel):

    profiles: list[InternetProfile] = Field(
        default_factory=list, max_length=MAX_PROFILES
    )
    rules: list[InternetRule] = Field(default_factory=list, max_length=MAX_RULES)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = None
    _unknown_entries: int = PrivateAttr(default=0)

    @model_validator(mode="after")
    def _consistent(self) -> InternetPolicy:
        profile_ids: set[str] = set()
        for profile in self.profiles:
            if profile.profile_id in profile_ids:
                raise ValueError(f"Duplicate profile id {profile.profile_id}")
            profile_ids.add(profile.profile_id)
        seen: set[tuple[str, str]] = set()
        ids: set[str] = set()
        for rule in self.rules:
            if rule.key in seen:
                raise ValueError(f"More than one rule for {rule.scope} {rule.target}")
            if rule.rule_id in ids:
                raise ValueError(f"Duplicate rule id {rule.rule_id}")
            missing = [p for p in rule.profiles if p not in profile_ids]
            if missing:
                raise ValueError(f"Unknown profile(s): {', '.join(missing)}")
            seen.add(rule.key)
            ids.add(rule.rule_id)
        return self

    def rule_for(self, scope: str, target: str) -> InternetRule | None:
        for rule in self.rules:
            if rule.key == (scope, target):
                return rule
        return None

    def profile(self, profile_id: str) -> InternetProfile | None:
        for profile in self.profiles:
            if profile.profile_id == profile_id:
                return profile
        return None


@dataclass(frozen=True)
class RulePrecondition:
    scope: str
    target: str
    rule: dict | None
    profiles: dict[str, dict]


class InternetRuleInput(BaseModel):

    scope: InternetScope
    target: str = Field(..., max_length=64)
    mode: InternetMode
    profiles: list[str] = Field(default_factory=list, max_length=MAX_PROFILES)
    services: list[str] = Field(default_factory=list, max_length=64)
    schedule: WeeklySchedule | None = None
    learn: bool = False
    enabled: bool = True
    note: str = Field(default="", max_length=200)
    _precondition: RulePrecondition | None = PrivateAttr(default=None)


class InternetProfileInput(BaseModel):

    template_id: str | None = Field(default=None, pattern=TEMPLATE_ID_PATTERN)
    name: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=300)
    domains: list[str] = Field(default_factory=list)
    dns_lists: list[str] = Field(default_factory=list, max_length=MAX_DNS_LISTS)
    cidrs: list[str] = Field(default_factory=list)
    ports: list[int | str] = Field(default_factory=list)


__all__ = [
    "MAX_PROFILES",
    "MAX_RULES",
    "SCOPE_RANK",
    "InternetMode",
    "InternetPolicy",
    "InternetProfile",
    "InternetProfileInput",
    "InternetRule",
    "InternetRuleInput",
    "InternetScope",
]
