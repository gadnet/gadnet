from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

from ...auth.models import WeeklySchedule
from ..dns_filter.device_keys import normalize_device_key

AIAccessMode = Literal["block_all", "allow_all", "allow_selected"]
AIRuleScope = Literal["all", "zone", "role", "user", "device"]

SCOPE_RANK: dict[str, int] = {"all": 0, "zone": 1, "role": 2, "user": 3, "device": 4}

_TARGET_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
MAX_RULES = 200


class AIAccessRule(BaseModel):

    rule_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    scope: AIRuleScope
    target: str | None = None
    mode: AIAccessMode
    services: list[str] = Field(default_factory=list, max_length=200)
    schedule: WeeklySchedule | None = None
    enabled: bool = True
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = None

    @field_validator("rule_id")
    @classmethod
    def _rule_id(cls, v: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{16}", v):
            raise ValueError("rule_id must be 16 hex characters")
        return v

    @field_validator("services")
    @classmethod
    def _services(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for item in v:
            sid = str(item).strip().lower()
            if not _SERVICE_RE.fullmatch(sid):
                raise ValueError(f"Invalid service id: {item!r}")
            if sid not in out:
                out.append(sid)
        return out

    @model_validator(mode="after")
    def _target(self) -> AIAccessRule:
        if self.scope == "all":
            if self.target:
                raise ValueError("A rule for everyone names no target")
            return self
        if self.scope == "device":
            key = normalize_device_key(self.target)
            if key is None:
                raise ValueError("A device rule targets a device MAC or uuid")
            self.target = key
        elif not self.target or not _TARGET_RE.fullmatch(self.target):
            raise ValueError(f"A {self.scope} rule needs a valid target")
        if self.mode != "allow_selected":
            self.services = []
        return self

    @property
    def key(self) -> tuple[str, str]:
        return (self.scope, self.target or "")


class AIAccessPolicy(BaseModel):

    rules: list[AIAccessRule] = Field(default_factory=list, max_length=MAX_RULES)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_by: str | None = None
    _unknown_entries: int = PrivateAttr(default=0)

    @model_validator(mode="after")
    def _one_rule_per_target(self) -> AIAccessPolicy:
        seen: set[tuple[str, str]] = set()
        ids: set[str] = set()
        for rule in self.rules:
            if rule.key in seen:
                raise ValueError(
                    f"More than one rule for {rule.scope} {rule.target or ''}".strip()
                )
            if rule.rule_id in ids:
                raise ValueError(f"Duplicate rule id {rule.rule_id}")
            seen.add(rule.key)
            ids.add(rule.rule_id)
        return self

    def rule_for(self, scope: str, target: str | None) -> AIAccessRule | None:
        for rule in self.rules:
            if rule.key == (scope, target or ""):
                return rule
        return None


class AIAccessRuleInput(BaseModel):

    scope: AIRuleScope
    target: str | None = Field(default=None, max_length=128)
    mode: AIAccessMode
    services: list[str] = Field(default_factory=list, max_length=200)
    schedule: WeeklySchedule | None = None
    enabled: bool = True


__all__ = [
    "MAX_RULES",
    "SCOPE_RANK",
    "AIAccessMode",
    "AIAccessPolicy",
    "AIAccessRule",
    "AIAccessRuleInput",
    "AIRuleScope",
]
