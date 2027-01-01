#!/usr/bin/env python3

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ..constants import POLICY_ROLE_SLUG_PATTERN
from ..models import CalendarRestrictions, WeeklySchedule, validate_session_policy_zones

BrowserMode = Literal["browser", "router_only", "guard"]
KeywordMatch = Literal["url", "metadata", "text"]
BlockPageStyle = Literal["standard", "large"]


class RoleSessionDefaults(BaseModel):

    session_mode: Literal["per_device", "per_user", "per_user_with_schedule"] = (
        "per_user"
    )
    timeout_minutes: int = Field(default=480, ge=0, le=10080)
    require_reauthentication: bool = True
    allowed_zones: list[str] = Field(default_factory=lambda: ["guest"])
    schedule: WeeklySchedule | None = None
    calendar_restrictions: CalendarRestrictions | None = None
    unauthorized_action: Literal["block", "quarantine", "isolation"] = "quarantine"

    @field_validator("allowed_zones")
    @classmethod
    def validate_zones(cls, value: list[str]) -> list[str]:
        return validate_session_policy_zones(value)


class RoleDefaults(BaseModel):

    browser_mode: BrowserMode = "router_only"
    browser_only_default: bool = False
    keyword_match_default: list[KeywordMatch] = Field(
        default_factory=lambda: ["url", "metadata"]
    )
    block_page_style: BlockPageStyle = "standard"
    guardian_ask: bool = True
    session_policy: RoleSessionDefaults | None = None

    @field_validator("keyword_match_default", mode="after")
    @classmethod
    def _dedupe_match(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(v))


_BROWSER_MODE_RANK = {"router_only": 0, "guard": 1, "browser": 2}


def merge_role_defaults(defaults: list[RoleDefaults]) -> RoleDefaults:
    if not defaults:
        return RoleDefaults()
    if len(defaults) == 1:
        return defaults[0]
    match: list[KeywordMatch] = []
    for d in defaults:
        for m in d.keyword_match_default:
            if m not in match:
                match.append(m)
    return RoleDefaults(
        browser_mode=max(
            (d.browser_mode for d in defaults),
            key=lambda m: _BROWSER_MODE_RANK.get(m, 0),
        ),
        browser_only_default=any(d.browser_only_default for d in defaults),
        keyword_match_default=match or ["url", "metadata"],
        block_page_style=(
            "large"
            if any(d.block_page_style == "large" for d in defaults)
            else "standard"
        ),
        guardian_ask=any(d.guardian_ask for d in defaults),
        session_policy=next(
            (d.session_policy for d in defaults if d.session_policy is not None), None
        ),
    )


class RoleDefinition(BaseModel):

    slug: str = Field(..., pattern=POLICY_ROLE_SLUG_PATTERN)
    name: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)
    builtin: bool = False
    defaults: RoleDefaults = Field(default_factory=RoleDefaults)
    created_by: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RoleCreateRequest(BaseModel):

    slug: str = Field(..., pattern=POLICY_ROLE_SLUG_PATTERN)
    name: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)
    defaults: RoleDefaults = Field(default_factory=RoleDefaults)


class RoleUpdateRequest(BaseModel):

    name: str | None = Field(default=None, min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=500)
    defaults: RoleDefaults | None = None


class RoleCloneRequest(BaseModel):

    slug: str = Field(..., pattern=POLICY_ROLE_SLUG_PATTERN)
    name: str = Field(..., min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=500)
