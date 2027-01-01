#!/usr/bin/env python3

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class VoiceAction(str, Enum):

    BLOCK_DEVICE = "block_device"
    UNBLOCK_DEVICE = "unblock_device"
    BLOCK_USER = "block_user"
    UNBLOCK_USER = "unblock_user"
    MOVE_DEVICE_ZONE = "move_device_zone"
    BLOCK_DNS_CATEGORY = "block_dns_category"
    UNBLOCK_DNS_CATEGORY = "unblock_dns_category"
    PAUSE_INTERNET = "pause_internet"
    RESUME_INTERNET = "resume_internet"
    SET_POLICY_PROFILE = "set_policy_profile"
    GET_STATUS = "get_status"


class ParsedVoiceCommand(BaseModel):

    model_config = ConfigDict(extra="forbid", str_max_length=256)

    action: VoiceAction
    target: str | None = Field(default=None, description="Device name, username, or IP")
    category: str | None = Field(
        default=None, description="App / DNS category e.g. youtube, gaming, adult"
    )
    zone: str | None = Field(
        default=None, description="Network zone name e.g. iot, guest, lan, isolation"
    )
    profile: str | None = Field(
        default=None, description="Security policy profile e.g. strict, full_protection"
    )
    duration_minutes: int | None = Field(
        default=None,
        ge=1,
        le=1440,
        strict=True,
        description="Duration in minutes for temporary rules",
    )


QWEN_GBNF_GRAMMAR = r"""
root ::= "{" ws "\"action\":" ws action ("," ws "\"target\":" ws string)? ("," ws "\"category\":" ws string)? ("," ws "\"zone\":" ws string)? ("," ws "\"profile\":" ws string)? ("," ws "\"duration_minutes\":" ws integer)? ws "}"
action ::= "\"unknown\"" | "\"block_device\"" | "\"unblock_device\"" | "\"block_user\"" | "\"unblock_user\"" | "\"move_device_zone\"" | "\"block_dns_category\"" | "\"unblock_dns_category\"" | "\"pause_internet\"" | "\"resume_internet\"" | "\"set_policy_profile\"" | "\"get_status\""
string ::= "\"" ([^"\\] | "\\" (["\\/bfnrt] | "u" [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F]))* "\""
integer ::= [0-9]+
ws ::= [ \t\n\r]*
"""
