import uuid
from enum import Enum

from pydantic import BaseModel, Field

PUSH_PROTECTION_RULE_PREFIX = "push_protection_rule:"


class CorrelationType(str, Enum):
    UDP_VOICE = "udp_voice"
    TCP_CHAT = "tcp_chat"
    PERSON_CALL = "person_call"
    NONE = "none"


class RuleAction(str, Enum):
    PUSH_ALERT = "push_alert"
    BLOCK = "block"


class PushProtectionRule(BaseModel):
    rule_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(default=None, max_length=500)
    trigger_domain: str = Field(..., min_length=3, max_length=255)
    correlation_type: CorrelationType = CorrelationType.UDP_VOICE
    action: RuleAction = RuleAction.PUSH_ALERT
    blocked_domains: list[str] = Field(default_factory=list)
    block_remote_desktop_ports: bool = False
    block_duration_minutes: int = Field(default=15, ge=1, le=1440)
    enabled: bool = True
    help_topic: str | None = Field(
        default=None, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]{0,63}$"
    )
    custom_help_message: str | None = Field(default=None, max_length=2000)
