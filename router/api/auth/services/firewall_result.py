from __future__ import annotations

from pydantic import BaseModel, Field


class FirewallRuleCreationResult(BaseModel):

    success: bool = Field(
        ...,
        description="True iff every required rule was installed; False on any partial failure.",
    )
    setup_ap_rule_ok: bool = Field(
        False,
        description="Rule 1 (Setup-AP IP ACCEPT, 30-min TTL) installed successfully.",
    )
    static_ip_rule_ok: bool = Field(
        False,
        description="Rule 2 (reserved static IP ACCEPT, 8-hour TTL) installed successfully. "
        "Required for post-transition access; False must abort the transition.",
    )
    errors: list[str] = Field(
        default_factory=list,
        description="Error messages captured during rule creation.",
    )
