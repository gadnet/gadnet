from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from ..infrastructure.logging.logger_factory import get_module_logger
from .config import _get_system_value

_logger = get_module_logger(__name__)
_WARNED_KEYS: set[str] = set()


class PrivacyConfig(BaseModel):

    controller_name: str = Field(
        default="",
        description="Legal name of the data controller (Art. 13(1)(a)).",
    )
    controller_email: str = Field(
        default="",
        description="Contact email for the data controller (Art. 13(1)(a)).",
    )
    dpo_email: str = Field(
        default="",
        description=(
            "Email of the Data Protection Officer (Art. 13(1)(b)). Empty "
            "means 'no DPO appointed' and the template hides the section."
        ),
    )
    dpa_name: str = Field(
        default="UODO",
        description=(
            "Supervisory authority name for complaints (Art. 13(2)(d)). "
            "Defaults to Polish UODO; override via GDPR_DPA_NAME."
        ),
    )
    dpa_url: str = Field(
        default="https://uodo.gov.pl/pl/p/skargi",
        description=(
            "Supervisory authority complaint URL. Defaults to UODO; "
            "override via GDPR_DPA_URL."
        ),
    )
    recipients: list[str] = Field(
        default_factory=list,
        description=(
            "Configured outbound integrations actively receiving data "
            "(Art. 13(1)(e)). Populated from notification_manager at "
            "render time, not from system.conf."
        ),
    )
    notifications_pii_outbound: bool = Field(
        default=False,
        description=(
            "Whether outbound notifications carry PII (vs. pseudonymised). "
            "Mirrors ZT_NOTIFICATIONS_PII_OUT — default false, masked."
        ),
    )


def _warn_once(key: str, message: str) -> None:
    if key in _WARNED_KEYS:
        return
    _WARNED_KEYS.add(key)
    _logger.warning(
        "privacy_notice rendering with empty %s — operator should "
        "populate the corresponding system.conf entry before going live: %s",
        key,
        message,
    )


def build_privacy_context() -> dict[str, Any]:
    controller_name = (_get_system_value("GDPR_CONTROLLER_NAME", "") or "").strip()
    controller_email = (_get_system_value("GDPR_CONTROLLER_EMAIL", "") or "").strip()
    dpo_email = (_get_system_value("GDPR_DPO_EMAIL", "") or "").strip()
    dpa_name = (_get_system_value("GDPR_DPA_NAME", "UODO") or "UODO").strip()
    dpa_url = (
        _get_system_value("GDPR_DPA_URL", "https://uodo.gov.pl/pl/p/skargi")
        or "https://uodo.gov.pl/pl/p/skargi"
    ).strip()
    pii_outbound = (
        _get_system_value("ZT_NOTIFICATIONS_PII_OUT", "false") or "false"
    ).strip().lower() in ("1", "true", "yes", "on")

    if not controller_email:
        _warn_once(
            "controller_email",
            "set GDPR_CONTROLLER_EMAIL in /etc/gadnet/system.conf",
        )
    if not controller_name:
        _warn_once(
            "controller_name",
            "set GDPR_CONTROLLER_NAME in /etc/gadnet/system.conf",
        )

    cfg = PrivacyConfig(
        controller_name=controller_name,
        controller_email=controller_email,
        dpo_email=dpo_email,
        dpa_name=dpa_name,
        dpa_url=dpa_url,
        notifications_pii_outbound=pii_outbound,
        recipients=_collect_recipients(),
    )
    return cfg.model_dump()


def _collect_recipients() -> list[str]:
    try:
        from ..infrastructure.notifications.notification_system import (
            notification_manager,
        )

        channels = getattr(notification_manager, "channels", None) or {}
        names: list[str] = []
        for channel_name, channel in channels.items():
            try:
                enabled = bool(channel.is_enabled())
            except Exception:
                enabled = False
            if enabled:
                names.append(str(channel_name))
        return names
    except Exception:
        return []
