from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_OVERRIDE_ON = "1"
_OVERRIDE_OFF = "0"


@dataclass(frozen=True)
class MtlsDecision:
    enabled: bool
    reason: str


_DECISION: MtlsDecision | None = None


def allow_missing_client_ca() -> bool:
    return os.getenv("GADNET_ALLOW_NO_MTLS", "false").lower() in ("1", "true")


def override_path(debug_mode: bool) -> Path:
    return (
        Path("./config/mtls_enabled")
        if debug_mode
        else Path("/etc/gadnet/config/mtls_enabled")
    )


def read_override(debug_mode: bool) -> bool | None:
    try:
        path = override_path(debug_mode)
        if not path.exists():
            return None
        value = path.read_text().strip()
    except Exception as e:
        _logger.warning(f"mTLS: could not read the override file, using auto: {e}")
        return None
    if value == _OVERRIDE_ON:
        return True
    if value == _OVERRIDE_OFF:
        return False
    return None


def admin_kind_state_path() -> Path:
    from ..core.config import _get_system_value

    return Path(
        _get_system_value(
            "ADMIN_KIND_STATE_PATH", "/var/lib/gadnet/admin-authenticator-kind"
        )
    )


def _record_admin_kind(kind: str, debug_mode: bool) -> None:
    if debug_mode:
        return
    path = admin_kind_state_path()
    try:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(kind + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError as e:
        _logger.debug(f"mTLS: could not record admin kind at {path}: {e}")


async def _resolve_admin_kind(db: Any) -> str:
    from ..auth.services.admin_authenticator import admin_authenticator_kind

    admin_config = await db.get("system:admin_configured")
    username = admin_config.get("username") if isinstance(admin_config, dict) else None
    user_data = await db.get_user_safe(username) if username else None
    if not user_data:
        return "none"
    kind = await admin_authenticator_kind(db, user_data)
    return kind if kind in ("certificate", "passkey") else "unusable"


async def resolve_mtls_mode(db: Any, debug_mode: bool) -> MtlsDecision:
    try:
        kind = await _resolve_admin_kind(db)
    except Exception as e:
        _logger.warning(
            f"mTLS: could not resolve the admin authenticator, running without "
            f"client-certificate requests this boot: {e}"
        )
        kind = "error"
    _record_admin_kind(kind, debug_mode)

    forced = read_override(debug_mode)
    if forced is True:
        return MtlsDecision(True, "override:on")
    if forced is False:
        return MtlsDecision(False, "override:off")

    if kind == "none":
        return MtlsDecision(False, "auto:no-admin")
    if kind == "certificate":
        return MtlsDecision(True, "auto:certificate-admin")
    if kind == "passkey":
        return MtlsDecision(False, "auto:passkey-admin")
    if kind == "error":
        return MtlsDecision(False, "auto:error")
    return MtlsDecision(False, "auto:admin-without-authenticator")


def set_decision(decision: MtlsDecision) -> None:
    global _DECISION
    _DECISION = decision
    _logger.info(
        f"mTLS: listener {'CERT_OPTIONAL' if decision.enabled else 'CERT_NONE'} "
        f"({decision.reason})"
    )


def decision() -> MtlsDecision | None:
    return _DECISION


def mtls_active() -> bool:
    return bool(_DECISION and _DECISION.enabled)
