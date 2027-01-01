#!/usr/bin/env python3

import os
from typing import Any, Protocol

from fastapi import HTTPException, status

from ..infrastructure.logging.logger_factory import get_module_logger
from .database import db

ADMIN_CONFIGURED_KEY = "system:admin_configured"
_STAGE2_MARKER_DEFAULT = "/etc/gadnet/.stage2-active"
_STAGE2_IN_PROGRESS_MARKER_DEFAULT = "/etc/gadnet/.stage2-in-progress"

_logger = get_module_logger(__name__)

_ADMIN_AT_PROCESS_START: bool | None = None


def record_admin_at_process_start(configured: bool | None) -> None:
    global _ADMIN_AT_PROCESS_START
    _ADMIN_AT_PROCESS_START = configured


def admin_at_process_start() -> bool | None:
    return _ADMIN_AT_PROCESS_START


def forget_admin_at_process_start() -> None:
    global _ADMIN_AT_PROCESS_START
    if _ADMIN_AT_PROCESS_START is False:
        _ADMIN_AT_PROCESS_START = None


async def probe_admin_flag() -> bool | None:
    from .config import _get_system_value

    try:
        flag = await db.get(ADMIN_CONFIGURED_KEY)
    except Exception as exc:
        _logger.warning(f"admin_state: probe of {ADMIN_CONFIGURED_KEY} failed: {exc!r}")
        return None
    if isinstance(flag, dict):
        return bool(flag.get("configured", True))
    if flag:
        return True
    marker = _get_system_value("SETUP_COMPLETE_MARKER", "/etc/gadnet/.setup-complete")
    if os.path.isfile(str(marker)):
        return None
    return False


async def is_admin_configured() -> bool:
    try:
        flag = await db.get(ADMIN_CONFIGURED_KEY)
    except Exception as exc:
        _logger.warning(
            f"admin_state: Redis lookup for {ADMIN_CONFIGURED_KEY} failed "
            f"({exc!r}); returning True (fail-closed)"
        )
        return True

    return admin_flag_configured(flag)


def admin_flag_configured(flag: Any) -> bool:
    if not flag:
        return False
    if isinstance(flag, dict):
        return bool(flag.get("configured", True))
    return bool(flag)


class _AdminStateProofStore(Protocol):
    async def get(self, key: str) -> Any: ...
    async def confirm_durable_value(self, key: str, value: Any) -> bool: ...


def _setup_complete_marker_present() -> bool:
    from .config import _get_system_value

    marker = os.fspath(
        _get_system_value("SETUP_COMPLETE_MARKER", "/etc/gadnet/.setup-complete")
    )
    if not os.path.isabs(marker):
        raise ValueError("Setup completion marker must be an absolute path")
    try:
        os.lstat(marker)
    except FileNotFoundError:
        return False
    return True


async def pre_admin_access_confirmed(
    database: _AdminStateProofStore | None = None,
) -> bool:
    source = db if database is None else database
    try:
        if _setup_complete_marker_present():
            return False
        flag = await source.get(ADMIN_CONFIGURED_KEY)
        if not (
            flag is None
            or flag is False
            or (isinstance(flag, dict) and flag.get("configured") is False)
        ):
            return False
        if await source.confirm_durable_value(ADMIN_CONFIGURED_KEY, flag) is not True:
            _logger.warning("admin_state: pre-admin access proof unavailable")
            return False
        return not _setup_complete_marker_present()
    except Exception as exc:
        _logger.warning("admin_state: pre-admin access cannot be confirmed: %s", exc)
        return False


def is_stage2_active() -> bool:
    from .config import _get_system_value

    path = _get_system_value("STAGE2_MARKER_PATH", _STAGE2_MARKER_DEFAULT)
    return os.path.isfile(path)


def household_surface_active() -> bool:
    from .config import _get_system_value

    marker = _get_system_value("SETUP_COMPLETE_MARKER", "/etc/gadnet/.setup-complete")
    if not os.path.isfile(str(marker)):
        return False
    return _ADMIN_AT_PROCESS_START is not False


def is_stage2_in_progress() -> bool:
    from .config import _get_system_value

    path = _get_system_value(
        "STAGE2_IN_PROGRESS_MARKER_PATH", _STAGE2_IN_PROGRESS_MARKER_DEFAULT
    )
    return os.path.isfile(path)


def refuse_when_household_active() -> None:
    if household_surface_active():
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail={
                "error_code": "GAD-SETUP-0001-410GONE",
                "message": (
                    "Setup endpoint is no longer available — an administrator "
                    "has already been configured."
                ),
            },
        )


async def refuse_after_admin_configured() -> None:
    if await is_admin_configured():
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail={
                "error_code": "GAD-SETUP-0001-410GONE",
                "message": (
                    "Setup endpoint is no longer available — an administrator "
                    "has already been configured. Use the admin sign-in flow."
                ),
            },
        )
