#!/usr/bin/env python3

import os
import time
from typing import Literal

from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

SetupPhase = Literal["pre_admin", "post_admin", "unknown"]

_PHASE_CACHE: dict[str, float | str | None] = {"value": None, "ts": 0.0}
_PHASE_TTL_SECONDS = 30.0


async def get_setup_phase() -> SetupPhase:
    now = time.time()
    cached = _PHASE_CACHE["value"]
    if (
        cached is not None
        and now - float(_PHASE_CACHE["ts"] or 0.0) < _PHASE_TTL_SECONDS
    ):
        return cached  # type: ignore[return-value]

    value: SetupPhase
    try:
        from ...core.config import FIRST_BOOT_MARKER

        if os.path.exists(FIRST_BOOT_MARKER):
            value = "post_admin"
        else:
            from ...network.wireless.setup_ap import setup_ap_manager

            try:
                configured = await setup_ap_manager.is_admin_configured()
            except Exception as inner_exc:
                logger.debug(f"is_admin_configured raised — phase=unknown: {inner_exc}")
                value = "unknown"
            else:
                value = "post_admin" if configured else "pre_admin"
    except Exception as exc:
        logger.debug(f"get_setup_phase outer exception — phase=unknown: {exc}")
        value = "unknown"

    _PHASE_CACHE["value"] = value
    _PHASE_CACHE["ts"] = now
    return value


async def is_pre_admin_phase() -> bool:
    phase = await get_setup_phase()
    if phase == "pre_admin":
        return True
    if phase == "post_admin":
        return False
    try:
        from ...core.config import FIRST_BOOT_MARKER

        return not os.path.exists(FIRST_BOOT_MARKER)
    except Exception:
        return False


def invalidate_pre_admin_cache() -> None:
    _PHASE_CACHE["value"] = None
    _PHASE_CACHE["ts"] = 0.0
