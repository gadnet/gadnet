#!/usr/bin/env python3

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ...auth import require_admin
from ...infrastructure.logging.logger_factory import get_module_logger
from ...monitoring.admin_readiness import (
    AdminReadiness,
    collect_admin_readiness,
    read_startup_snapshot,
)

_logger = get_module_logger(__name__)

system_status_router = APIRouter(
    tags=["System Status"],
    dependencies=[Depends(require_admin)],
)


@system_status_router.get("/system/startup-status")
async def startup_status() -> dict[str, Any]:
    return dict(read_startup_snapshot())


_AUTOHEAL_KEY = "restart:autoheal_attempts"


@system_status_router.get(
    "/system/readiness",
    response_model=AdminReadiness,
    summary="Whether this process can serve a working admin dashboard.",
)
async def admin_readiness() -> AdminReadiness:
    return await collect_admin_readiness()


class AutohealClaim(BaseModel):
    allowed: bool = Field(description="True when this attempt is within the cap")
    attempts: int = Field(description="Attempts used in the current window")
    max_attempts: int
    heal: str = Field(description="Repair the caller should run now")


@system_status_router.post(
    "/system/readiness/heal",
    response_model=AutohealClaim,
    summary="Claim one automatic repair attempt for the readiness page.",
)
async def claim_autoheal() -> AutohealClaim | JSONResponse:
    from ...core.config import _get_system_value
    from ...core.database import db

    max_attempts = int(_get_system_value("ADMIN_AUTOHEAL_MAX_ATTEMPTS", 2, int))
    window = int(_get_system_value("ADMIN_AUTOHEAL_WINDOW_SECONDS", 1800, int))

    readiness = await collect_admin_readiness()
    blocking = [i for i in readiness.issues if i.blocking]
    heal = next((i.heal for i in blocking if i.heal in ("finalize", "restart")), None)
    if readiness.restart_in_progress or heal is None:
        return AutohealClaim(
            allowed=False, attempts=0, max_attempts=max_attempts, heal="none"
        )

    attempts = int(await db.incr(_AUTOHEAL_KEY) or 0)
    if attempts == 1:
        await db.expire(_AUTOHEAL_KEY, window)
    claim = AutohealClaim(
        allowed=attempts <= max_attempts,
        attempts=attempts,
        max_attempts=max_attempts,
        heal=heal,
    )
    if not claim.allowed:
        _logger.warning(
            f"readiness: automatic repair refused, {attempts - 1} already "
            f"attempted within {window}s"
        )
        return JSONResponse(status_code=429, content=claim.model_dump())
    _logger.info(
        f"readiness: automatic repair {heal} claimed ({attempts}/{max_attempts})"
    )
    return claim
