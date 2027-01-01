#!/usr/bin/env python3

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.config import (
    SystemConfigConflictError,
    _set_system_value,
    _set_system_values,
    get_config,
)
from ...core.database import db
from ...core.exceptions import HTTPInternalError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.errors.envelope import ValidationEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)


sni_mode_router = APIRouter(
    prefix="/sni-mode",
    tags=["SNI Mode"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


_VALID_MODES = ("off", "monitor", "hide")


class SniModeStatusResponse(BaseModel):
    mode: Literal["off", "monitor", "hide"]
    retention_hours: int
    throttle_per_hour: int
    verify_interval_hours: int
    verify_probe_hostname: str
    last_verification: dict[str, str] | None = None
    observations_count_recent: int = 0


class SniModeUpdateRequest(BaseModel):
    mode: Literal["off", "monitor", "hide"] = Field(
        ..., description="Target SNI observation mode."
    )
    expected_mode: Literal["off", "monitor", "hide"] | None = None


class SniModeUpdateResponse(BaseModel):
    mode: Literal["off", "monitor", "hide"]
    previous_mode: Literal["off", "monitor", "hide"]


class SniObservationItem(BaseModel):
    ts: str
    src_ip: str
    dst_ip: str
    sni: str


class SniObservationsResponse(BaseModel):
    items: list[SniObservationItem]
    count: int
    mode: Literal["off", "monitor", "hide"]


@sni_mode_router.get(
    "",
    response_model=SniModeStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get current SNI observation mode and status",
)
async def get_sni_mode_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    sec = get_config().security
    mode = sec.SNI_MODE

    last_verification: dict[str, str] | None = None
    observations_count = 0

    if mode == "hide":
        try:
            from ...network.dns_filter.echconfig_verifier import get_last_check

            last_verification = await get_last_check()
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"sni_mode: get_last_check failed: {exc!r}")

    if mode == "monitor":
        try:
            from ...network.tls_fingerprint.sni_observer import sni_observer

            observations_count = await sni_observer.count_last_24h()
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"sni_mode: count_last_24h failed: {exc!r}")

    return {
        "mode": mode,
        "retention_hours": sec.SNI_MONITOR_RETENTION_HOURS,
        "throttle_per_hour": sec.SNI_MONITOR_THROTTLE_PER_HOUR,
        "verify_interval_hours": sec.SNI_HIDE_VERIFY_INTERVAL_HOURS,
        "verify_probe_hostname": sec.SNI_HIDE_VERIFY_PROBE_HOSTNAME,
        "last_verification": last_verification,
        "observations_count_recent": observations_count,
    }


@sni_mode_router.get(
    "/observations",
    response_model=SniObservationsResponse,
    responses=ADMIN_RESPONSES
    | {
        422: {
            "model": ValidationEnvelope,
            "description": "Request or feature-mode validation failed.",
        }
    },
    status_code=status.HTTP_200_OK,
    summary="Live tail of recent SNI observations (monitor mode only)",
)
async def get_sni_observations(
    current_user: User = Depends(require_roles(["admin"])),
    limit: int = 50,
) -> dict[str, Any]:
    sec = get_config().security
    mode = sec.SNI_MODE
    if mode != "monitor":
        raise HTTPValidationError(
            detail=_(
                "SNI observations are available only when SNI_MODE=monitor. "
                "Current mode: %(mode)s."
            )
            % {"mode": mode},
        )

    bounded = max(1, min(int(limit), 200))

    items: list[dict[str, str]] = []
    try:
        from ...network.tls_fingerprint.sni_observer import sni_observer

        items = await sni_observer.list_recent(limit=bounded)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"sni_mode: list_recent failed: {exc!r}")

    try:
        await audit_logger.log_security_event(
            event_type="security.sni_observations_viewed",
            username=current_user.username,
            details={"limit": bounded, "count_returned": len(items)},
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"sni_mode: audit emit failed: {exc!r}")

    return {"items": items, "count": len(items), "mode": mode}


@sni_mode_router.put(
    "",
    response_model=SniModeUpdateResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update SNI observation mode",
)
async def update_sni_mode(
    payload: SniModeUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    new_mode = payload.mode
    if new_mode not in _VALID_MODES:
        raise HTTPValidationError(
            detail=_("Invalid SNI mode. Allowed: off, monitor, hide."),
        )

    cfg = get_config()
    old_mode = cfg.security.SNI_MODE
    if old_mode == new_mode and payload.expected_mode is None:
        return {"mode": new_mode, "previous_mode": old_mode}

    try:
        if payload.expected_mode is None:
            _set_system_value("SNI_MODE", new_mode)
        else:
            _set_system_values(
                {"SNI_MODE": new_mode},
                expected_values={"SNI_MODE": payload.expected_mode},
                default_values={"SNI_MODE": "off"},
                normalize_value=lambda key, value: str(value).strip().lower(),
            )
    except SystemConfigConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (FileNotFoundError, OSError) as exc:
        _logger.error(f"sni_mode: persist failed: {exc!r}")
        raise HTTPInternalError(
            detail=_("Failed to persist SNI mode to system.conf."),
        ) from exc

    try:
        cfg.security.SNI_MODE = new_mode
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"sni_mode: in-memory mutation failed: {exc!r}")

    if payload.expected_mode is not None:
        old_mode = payload.expected_mode

    try:
        await audit_logger.log_security_event(
            event_type="security.sni_mode_changed",
            username=current_user.username,
            details={
                "before": old_mode,
                "after": new_mode,
                "actor": "admin_panel",
            },
            severity="high",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"sni_mode: audit emit failed: {exc!r}")

    try:
        if (
            hasattr(db, "redis_backend")
            and db.redis_backend.client is not None
            and await db._should_attempt_redis()
        ):
            await db.redis_backend.client.publish("sni:mode_changed", new_mode)
    except Exception as exc:  # noqa: BLE001
        _logger.warning(
            f"sni_mode: pubsub publish failed: {exc!r} — restart required to apply"
        )

    return {"mode": new_mode, "previous_mode": old_mode}


__all__ = ["sni_mode_router"]
