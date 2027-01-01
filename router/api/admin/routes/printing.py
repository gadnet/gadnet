#!/usr/bin/env python3

from __future__ import annotations

import os
import pathlib
import re
from typing import Any

from fastapi import APIRouter, Depends, Path, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.config import _printing_overlay_path, get_config
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.dns_filter.unbound_utils import atomic_write
from ...network.printing.job_status import PRINT_JOBS_KEY, print_job_key
from ...network.printing.models import PrintMode
from ...network.zones.mac_assignment import (
    find_active_device_by_mac as _find_assignment_by_mac,
)

_logger = get_module_logger(__name__)

_MAC_PATTERN = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
_VALID_MODES = ("disabled", "privacy", "audit")

printing_router = APIRouter(
    tags=["Printing"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class _PrinterDeviceEntry(BaseModel):
    device_mac: str
    device_name: str
    zone_id: str
    is_active: bool
    printer_target: bool
    printer_consumer: bool
    current_ip: str | None = None


class PrintingDevicesResponse(BaseModel):
    success: bool = True
    devices: list[_PrinterDeviceEntry]


class PrintingStatusResponse(BaseModel):
    success: bool = True
    mode: PrintMode
    mode_source: str = Field(
        description="'override' (flat file), 'system.conf', or 'default'."
    )
    target_count: int
    consumer_count: int
    in_flight_jobs: int = Field(
        description="Audit-mode in-process counter (zero when not in audit).",
    )


class PrintingCapabilityUpdateRequest(BaseModel):
    printer_target: bool
    printer_consumer: bool


class PrintingCapabilityUpdateResponse(BaseModel):
    success: bool = True
    device_mac: str
    printer_target: bool
    printer_consumer: bool
    message: str


class PrintingModeUpdateRequest(BaseModel):
    mode: PrintMode
    reason: str = Field(default="admin UI change", max_length=200)


class PrintingModeUpdateResponse(BaseModel):
    success: bool
    mode: PrintMode
    previous_mode: PrintMode
    message: str


class PrintingConfigResponse(BaseModel):
    success: bool = True
    retention_hours: int
    daily_page_quota: int
    daily_bytes_quota: int
    drain_timeout_sec: int
    airprint_advertised_name: str
    ipp_listen_port: int
    pinhole_ports: str


class PrintingConfigUpdateRequest(BaseModel):
    retention_hours: int | None = Field(default=None, ge=1, le=168)
    daily_page_quota: int | None = Field(default=None, ge=0, le=100_000)
    daily_bytes_quota: int | None = Field(default=None, ge=0, le=5_368_709_120)
    drain_timeout_sec: int | None = Field(default=None, ge=5, le=900)
    airprint_advertised_name: str | None = Field(default=None, max_length=63)


class PrintingJobEntry(BaseModel):
    job_id: str
    owner_mac: str | None = None
    owner_user_label: str | None = None
    printer_mac: str | None = None
    mime: str | None = None
    bytes: int | None = None
    page_count: int | None = None
    doc_name_hash: str | None = None
    state: str | None = None
    created_at: str | None = None
    ttl_expires_at: str | None = None
    upstream_status: int | None = None
    upstream_ipp_status: int | None = None
    latency_ms: int | None = None


class PrintingJobsResponse(BaseModel):
    success: bool = True
    jobs: list[PrintingJobEntry]


def _resolve_mode_with_source() -> dict[str, Any]:
    overlay = _printing_overlay_path("print_mode")
    if os.path.exists(overlay):
        try:
            with open(overlay, encoding="utf-8") as fh:
                raw = fh.read().strip().lower()
            if raw in _VALID_MODES:
                return {"mode": raw, "source": "override"}
        except OSError:
            pass
    from ...core.config import _get_system_value

    raw = str(_get_system_value("PRINT_MODE", "disabled")).strip().lower()
    if raw in _VALID_MODES:
        return {"mode": raw, "source": "system.conf"}
    return {"mode": "disabled", "source": "default"}


async def _collect_printer_devices(
    *, include_candidates: bool = False, strict: bool = False
) -> list[_PrinterDeviceEntry]:
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    zones = tuple(zone_manager.zones)
    if device_service is None or not zones:
        if strict:
            raise RuntimeError("Printing assignments are unavailable")
        return []

    out: list[_PrinterDeviceEntry] = []
    for zone_id in zones:
        zone_devs = (
            await device_service.get_zone_devices(zone_id, raise_on_error=True)
            if strict
            else await device_service.get_zone_devices(zone_id)
        )
        for d in zone_devs:
            if not d.device_mac:
                continue
            if not include_candidates and not (
                getattr(d, "printer_target", False)
                or getattr(d, "printer_consumer", False)
            ):
                continue
            out.append(
                _PrinterDeviceEntry(
                    device_mac=d.device_mac,
                    device_name=getattr(d, "device_name", "") or "",
                    zone_id=d.zone_id,
                    is_active=d.is_active,
                    printer_target=getattr(d, "printer_target", False),
                    printer_consumer=getattr(d, "printer_consumer", False),
                    current_ip=getattr(d, "current_ip", None),
                )
            )
    await _overlay_live_names(out)
    return out


async def _overlay_live_names(entries: list[_PrinterDeviceEntry]) -> None:
    if not entries:
        return
    try:
        from ...core.database_keys import DatabaseKeys
        from ...devices.identity import resolve_identities

        identities = await resolve_identities(e.device_mac for e in entries)
        for entry in entries:
            try:
                identity = identities.get(
                    DatabaseKeys.normalize_mac_for_key(entry.device_mac)
                )
            except ValueError:
                continue
            if identity is not None:
                entry.device_name = identity.name
    except Exception:  # noqa: BLE001
        return


def _get_print_mode_manager():
    from ...network.zones.manager import zone_manager

    return getattr(zone_manager, "_print_mode_manager", None)


@printing_router.get(
    "/printing/status",
    operation_id="Admin API-get_printing_status",
    response_model=PrintingStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Current print mode + capability counts + in-flight jobs",
)
async def get_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingStatusResponse:
    try:
        resolved = _resolve_mode_with_source()
        entries = await _collect_printer_devices()
        targets = sum(1 for e in entries if e.printer_target)
        consumers = sum(1 for e in entries if e.printer_consumer)

        in_flight = 0
        try:
            from ...network.printing.ipp_proxy import in_flight_count

            in_flight = await in_flight_count()
        except Exception:  # noqa: BLE001
            pass

        return PrintingStatusResponse(
            mode=resolved["mode"],
            mode_source=resolved["source"],
            target_count=targets,
            consumer_count=consumers,
            in_flight_jobs=in_flight,
        )
    except Exception as exc:  # pragma: no cover
        _logger.error(f"printing status failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Printing status temporarily unavailable.")
        ) from exc


@printing_router.get(
    "/printing/devices",
    operation_id="Admin API-list_printing_devices",
    response_model=PrintingDevicesResponse,
    responses=ADMIN_RESPONSES,
    summary="List devices flagged as printer target or consumer",
)
async def list_devices(
    candidates: bool = False,
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingDevicesResponse:
    try:
        return PrintingDevicesResponse(
            devices=await _collect_printer_devices(include_candidates=candidates)
        )
    except Exception as exc:  # pragma: no cover
        _logger.error(f"printing devices failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Printing device list temporarily unavailable.")
        ) from exc


@printing_router.put(
    "/printing/devices/{device_mac}/capability",
    response_model=PrintingCapabilityUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Set printer_target / printer_consumer flags on a device",
)
async def set_capability(
    request: PrintingCapabilityUpdateRequest,
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingCapabilityUpdateResponse:
    from ...network.zones.manager import zone_manager

    zone_id, assignment = await _find_assignment_by_mac(device_mac)
    if zone_id is None or assignment is None:
        raise HTTPNotFoundError(detail=_("Device not found."))

    device_service = zone_manager.device_service
    if device_service is None:
        raise HTTPInternalError(detail=_("Device service unavailable."))

    assignment.printer_target = request.printer_target
    assignment.printer_consumer = request.printer_consumer
    try:
        await device_service.save_zone_device(zone_id, assignment)
    except Exception as exc:  # noqa: BLE001
        raise HTTPInternalError(detail=_("Capability update failed.")) from exc

    await audit_logger.log_event(
        "printing:capability_changed",
        details={
            "device_mac": device_mac,
            "zone_id": zone_id,
            "printer_target": request.printer_target,
            "printer_consumer": request.printer_consumer,
            "actor": getattr(current_user, "username", "unknown"),
        },
        severity="INFO",
    )

    mgr = _get_print_mode_manager()
    if mgr is not None:
        await mgr.reapply(reason=f"capability change for {device_mac}")

    return PrintingCapabilityUpdateResponse(
        device_mac=device_mac,
        printer_target=request.printer_target,
        printer_consumer=request.printer_consumer,
        message=_("Printer capability updated."),
    )


@printing_router.post(
    "/printing/mode",
    response_model=PrintingModeUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Change PRINT_MODE (disabled / privacy / audit)",
)
async def set_mode(
    request: PrintingModeUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingModeUpdateResponse:
    mgr = _get_print_mode_manager()
    if mgr is None:
        raise HTTPInternalError(detail=_("Print mode manager not initialised yet."))
    previous = mgr.current_mode()
    ok, msg = await mgr.apply_mode_transition(
        target=request.mode,
        actor=getattr(current_user, "username", "unknown"),
        reason=request.reason,
    )
    if not ok:
        raise HTTPValidationError(detail=msg)
    return PrintingModeUpdateResponse(
        success=True,
        mode=request.mode,
        previous_mode=previous,
        message=msg,
    )


@printing_router.get(
    "/printing/config",
    response_model=PrintingConfigResponse,
    responses=ADMIN_RESPONSES,
    summary="Current retention/quota knobs (live-editable subset)",
)
async def get_printing_config(
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingConfigResponse:
    return await read_printing_config()


async def read_printing_config() -> PrintingConfigResponse:
    from ...network.printing.quota import daily_limits

    cfg = get_config().network
    page_quota, byte_quota = await daily_limits()
    return PrintingConfigResponse(
        retention_hours=cfg.PRINTER_JOB_RETENTION_HOURS,
        daily_page_quota=page_quota,
        daily_bytes_quota=byte_quota,
        drain_timeout_sec=cfg.PRINTER_DRAIN_TIMEOUT_SEC,
        airprint_advertised_name=cfg.AIRPRINT_ADVERTISED_NAME,
        ipp_listen_port=cfg.IPP_LISTEN_PORT,
        pinhole_ports=cfg.PRINTER_PINHOLE_PORTS,
    )


@printing_router.post(
    "/printing/config",
    response_model=PrintingConfigResponse,
    responses=WRITE_RESPONSES,
    summary="Update live-editable retention/quota knobs (overlay file)",
)
async def update_printing_config(
    request: PrintingConfigUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingConfigResponse:
    overlay_changes: dict[str, str] = {}
    if request.retention_hours is not None:
        overlay_changes["printer_job_retention_hours"] = str(request.retention_hours)
    if request.daily_page_quota is not None:
        overlay_changes["printer_daily_page_quota"] = str(request.daily_page_quota)
    if request.daily_bytes_quota is not None:
        overlay_changes["printer_daily_bytes_quota"] = str(request.daily_bytes_quota)
    if request.drain_timeout_sec is not None:
        overlay_changes["printer_drain_timeout_sec"] = str(request.drain_timeout_sec)
    if request.airprint_advertised_name is not None:
        overlay_changes["airprint_advertised_name"] = request.airprint_advertised_name

    for name, value in overlay_changes.items():
        path = _printing_overlay_path(name)
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            await atomic_write(pathlib.Path(path), value + "\n")
        except OSError as exc:
            raise HTTPInternalError(
                detail=_("Failed to persist configuration override.")
            ) from exc
        await audit_logger.log_event(
            "printing:config_changed",
            details={
                "field": name,
                "new_value": value,
                "actor": getattr(current_user, "username", "unknown"),
            },
            severity="INFO",
        )

    mgr = _get_print_mode_manager()
    if mgr is not None:
        await mgr.reapply(reason="config knobs updated via admin UI")

    return await get_printing_config(current_user)


@printing_router.get(
    "/printing/jobs",
    response_model=PrintingJobsResponse,
    responses=ADMIN_RESPONSES,
    summary="List audit-mode print jobs (Redis-backed metadata)",
)
async def list_jobs(
    current_user: User = Depends(require_roles(["admin"])),
) -> PrintingJobsResponse:
    try:
        from ...core.database import get_db

        db = get_db()
        if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
            return PrintingJobsResponse(jobs=[])
        client = db.redis_backend.client
        ids = await client.smembers(PRINT_JOBS_KEY) or set()
        out: list[PrintingJobEntry] = []
        for raw_id in ids:
            job_id = raw_id.decode() if isinstance(raw_id, bytes) else raw_id
            row = await client.hgetall(print_job_key(job_id))
            decoded = {
                (k.decode() if isinstance(k, bytes) else k): (
                    v.decode() if isinstance(v, bytes) else v
                )
                for k, v in (row or {}).items()
            }
            out.append(
                PrintingJobEntry(
                    job_id=job_id,
                    owner_mac=decoded.get("owner_mac"),
                    owner_user_label=decoded.get("owner_user_label"),
                    printer_mac=decoded.get("printer_mac"),
                    mime=decoded.get("mime"),
                    bytes=int(decoded["bytes"]) if "bytes" in decoded else None,
                    page_count=(
                        int(decoded["page_count"]) if "page_count" in decoded else None
                    ),
                    doc_name_hash=decoded.get("doc_name_hash"),
                    state=decoded.get("state"),
                    created_at=decoded.get("created_at"),
                    ttl_expires_at=decoded.get("ttl_expires_at"),
                    upstream_status=(
                        int(decoded["upstream_status"])
                        if "upstream_status" in decoded
                        else None
                    ),
                    upstream_ipp_status=(
                        int(decoded["upstream_ipp_status"])
                        if "upstream_ipp_status" in decoded
                        else None
                    ),
                    latency_ms=(
                        int(decoded["latency_ms"]) if "latency_ms" in decoded else None
                    ),
                )
            )
        out.sort(key=lambda j: j.created_at or "", reverse=True)
        return PrintingJobsResponse(jobs=out)
    except Exception as exc:  # pragma: no cover
        _logger.error(f"printing jobs list failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Print job list temporarily unavailable.")
        ) from exc


@printing_router.post(
    "/printing/jobs/{job_id}/cancel",
    responses=WRITE_RESPONSES,
    summary="Mark an audit-mode job as cancelled (admin override)",
)
async def cancel_job(
    job_id: str = Path(
        ..., min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.\-]+$"
    ),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        from ...core.database import get_db

        db = get_db()
        if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
            raise HTTPNotFoundError(detail=_("Redis not available."))
        client = db.redis_backend.client
        key = print_job_key(job_id)
        exists = await client.exists(key)
        if not exists:
            raise HTTPNotFoundError(detail=_("Print job not found."))
        await client.hset(key, mapping={"state": "cancelled"})
        await audit_logger.log_event(
            "printing:job_cancelled",
            details={
                "job_id": job_id,
                "cancelled_by": "admin_ui",
                "actor": getattr(current_user, "username", "unknown"),
            },
            severity="INFO",
        )
        return {"success": True, "job_id": job_id}
    except HTTPNotFoundError:
        raise
    except Exception as exc:  # pragma: no cover
        _logger.error(f"job cancel failed: {exc}", exc_info=True)
        raise HTTPInternalError(detail=_("Job cancel failed.")) from exc


__all__ = ["printing_router"]
