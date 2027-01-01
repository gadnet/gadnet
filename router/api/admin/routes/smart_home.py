#!/usr/bin/env python3

from __future__ import annotations

import os
import re
import sys
from typing import Any

from fastapi import APIRouter, Depends, Path, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import HTTPInternalError, HTTPNotFoundError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.persistence.atomic_config import write_override_atomic
from ...network.zones.mac_assignment import (
    find_active_device_by_mac as _find_assignment_by_mac,
)

_logger = get_module_logger(__name__)

smart_home_router = APIRouter(
    tags=["Smart-Home"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_MAC_PATTERN = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")


class _DeviceCapabilityEntry(BaseModel):
    device_mac: str
    device_name: str
    zone_id: str
    is_active: bool
    cast_receiver: bool
    cast_discoverer: bool


class SmartHomeDevicesResponse(BaseModel):
    success: bool = True
    devices: list[_DeviceCapabilityEntry]


class _SmartHomeCountsByZone(BaseModel):
    zone_id: str
    receiver_count: int
    discoverer_count: int


class SmartHomeStatusResponse(BaseModel):
    success: bool = True
    master_enabled: bool
    service_running: bool | None = Field(
        default=None, description="Observed Avahi service state; null if unavailable."
    )
    master_source: str = Field(
        description="Where the master toggle was resolved from: "
        "'override' (flat file), 'system.conf', or 'default'."
    )
    counts_by_zone: list[_SmartHomeCountsByZone]
    total_receivers: int
    total_discoverers: int
    single_bridge: bool = Field(
        default=False,
        description="True when every zone shares one bridge (flat mode): "
        "avahi has nothing to reflect there and the toggle only gates which "
        "devices may send mDNS on the LAN.",
    )


class CapabilityUpdateRequest(BaseModel):
    cast_receiver: bool
    cast_discoverer: bool


class CapabilityUpdateResponse(BaseModel):
    success: bool = True
    applied: bool = True
    device_mac: str
    cast_receiver: bool
    cast_discoverer: bool
    message: str


class ReflectorToggleRequest(BaseModel):
    enabled: bool


class ReflectorToggleResponse(BaseModel):
    success: bool
    enabled: bool
    message: str


_PORTS_CSV_PATTERN = re.compile(r"^\s*\d{1,5}(\s*,\s*\d{1,5})*\s*$")


class SmartHomeKnobsResponse(BaseModel):
    success: bool = True
    applied: bool | None = None
    message: str = ""
    avahi_log_level: str
    mdns_filter_drop_log_limit: str
    cast_receiver_tcp_ports: str
    cast_receiver_udp_ports: str
    source: str = Field(
        description="'override' (flat file) or 'system.conf' / 'default'."
    )


class SmartHomeKnobsUpdate(BaseModel):
    avahi_log_level: str = Field(
        description="avahi-daemon log level: debug | info | notice | warn | err"
    )
    mdns_filter_drop_log_limit: str = Field(
        description="iptables limit syntax like '5/min', '1/sec'."
    )
    cast_receiver_tcp_ports: str = Field(
        description="Comma-separated TCP port list (1-65535 each)."
    )
    cast_receiver_udp_ports: str = Field(
        description="Comma-separated UDP port list (1-65535 each)."
    )


def _get_mdns_knobs_override_path() -> str:
    from ...network.smart_home.knobs import knobs_override_path

    return knobs_override_path()


def _resolve_knobs_with_source() -> dict[str, Any]:
    from ...network.smart_home.knobs import resolve_mdns_knobs

    return resolve_mdns_knobs()


def _validate_knob_values(payload: SmartHomeKnobsUpdate) -> None:
    from ...network.smart_home.knobs import (
        ALLOWED_AVAHI_LOG_LEVELS,
        DROP_LOG_LIMIT_PATTERN,
    )

    if payload.avahi_log_level.strip().lower() not in ALLOWED_AVAHI_LOG_LEVELS:
        raise HTTPValidationError(
            detail=_("avahi_log_level must be one of: debug, info, notice, warn, err.")
        )
    if not DROP_LOG_LIMIT_PATTERN.match(payload.mdns_filter_drop_log_limit.strip()):
        raise HTTPValidationError(
            detail=_(
                "mdns_filter_drop_log_limit must look like '<N>/sec|min|hour|day'."
            )
        )
    for label, value in (
        ("cast_receiver_tcp_ports", payload.cast_receiver_tcp_ports),
        ("cast_receiver_udp_ports", payload.cast_receiver_udp_ports),
    ):
        if not _PORTS_CSV_PATTERN.match(value):
            raise HTTPValidationError(
                detail=_("%(label)s must be a comma-separated list of integers.")
                % {"label": label}
            )
        for raw in value.split(","):
            port = int(raw.strip())
            if not 1 <= port <= 65535:
                raise HTTPValidationError(
                    detail=_("%(label)s: port %(port)d is outside 1-65535.")
                    % {"label": label, "port": port}
                )


def _resolve_status_with_source() -> dict[str, Any]:
    from ...core.config import _get_mdns_reflector_override_path, _get_system_value

    override_path = _get_mdns_reflector_override_path()
    if os.path.exists(override_path):
        try:
            with open(override_path, encoding="utf-8") as fh:
                raw = fh.read().strip().lower()
            return {
                "enabled": raw in ("1", "true", "yes", "on"),
                "source": "override",
            }
        except OSError:
            pass
    sysconf_raw = _get_system_value("MDNS_REFLECTOR_ENABLED", None)
    if sysconf_raw is None:
        return {"enabled": False, "source": "default"}
    return {
        "enabled": str(sysconf_raw).strip().lower() == "true",
        "source": "system.conf",
    }


def _single_bridge() -> bool:
    from ...network.zones.manager import zone_manager

    bridges = {
        zone.bridge_name
        for zone in (getattr(zone_manager, "zones", None) or {}).values()
        if getattr(zone, "bridge_name", None)
    }
    return len(bridges) <= 1


async def avahi_service_running() -> bool | None:
    if sys.platform != "linux":
        return None
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    try:
        rc, _stdout, _stderr = await run_command_with_timeout(
            ["/sbin/rc-service", "avahi-daemon", "status"], timeout=2.0
        )
    except (
        Exception
    ):  # noqa: BLE001
        return None
    return {0: True, 3: False}.get(rc)


async def _collect_capability_devices(
    *, include_candidates: bool = False, strict: bool = False
) -> list[_DeviceCapabilityEntry]:
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    zones = tuple(zone_manager.zones)
    if device_service is None or not zones:
        if strict:
            raise RuntimeError("Smart Home assignments are unavailable")
        return []

    out: list[_DeviceCapabilityEntry] = []
    for zone_id in zones:
        zone_devs = (
            await device_service.get_zone_devices(zone_id, raise_on_error=True)
            if strict
            else await device_service.get_zone_devices(zone_id)
        )
        for d in zone_devs:
            if not d.device_mac:
                continue
            if not include_candidates and not (d.cast_receiver or d.cast_discoverer):
                continue
            out.append(
                _DeviceCapabilityEntry(
                    device_mac=d.device_mac,
                    device_name=d.device_name,
                    zone_id=d.zone_id,
                    is_active=d.is_active,
                    cast_receiver=d.cast_receiver,
                    cast_discoverer=d.cast_discoverer,
                )
            )
    if out:
        try:
            from ...core.database_keys import DatabaseKeys
            from ...devices.identity import resolve_identities

            identities = await resolve_identities(e.device_mac for e in out)
            for entry in out:
                try:
                    identity = identities.get(
                        DatabaseKeys.normalize_mac_for_key(entry.device_mac)
                    )
                except ValueError:
                    continue
                if identity is not None:
                    entry.device_name = identity.name
        except Exception:  # noqa: BLE001
            pass
    return out


@smart_home_router.get(
    "/smart-home/status",
    operation_id="Admin API-get_smart_home_status",
    response_model=SmartHomeStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Smart-home reflector master state + per-zone capability counts",
)
async def get_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> SmartHomeStatusResponse:
    try:
        resolved = _resolve_status_with_source()
        entries = await _collect_capability_devices()

        counts: dict[str, dict[str, int]] = {}
        for e in entries:
            slot = counts.setdefault(
                e.zone_id, {"receiver_count": 0, "discoverer_count": 0}
            )
            if e.cast_receiver:
                slot["receiver_count"] += 1
            if e.cast_discoverer:
                slot["discoverer_count"] += 1

        counts_list = [
            _SmartHomeCountsByZone(
                zone_id=zid,
                receiver_count=c["receiver_count"],
                discoverer_count=c["discoverer_count"],
            )
            for zid, c in sorted(counts.items())
        ]
        total_receivers = sum(c["receiver_count"] for c in counts.values())
        total_discoverers = sum(c["discoverer_count"] for c in counts.values())

        return SmartHomeStatusResponse(
            master_enabled=resolved["enabled"],
            service_running=await avahi_service_running(),
            master_source=resolved["source"],
            counts_by_zone=counts_list,
            total_receivers=total_receivers,
            total_discoverers=total_discoverers,
            single_bridge=_single_bridge(),
        )
    except Exception as exc:  # pragma: no cover
        _logger.error(f"smart_home status failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Smart-home status temporarily unavailable.")
        ) from exc


@smart_home_router.get(
    "/smart-home/devices",
    operation_id="Admin API-list_smart_home_devices",
    response_model=SmartHomeDevicesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List devices with at least one cast capability flag",
)
async def list_devices(
    candidates: bool = False,
    current_user: User = Depends(require_roles(["admin"])),
) -> SmartHomeDevicesResponse:
    try:
        entries = await _collect_capability_devices(include_candidates=candidates)
        return SmartHomeDevicesResponse(devices=entries)
    except Exception as exc:  # pragma: no cover
        _logger.error(f"smart_home devices failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Smart-home device list temporarily unavailable.")
        ) from exc


@smart_home_router.put(
    "/smart-home/devices/{device_mac}/capability",
    response_model=CapabilityUpdateResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Set cast_receiver / cast_discoverer flags on a device",
)
async def set_device_capability(
    request: CapabilityUpdateRequest,
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> CapabilityUpdateResponse:
    from ...core.database import db
    from ...network.smart_home.capabilities import reapply_smart_home_artefacts
    from ...network.zones.manager import zone_manager

    zone_id, assignment = await _find_assignment_by_mac(device_mac)
    if zone_id is None or assignment is None:
        raise HTTPNotFoundError(
            detail=_("No active zone assignment for the given MAC.")
        )

    device_service = zone_manager.device_service
    firewall_service = zone_manager.firewall_service
    if device_service is None or firewall_service is None:
        raise HTTPInternalError(detail=_("Zone services unavailable."))

    assignment.cast_receiver = request.cast_receiver
    assignment.cast_discoverer = request.cast_discoverer
    assignment_key = f"zone_assignment:{assignment.assignment_id}"
    try:
        await db.set(assignment_key, assignment.model_dump(mode="json"))
        await db.sadd("index:zone_assignment", assignment_key)
    except Exception as exc:
        _logger.error(f"smart_home capability persist failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Failed to persist capability change.")
        ) from exc

    await audit_logger.log_security_event(
        event_type="smart_home:capability_changed",
        username=current_user.username,
        details={
            "device_mac": device_mac,
            "zone_id": zone_id,
            "cast_receiver": request.cast_receiver,
            "cast_discoverer": request.cast_discoverer,
        },
        severity="medium",
    )

    try:
        applied, _apply_message = await reapply_smart_home_artefacts(
            device_service=device_service,
            firewall_service=firewall_service,
            zones_dict=zone_manager.zones,
            reason=f"capability_change:{device_mac}",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"reapply after capability change failed: {exc!r}")
        applied = False

    return CapabilityUpdateResponse(
        applied=applied,
        device_mac=device_mac,
        cast_receiver=request.cast_receiver,
        cast_discoverer=request.cast_discoverer,
        message=(
            _("Capability updated.")
            if applied
            else _("Saved, but not applied. Retry the change.")
        ),
    )


@smart_home_router.post(
    "/smart-home/reflector/toggle",
    response_model=ReflectorToggleResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Flip the mDNS reflector master toggle",
)
async def toggle_reflector(
    request: ReflectorToggleRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> ReflectorToggleResponse:
    from ...core.config import _get_mdns_reflector_override_path
    from ...network.smart_home.capabilities import (
        disable_smart_home_artefacts,
        reapply_smart_home_artefacts,
    )
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    firewall_service = zone_manager.firewall_service
    if device_service is None or firewall_service is None:
        raise HTTPInternalError(detail=_("Zone services unavailable."))

    override_path = _get_mdns_reflector_override_path()
    try:
        write_override_atomic(override_path, "1" if request.enabled else "0")
    except OSError as exc:
        _logger.error(f"smart_home toggle override write failed: {exc}", exc_info=True)
        raise HTTPValidationError(
            detail=_("Failed to write reflector override.")
        ) from exc

    await audit_logger.log_security_event(
        event_type="smart_home:reflector_toggled",
        username=current_user.username,
        details={"enabled": request.enabled},
        severity="high",
    )

    try:
        if request.enabled:
            ok, msg = await reapply_smart_home_artefacts(
                device_service=device_service,
                firewall_service=firewall_service,
                zones_dict=zone_manager.zones,
                reason=f"reflector_toggle_on:{current_user.username}",
            )
        else:
            ok, msg = await disable_smart_home_artefacts(
                device_service=device_service,
                firewall_service=firewall_service,
                zones_dict=zone_manager.zones,
                reason=f"reflector_toggle_off:{current_user.username}",
            )
    except Exception as exc:
        _logger.error(f"smart_home toggle orchestrator failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Reflector toggle orchestrator failed.")
        ) from exc

    return ReflectorToggleResponse(
        success=ok,
        enabled=request.enabled,
        message=msg,
    )


@smart_home_router.get(
    "/smart-home/knobs",
    response_model=SmartHomeKnobsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Smart-home operator knobs (avahi log level, drop log limit, cast ports)",
)
async def get_knobs(
    current_user: User = Depends(require_roles(["admin"])),
) -> SmartHomeKnobsResponse:
    resolved = _resolve_knobs_with_source()
    return SmartHomeKnobsResponse(
        avahi_log_level=resolved["values"]["avahi_log_level"],
        mdns_filter_drop_log_limit=resolved["values"]["mdns_filter_drop_log_limit"],
        cast_receiver_tcp_ports=resolved["values"]["cast_receiver_tcp_ports"],
        cast_receiver_udp_ports=resolved["values"]["cast_receiver_udp_ports"],
        source=resolved["source"],
    )


@smart_home_router.put(
    "/smart-home/knobs",
    response_model=SmartHomeKnobsResponse,
    responses=ADMIN_RESPONSES | WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update smart-home operator knobs (admin only)",
)
async def update_knobs(
    request: SmartHomeKnobsUpdate,
    current_user: User = Depends(require_roles(["admin"])),
) -> SmartHomeKnobsResponse:
    import json

    _validate_knob_values(request)

    override_path = _get_mdns_knobs_override_path()
    payload = {
        "avahi_log_level": request.avahi_log_level.strip().lower(),
        "mdns_filter_drop_log_limit": request.mdns_filter_drop_log_limit.strip(),
        "cast_receiver_tcp_ports": ",".join(
            str(int(p.strip())) for p in request.cast_receiver_tcp_ports.split(",")
        ),
        "cast_receiver_udp_ports": ",".join(
            str(int(p.strip())) for p in request.cast_receiver_udp_ports.split(",")
        ),
    }
    try:
        write_override_atomic(
            override_path, json.dumps(payload, ensure_ascii=False, indent=2)
        )
    except OSError as exc:
        _logger.error(f"smart_home knobs override write failed: {exc}", exc_info=True)
        raise HTTPInternalError(
            detail=_("Failed to write smart-home knobs override.")
        ) from exc

    await audit_logger.log_security_event(
        event_type="smart_home:knobs_updated",
        username=current_user.username,
        details=payload,
        severity="medium",
    )

    from ...network.smart_home.capabilities import reapply_smart_home_artefacts
    from ...network.zones.manager import zone_manager

    applied = False
    if (
        zone_manager.device_service is not None
        and zone_manager.firewall_service is not None
    ):
        try:
            applied, _message = await reapply_smart_home_artefacts(
                device_service=zone_manager.device_service,
                firewall_service=zone_manager.firewall_service,
                zones_dict=zone_manager.zones,
                reason=f"knobs_updated:{current_user.username}",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"reapply after knobs update failed: {exc!r}")

    return SmartHomeKnobsResponse(
        applied=applied,
        message=(
            _("Settings applied.")
            if applied
            else _("Saved, but not applied. Retry the change.")
        ),
        avahi_log_level=payload["avahi_log_level"],
        mdns_filter_drop_log_limit=payload["mdns_filter_drop_log_limit"],
        cast_receiver_tcp_ports=payload["cast_receiver_tcp_ports"],
        cast_receiver_udp_ports=payload["cast_receiver_udp_ports"],
        source="override",
    )
