#!/usr/bin/env python3

import logging as _audit_logging
import time

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.database import db
from ...core.exceptions import (
    HTTPConflictError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...i18n import _
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.middleware.rate_limiting.redis_limiter import redis_rate_limiter
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.services.topology_detector import TopologyDetector
from ...network.switch.inventory import switch_inventory
from ...network.zones import zone_manager
from ...network.zones.manager import TopologyModeConflictError
from ..models.responses import (
    ApplyTopologyResponse,
    AssignDeviceZoneResponse,
    GetTopologyResponse,
    RedetectTopologyResponse,
)
from ._common import crud_endpoint, standard_response

_audit_silent_logger = _audit_logging.getLogger(__name__)

topology_router = APIRouter(
    tags=["Topology"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


async def _enforce_topology_rate_limit(
    action: str, username: str, *, max_requests: int, window_seconds: int
) -> None:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"topology_{action}:{username}",
        max_requests=max_requests,
        window_seconds=window_seconds,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before changing the "
                "network topology again."
            )
            % {"remaining": remaining},
        )


class TopologyModeRequest(BaseModel):

    mode: str = Field(
        ...,
        description="Network mode: 'auto', 'vlan', or 'flat'",
        pattern=r"^(auto|vlan|flat)$",
    )
    confirm: bool = Field(
        ...,
        description="Must be true — explicit acknowledgement of a full zone rebuild",
    )
    expected_current_mode: str = Field(
        ...,
        description="Mode the caller believes is live ('vlan' or 'flat'); 409 on mismatch",
        pattern=r"^(vlan|flat)$",
    )

    @field_validator("confirm")
    @classmethod
    def _must_confirm(cls, v: bool) -> bool:
        if v is not True:
            raise ValueError("confirm must be true to apply a topology change")
        return v


async def _enforce_topology_step_up(
    username: str, http_request: Request | None = None
) -> None:
    from ...auth.fresh_proof import has_fresh_proof

    if http_request is None or not await has_fresh_proof(
        http_request, username, allow_tls=False
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "message": _(
                    "Fresh WebAuthn verification (within 5 minutes) is "
                    "required to change the network topology mode."
                ),
                "step_up_required": True,
                "username": username,
                "return_to": "/admin/network",
            },
        )


class DeviceZoneRequest(BaseModel):

    zone: str = Field(
        ...,
        description="Target zone ID",
        pattern=r"^[a-zA-Z0-9_-]+$",
    )


@topology_router.get(
    "/network/topology",
    response_model=GetTopologyResponse,
    responses=ADMIN_RESPONSES,
    summary="Get current network topology status",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("topology", "get", audit_log=False)
async def get_topology(
    current_user: User = Depends(require_roles(["admin"])),
):
    topology_info = await TopologyDetector.get_topology_info()

    upgrade_info = None
    try:
        upgrade_data = await db.get("system:topology_upgrade_available")
        if upgrade_data and isinstance(upgrade_data, dict):
            upgrade_info = upgrade_data
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )

    mode = zone_manager.topology.value
    if topology_info.get("mode") != mode:
        topology_info = {}
    if upgrade_info is not None and upgrade_info.get("suggested_mode") == mode:
        upgrade_info = None

    return standard_response(
        data={
            "mode": mode,
            "detected_at": topology_info.get("detected_at"),
            "reason": topology_info.get("reason", "unknown"),
            "override": topology_info.get("reason") == "config_override",
            "upgrade_available": upgrade_info,
            "switches": [switch.model_dump() for switch in await switch_inventory()],
        },
        message=_("Network mode: %(mode)s") % {"mode": mode},
    )


@topology_router.post(
    "/network/topology/redetect",
    response_model=RedetectTopologyResponse,
    responses=ADMIN_RESPONSES,
    summary="Force re-detection of network topology",
    status_code=status.HTTP_201_CREATED,
)
@crud_endpoint("topology", "redetect")
async def redetect_topology(
    current_user: User = Depends(require_roles(["admin"])),
):
    new_topology = await TopologyDetector.redetect()
    current_mode = zone_manager.topology.value

    return standard_response(
        data={
            "detected_mode": new_topology.value,
            "current_mode": current_mode,
            "mode_changed": new_topology.value != current_mode,
        },
        message=(
            _("Detected: %(detected)s (current: %(current)s)")
            % {
                "detected": new_topology.value,
                "current": current_mode,
            }
        ),
    )


@topology_router.post(
    "/network/topology/apply",
    response_model=ApplyTopologyResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {
            "model": ErrorEnvelope,
            "description": "Fresh WebAuthn step-up required (step_up_required).",
        },
        409: {
            "model": ErrorEnvelope,
            "description": "expected_current_mode does not match the live mode.",
        },
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid topology mode or confirm not true.",
        },
    },
    summary="Apply a new network topology mode",
    status_code=status.HTTP_201_CREATED,
)
@crud_endpoint("topology", "apply")
async def apply_topology_mode(
    request: TopologyModeRequest,
    http_request: Request = None,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_topology_rate_limit(
        "apply", current_user.username, max_requests=5, window_seconds=60
    )
    await _enforce_topology_step_up(current_user.username, http_request)
    try:
        result = await zone_manager.apply_topology_mode(
            request.mode, expected_current_mode=request.expected_current_mode
        )
    except TopologyModeConflictError as error:
        raise HTTPConflictError(
            detail=_(
                "Topology mode changed underneath you: live mode is "
                "%(live)s, request expected %(expected)s. Reload and retry."
            )
            % {"live": error.current_mode, "expected": request.expected_current_mode}
        ) from error

    return standard_response(
        data=result,
        message=(
            _("Topology mode applied: %(previous)s -> %(new)s")
            % {"previous": result["previous_mode"], "new": result["new_mode"]}
        ),
    )


@topology_router.post(
    "/devices/{mac}/zone",
    response_model=AssignDeviceZoneResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Target zone not found."},
        422: {"model": ErrorEnvelope, "description": "Invalid MAC address format."},
    },
    summary="Move a device to a different zone (flat-mode assignment)",
    status_code=status.HTTP_201_CREATED,
)
@crud_endpoint("device zone", "assign")
async def assign_device_zone(
    mac: str,
    request: DeviceZoneRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_topology_rate_limit(
        "assign_zone", current_user.username, max_requests=30, window_seconds=60
    )

    zone_id = request.zone

    zone = await zone_manager.get_zone_info(zone_id)
    if not zone:
        raise HTTPNotFoundError(
            detail=_("Zone '%(zone_id)s' not found") % {"zone_id": zone_id},
        )

    from ...infrastructure.validation.validators.unified import (
        validate_mac_address,
    )

    validated_mac = validate_mac_address(mac)
    if not validated_mac:
        raise HTTPValidationError(
            detail=_("Invalid MAC address: %(mac)s") % {"mac": mac},
        )

    device_name = validated_mac
    try:
        from ...devices.identity import resolve_identity

        identity = await resolve_identity(validated_mac)
        if identity is not None:
            device_name = identity.name
    except Exception:  # noqa: BLE001
        pass

    assignment = await zone_manager.assign_device_to_zone(
        device_mac=validated_mac,
        device_name=device_name,
        zone_id=zone_id,
        assigned_by=current_user.username,
    )

    return standard_response(
        data={
            "mac": validated_mac,
            "zone": zone_id,
            "assignment_id": assignment.assignment_id,
        },
        message=_("Device %(validated_mac)s assigned to zone %(zone_id)s")
        % {"validated_mac": validated_mac, "zone_id": zone_id},
    )
