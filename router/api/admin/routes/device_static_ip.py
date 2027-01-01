from __future__ import annotations

from fastapi import APIRouter, Depends, Path, Request
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.database import db
from ...core.exceptions import HTTPConflictError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.zones.services import static_ip as static_ip_service

_MAC_PATTERN = r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$"

device_static_ip_router = APIRouter(
    tags=["Devices"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class DeviceStaticIpResponse(BaseModel):
    success: bool = True
    device_mac: str
    zone_id: str | None = None
    supported: bool = Field(
        description="A fixed address can be set for this device right now."
    )
    reason: str | None = Field(
        default=None, description="Machine-readable reason when not supported."
    )
    reason_text: str | None = None
    static_ip: str | None = None
    current_ip: str | None = None
    current_ip_pinnable: bool = False
    static_ip_effective: bool = Field(
        default=False,
        description="The saved address is still served (inside the zone range, held by no one else).",
    )
    range_start: str | None = None
    range_end: str | None = None
    free_addresses: list[str] = Field(default_factory=list)


class DeviceStaticIpUpdateRequest(BaseModel):
    ip_address: str = Field(..., min_length=7, max_length=15)


class DeviceStaticIpUpdateResponse(BaseModel):
    success: bool = True
    device_mac: str
    zone_id: str | None = None
    static_ip: str | None = None
    previous: str | None = None
    current_ip: str | None = None
    moved: bool = False
    message: str


def _reason_text(reason: str | None) -> str | None:
    if not reason:
        return None
    texts = {
        "no_zone_assignment": _(
            "This device has no zone assignment with a MAC address. Authorise it"
            " into a zone first."
        ),
        "vlan_mode": _(
            "Fixed addresses are available in flat network mode only. In VLAN"
            " mode the address comes from the network the device is connected to."
        ),
        "zone_admin": _(
            "Admin zone addresses are reserved automatically by the admin"
            " certificate."
        ),
        "zone_isolation": _(
            "A device waiting for approval cannot get a fixed address. Move it"
            " to a zone first."
        ),
        "zone_without_range": _("The device's zone has no address range."),
        "invalid_ip": _("Not a valid IPv4 address."),
        "outside_zone_range": _("The address is outside the zone's range."),
        "address_pinned": _("Another device already has this fixed address."),
        "address_reserved": _("This address is reserved for an admin certificate."),
        "address_leased": _("Another device is using this address right now."),
        "address_router": _("This is the router's own address."),
        "address_in_use": _(
            "Another device answers on this address right now (it may have it"
            " set by hand)."
        ),
    }
    return texts.get(reason, _("A fixed address is not available for this device."))


def _raise(err: static_ip_service.StaticIpError) -> None:
    detail = _reason_text(err.code) or err.message
    if err.status == 422:
        raise HTTPValidationError(detail=detail)
    raise HTTPConflictError(detail=detail)


async def _refuse_while_zone_change_runs(device_mac: str) -> None:
    from .devices import _zone_change_inflight_key

    if await db.exists(_zone_change_inflight_key(device_mac)):
        raise HTTPConflictError(
            detail=_(
                "The device is changing zones. Wait until it has reconnected and"
                " try again."
            )
        )


async def _refuse_moving_own_device(
    http_request: Request,
    device_mac: str,
    target_ip: str,
    current_ip: str | None,
    username: str,
) -> None:
    if current_ip and current_ip == target_ip:
        return
    from ...network.utilities import get_client_ip, get_mac_from_ip

    try:
        caller_mac = await get_mac_from_ip(get_client_ip(http_request))
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"caller MAC lookup failed: {exc}")
        return
    if not caller_mac or caller_mac.lower() != device_mac:
        return
    await audit_logger.log_security_event(
        event_type="admin_self_lockout_prevented",
        username=username,
        severity="medium",
        details={"device_mac": device_mac, "target_ip": target_ip},
    )
    raise HTTPConflictError(
        detail=_(
            "This is the device you are using to manage the router. Giving it a"
            " new address would disconnect it; you can only fix the address it"
            " has now."
        )
    )


@device_static_ip_router.get(
    "/devices/{device_mac}/static-ip",
    response_model=DeviceStaticIpResponse,
    responses=ADMIN_RESPONSES,
    summary="Fixed address options for a device",
)
async def get_device_static_ip(
    device_mac: str = Path(..., pattern=_MAC_PATTERN),
    current_user: User = Depends(require_admin),
) -> DeviceStaticIpResponse:
    state = await static_ip_service.describe(device_mac.lower())
    return DeviceStaticIpResponse(
        device_mac=state.device_mac,
        zone_id=state.zone_id,
        supported=state.supported,
        reason=state.reason,
        reason_text=_reason_text(state.reason),
        static_ip=state.static_ip,
        current_ip=state.current_ip,
        current_ip_pinnable=state.current_ip_pinnable,
        static_ip_effective=state.static_ip_effective,
        range_start=state.range_start,
        range_end=state.range_end,
        free_addresses=state.free_addresses,
    )


@device_static_ip_router.put(
    "/devices/{device_mac}/static-ip",
    response_model=DeviceStaticIpUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Give a device a fixed address in its zone",
)
async def set_device_static_ip(
    request: DeviceStaticIpUpdateRequest,
    http_request: Request,
    device_mac: str = Path(..., pattern=_MAC_PATTERN),
    current_user: User = Depends(require_admin),
) -> DeviceStaticIpUpdateResponse:
    mac = device_mac.lower()
    await _refuse_while_zone_change_runs(mac)
    state = await static_ip_service.describe(mac)
    await _refuse_moving_own_device(
        http_request,
        mac,
        request.ip_address.strip(),
        state.current_ip,
        current_user.username,
    )
    try:
        result = await static_ip_service.pin(
            device_mac.lower(), request.ip_address, current_user.username
        )
    except static_ip_service.StaticIpError as err:
        _raise(err)
        raise
    if result["moved"]:
        message = _(
            "Fixed address %(ip)s saved. The device is reconnecting to take it."
        ) % {"ip": result["static_ip"]}
    else:
        message = _("Fixed address %(ip)s saved.") % {"ip": result["static_ip"]}
    return DeviceStaticIpUpdateResponse(
        device_mac=device_mac.lower(),
        zone_id=result["zone_id"],
        static_ip=result["static_ip"],
        previous=result["previous"],
        current_ip=result["current_ip"],
        moved=result["moved"],
        message=message,
    )


@device_static_ip_router.delete(
    "/devices/{device_mac}/static-ip",
    response_model=DeviceStaticIpUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Return a device to a dynamic address",
)
async def clear_device_static_ip(
    device_mac: str = Path(..., pattern=_MAC_PATTERN),
    current_user: User = Depends(require_admin),
) -> DeviceStaticIpUpdateResponse:
    await _refuse_while_zone_change_runs(device_mac.lower())
    try:
        result = await static_ip_service.unpin(
            device_mac.lower(), current_user.username
        )
    except static_ip_service.StaticIpError as err:
        _raise(err)
        raise
    return DeviceStaticIpUpdateResponse(
        device_mac=device_mac.lower(),
        zone_id=result["zone_id"],
        static_ip=None,
        previous=result["previous"],
        message=_(
            "The device gets a dynamic address from its zone again at its next"
            " renewal."
        ),
    )


__all__ = ["device_static_ip_router"]
