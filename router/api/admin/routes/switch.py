#!/usr/bin/env python3

import ipaddress
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from api.i18n import _

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.fresh_proof import has_fresh_proof
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.switch.drivers.snmp_qbridge import SnmpQBridgeDriver
from ...network.switch.models import SwitchCredentials
from ...network.switch.orchestrator import (
    SwitchCredentialsStorageError,
    SwitchManagementUnreachable,
    SwitchRegistrationError,
    SwitchStateUnreadable,
    SwitchWriteRefused,
    UplinkState,
    access_vlan_refusal,
    switch_orchestrator,
    switch_vlan_map,
    zone_vlan_map,
)
from ...network.utilities import get_client_ip
from ..models.responses import (
    SimpleSuccessResponse,
    SwitchListResponse,
    SwitchStatusResponse,
    SwitchVLANSyncResponse,
)
from ._common import crud_endpoint, standard_response

switch_router = APIRouter(
    tags=["Switch Management"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class SwitchCredentialsRequest(BaseModel):

    username: str = Field(
        ..., min_length=1, max_length=64, description="Switch admin username"
    )
    password: str = Field(
        ..., min_length=1, max_length=64, description="Switch admin password"
    )


class SnmpSwitchRequest(BaseModel):

    ip: str = Field(..., max_length=45, description="Switch management address")
    uplink_port: int | None = Field(
        None,
        ge=1,
        le=512,
        description=(
            "Bridge port that leads to the router; omitted = found from the "
            "switch's forwarding table"
        ),
    )
    username: str = Field(
        ...,
        min_length=1,
        max_length=32,
        pattern=r"^[\x21-\x7e]+$",
        description="SNMPv3 user",
    )
    auth_protocol: Literal["sha", "sha224", "sha256", "sha384", "sha512"]
    auth_key: str = Field(..., min_length=8, max_length=64)
    priv_protocol: Literal["aes128", "aes192", "aes256", "aes192c", "aes256c"]
    priv_key: str = Field(..., min_length=8, max_length=64)

    @field_validator("ip")
    @classmethod
    def _private_address(cls, value: str) -> str:
        addr = ipaddress.ip_address(value.strip())
        if (
            not addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
        ):
            raise ValueError("must be a private LAN address")
        return str(addr)


class PortVlanRequest(BaseModel):

    vlan_id: int = Field(
        ..., ge=1, le=4094, description="VLAN ID to assign (1 = back to the LAN)"
    )


class UplinkRequest(BaseModel):

    port: int | None = Field(
        None, ge=1, le=512, description="Switch port, or null for auto-detection"
    )


_STEP_UP_WINDOW_SECONDS = 300

_logger = get_module_logger(__name__)


async def _audit_switch(event_type: str, user: User, details: dict) -> None:
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type=event_type,
            username=user.username,
            details=details,
            severity="medium",
        )
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"Switch audit event {event_type} not written: {e}")


def _state_unreadable() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "code": "switch.error.state_unreadable",
            "message": _(
                "The router could not read its switch settings. Nothing was "
                "changed; try again in a moment."
            ),
        },
    )


async def _require_fresh_proof(request: Request, username: str) -> None:
    from ...network.ports import service as port_service

    if not port_service.household_active():
        return
    if await has_fresh_proof(request, username, _STEP_UP_WINDOW_SECONDS):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
            "message": _(
                "Confirm it is you (passkey sign-in within the last 5 minutes, "
                "or the admin certificate) before changing the switch."
            ),
            "step_up_required": True,
            "username": username,
        },
    )


async def _refuse_admin_behind_switch(request: Request, switch_mac: str) -> None:
    from ...network.ports import service as port_service

    switches = await switch_orchestrator.get_all_switches()
    info = next((s for s in switches if s.mac.upper() == switch_mac), None)
    if info is None or not info.ip:
        return
    admin = await port_service.admin_attachment(get_client_ip(request))
    if admin is None:
        return
    switch_side = await port_service.admin_attachment(info.ip)
    if switch_side is None or switch_side.port != admin.port:
        return
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "code": "switch.error.admin_behind_switch",
            "message": _(
                "Your device reaches the router through this switch, and the "
                "switch cannot tell which of its ports is yours. Change its "
                "ports from Wi-Fi or from another router port."
            ),
        },
    )


def _uplink_error(code: str, state: UplinkState | None = None) -> HTTPException:
    detected = state.detected if state else None
    chosen = state.override if state else None
    if code == "uplink_mismatch":
        message = _(
            "Port %(chosen)s is set as the switch's port to the router, but the "
            "switch sees the router on port %(detected)s. Check the cable and "
            "confirm the uplink port before changing the switch."
        ) % {"chosen": chosen, "detected": detected}
    elif code == "uplink_port":
        message = _("This port leads to the router and stays a trunk.")
    else:
        message = _(
            "The router cannot tell which port of this switch leads to it. "
            "Choose the uplink port on the switch panel first."
        )
    return HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "code": f"switch.error.{code}",
            "message": message,
            "uplink": state.as_dict() if state else None,
        },
    )


def _refuse_unserved_vlan(vlan_id: int, vlan_map: dict | None = None) -> None:
    refusal = access_vlan_refusal(vlan_id, vlan_map)
    if refusal is None:
        return
    if refusal == "flat_mode":
        message = _(
            "The router runs without VLANs, so a switch port moved to a VLAN "
            "would lose its connection. Switch the zones to VLAN mode first."
        )
    else:
        message = _(
            "No zone uses VLAN %(vlan_id)s, so the router would not receive "
            "this port's traffic. Pick the VLAN of an existing zone."
        ) % {"vlan_id": vlan_id}
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={"code": f"switch.error.{refusal}", "message": message},
    )


async def _refuse_unrouted_vlan(switch_mac: str, vlan_id: int | None) -> None:
    from ...network.switch.overview import router_port_of

    switches = await switch_orchestrator.get_all_switches()
    info = next((s for s in switches if s.mac.upper() == switch_mac), None)
    if info is None:
        return
    zone_vids = {z["vlan_id"] for z in zone_vlan_map().values()}
    router_port = await router_port_of(getattr(info, "ip", None), zone_vids, True)
    if router_port is None or router_port["uplink"] in ("trunk", "tagged"):
        return
    port = router_port["name"]
    if router_port["uplink"] == "not_trunk":
        message = _(
            "The switch hangs off router port %(port)s, which is not a VLAN "
            "trunk: the router would drop the zone VLANs it sends. Make "
            "%(port)s the VLAN trunk on the Ports page, or plug the switch "
            "into the trunk port."
        ) % {"port": port}
    elif vlan_id is not None and vlan_id in router_port["missing_vlans"]:
        message = _(
            "Router port %(port)s does not carry VLAN %(vlan_id)s, so a "
            "device on this switch port would have no connection. Add the "
            "zone to the trunk of %(port)s on the Ports page first."
        ) % {"port": port, "vlan_id": vlan_id}
    else:
        return
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={"code": "switch.error.router_port_not_trunk", "message": message},
    )


@switch_router.get(
    "/network/switches/overview",
    response_model=SwitchStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Managed switches with the router side of their uplink",
)
@crud_endpoint("switch overview", "get", audit_log=False)
async def switches_overview(
    current_user: User = Depends(require_roles(["admin"])),
):
    from ...network.switch.overview import overview

    data = await overview()
    return standard_response(
        data=data, count=len(data["switches"]) + len(data.get("observed_switches", ()))
    )


@switch_router.get(
    "/network/switch",
    response_model=SwitchListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all discovered managed switches on the LAN",
)
@crud_endpoint("switch", "list", audit_log=False)
async def list_switches(
    current_user: User = Depends(require_roles(["admin"])),
):
    switches = await switch_orchestrator.get_all_switches()

    return standard_response(
        data=[s.model_dump() for s in switches],
        message=_("Found %(count)s managed switch(es)") % {"count": len(switches)},
        count=len(switches),
    )


@switch_router.post(
    "/network/switch/discover",
    response_model=SwitchListResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Force re-discovery of managed switches on the LAN",
)
@crud_endpoint("switch", "discover")
async def discover_switches(
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _require_fresh_proof(http_request, current_user.username)
    discovered = await switch_orchestrator.rediscover()

    return standard_response(
        data=[s.model_dump() for s in discovered],
        message=_("Discovery complete: %(count)s switch(es) found")
        % {"count": len(discovered)},
        count=len(discovered),
    )


def _registration_error(code: str) -> HTTPException:
    messages = {
        "unreachable": (
            status.HTTP_503_SERVICE_UNAVAILABLE,
            _(
                "The switch did not answer over SNMPv3. Check its address, that "
                "SNMPv3 is on, and the user, keys and protocols."
            ),
        ),
        "no_qbridge": (
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            _(
                "The switch answers SNMP but does not offer the 802.1Q bridge "
                "MIB (Q-BRIDGE-MIB), so its VLANs cannot be managed this way."
            ),
        ),
        "no_bridge_address": (
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            _("The switch does not report its bridge MAC address over SNMP."),
        ),
        "uplink_out_of_range": (
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            _("The switch has no port with that number."),
        ),
        "snmp_credentials_required": (
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            _("SNMPv3 user, keys and protocols are required."),
        ),
        "state_unreadable": (
            status.HTTP_503_SERVICE_UNAVAILABLE,
            _(
                "The router could not read its switch settings. Nothing was "
                "changed; try again in a moment."
            ),
        ),
    }
    code_status, message = messages.get(
        code,
        (
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            _("The switch could not be saved. Try again."),
        ),
    )
    return HTTPException(
        status_code=code_status,
        detail={"code": f"switch.error.{code}", "message": message},
    )


@switch_router.post(
    "/network/switch/snmp",
    response_model=SwitchListResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Add a switch managed over SNMPv3 (Q-BRIDGE-MIB)",
)
@crud_endpoint("switch", "create")
async def add_snmp_switch(
    request: SnmpSwitchRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _require_fresh_proof(http_request, current_user.username)
    credentials = SwitchCredentials(
        ip=request.ip,
        username=request.username,
        password="",
        snmp_auth_protocol=request.auth_protocol,
        snmp_auth_key=request.auth_key,
        snmp_priv_protocol=request.priv_protocol,
        snmp_priv_key=request.priv_key,
    )
    try:
        info = await switch_orchestrator.register_snmp_switch(
            request.ip, request.uplink_port, credentials
        )
    except SwitchRegistrationError as e:
        raise _registration_error(e.code) from None
    await _audit_switch(
        "switch_added",
        current_user,
        {
            "switch_mac": info.mac,
            "ip": request.ip,
            "driver": SnmpQBridgeDriver.DRIVER_ID,
            "uplink_port": request.uplink_port,
        },
    )

    return standard_response(
        data=[info.model_dump()],
        message=_("Switch %(model)s added") % {"model": info.model or info.mac},
        count=1,
    )


@switch_router.delete(
    "/network/switch/{mac}",
    response_model=SimpleSuccessResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Switch not found"}},
    status_code=status.HTTP_200_OK,
    summary="Remove a switch that was added by address",
)
@crud_endpoint("switch", "delete")
async def remove_switch(
    mac: str,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)
    await _require_fresh_proof(http_request, current_user.username)
    try:
        removed = await switch_orchestrator.unregister_switch(mac)
    except SwitchStateUnreadable:
        raise _state_unreadable() from None
    if not removed:
        raise HTTPNotFoundError(
            detail=_("Switch %(mac)s was not added by address") % {"mac": mac}
        )
    await _audit_switch("switch_removed", current_user, {"switch_mac": mac})
    return standard_response(message=_("Switch %(mac)s removed") % {"mac": mac})


@switch_router.get(
    "/network/switch/{mac}",
    response_model=SwitchStatusResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "Switch not found"}},
    status_code=status.HTTP_200_OK,
    summary="Get full status of a specific managed switch",
)
@crud_endpoint("switch", "get", audit_log=False)
async def get_switch_status(
    mac: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)

    status = await switch_orchestrator.get_switch_status(mac)
    if not status:
        raise HTTPNotFoundError(
            detail=_("Switch %(mac)s not found") % {"mac": mac},
        )

    return standard_response(data=status.model_dump())


@switch_router.get(
    "/network/switch/{mac}/vlans",
    response_model=SwitchStatusResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Switch not found"},
        503: {"description": "Switch temporarily unreachable"},
    },
    status_code=status.HTTP_200_OK,
    summary="Get current 802.1Q VLAN configuration from a switch",
)
@crud_endpoint("switch VLAN config", "get", audit_log=False)
async def get_switch_vlans(
    mac: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)

    status = await switch_orchestrator.get_switch_status(mac)
    if not status:
        raise HTTPNotFoundError(detail=_("Switch %(mac)s not found") % {"mac": mac})

    if not status.connected:
        raise HTTPServiceUnavailableError(
            detail=_("Switch %(mac)s not connected: %(status_error)s")
            % {"mac": mac, "status_error": status.error},
        )

    return standard_response(
        data=[v.model_dump() for v in status.vlans],
        count=len(status.vlans),
    )


@switch_router.post(
    "/network/switch/{mac}/vlans/sync",
    response_model=SwitchVLANSyncResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Switch not found"}},
    status_code=status.HTTP_200_OK,
    summary="Synchronize GADNET zone VLANs to a managed switch",
)
@crud_endpoint("switch VLANs", "sync")
async def sync_switch_vlans(
    mac: str,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)
    await _require_fresh_proof(http_request, current_user.username)
    await _refuse_unrouted_vlan(mac, None)

    report = await switch_orchestrator.sync_switch(mac)

    if report is None:
        raise HTTPNotFoundError(
            detail=_("Switch %(mac)s not found or not connected") % {"mac": mac},
        )
    if report.refusal == "state_unreadable":
        raise _state_unreadable()
    if report.refusal:
        raise _uplink_error(report.refusal, _state_of(report.uplink))

    success = report.success
    await _audit_switch(
        "switch_vlans_synced",
        current_user,
        {
            "switch_mac": mac,
            "uplink_port": report.uplink.get("effective"),
            "success": success,
            "adopted_ports": report.adopted,
        },
    )
    if success and report.save_required:
        message = _(
            "VLANs synced. Save the configuration on the switch itself, or it "
            "loses the change when it restarts."
        )
    elif success:
        message = _("VLANs synced successfully")
    else:
        message = _("VLAN sync had errors")
    return standard_response(
        data={
            "synced": success,
            "save_required": report.save_required,
            "uplink_port": report.uplink.get("effective"),
        },
        message=message,
    )


def _state_of(uplink: dict) -> UplinkState:
    return UplinkState(
        detected=uplink.get("detected"),
        override=uplink.get("override"),
    )


@switch_router.put(
    "/network/switch/{mac}/uplink",
    response_model=SwitchStatusResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Switch not found"}},
    status_code=status.HTTP_200_OK,
    summary="Choose the switch port that leads to the router",
)
@crud_endpoint("switch uplink", "update")
async def set_switch_uplink(
    mac: str,
    request: UplinkRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)
    switch = next(
        (
            s
            for s in await switch_orchestrator.get_all_switches()
            if s.mac.upper() == mac
        ),
        None,
    )
    if switch is None:
        raise HTTPNotFoundError(detail=_("Switch %(mac)s not found") % {"mac": mac})
    if request.port is not None and request.port > switch.ports:
        raise HTTPValidationError(
            detail=_("The switch has no port %(port)s") % {"port": request.port}
        )
    await _require_fresh_proof(http_request, current_user.username)
    try:
        state = await switch_orchestrator.set_uplink_override(mac, request.port)
    except SwitchStateUnreadable:
        raise _state_unreadable() from None
    await _audit_switch(
        "switch_uplink_changed",
        current_user,
        {
            "switch_mac": mac,
            "uplink_port": request.port,
            "detected_port": state.detected,
            "uplink_verified": state.verified,
        },
    )
    return standard_response(
        data=state.as_dict(),
        message=(
            _("Port %(port)s is the switch's port to the router.")
            % {"port": request.port}
            if request.port is not None
            else _("The router finds the switch's port to it by itself.")
        ),
    )


@switch_router.get(
    "/network/switch/{mac}/ports",
    response_model=SwitchStatusResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Switch not found"},
        503: {"description": "Switch temporarily unreachable"},
    },
    status_code=status.HTTP_200_OK,
    summary="Get port status for a managed switch",
)
@crud_endpoint("switch ports", "get", audit_log=False)
async def get_switch_ports(
    mac: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)

    status = await switch_orchestrator.get_switch_status(mac)
    if not status:
        raise HTTPNotFoundError(detail=_("Switch %(mac)s not found") % {"mac": mac})

    if not status.connected:
        raise HTTPServiceUnavailableError(
            detail=_("Switch %(mac)s not connected: %(status_error)s")
            % {"mac": mac, "status_error": status.error},
        )

    return standard_response(
        data=[p.model_dump() for p in status.port_status],
        count=len(status.port_status),
    )


@switch_router.put(
    "/network/switch/{mac}/ports/{port}",
    response_model=SimpleSuccessResponse,
    responses=WRITE_RESPONSES | {404: {"description": "Switch not found"}},
    status_code=status.HTTP_200_OK,
    summary="Set the VLAN assignment for a specific switch port",
)
@crud_endpoint("switch port", "update")
async def set_port_vlan(
    mac: str,
    port: int,
    request: PortVlanRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)

    if port < 1:
        raise HTTPValidationError(detail=_("Invalid port number"))
    switch = next(
        (
            s
            for s in await switch_orchestrator.get_all_switches()
            if s.mac.upper() == mac
        ),
        None,
    )
    if switch is None:
        raise HTTPNotFoundError(detail=_("Switch %(mac)s not found") % {"mac": mac})
    vlan_map = await switch_vlan_map(getattr(switch, "ip", None))
    _refuse_unserved_vlan(request.vlan_id, vlan_map)
    if port > getattr(switch, "ports", port):
        raise HTTPValidationError(
            detail=_("The switch has no port %(port)s") % {"port": port}
        )
    try:
        state = await switch_orchestrator.resolve_uplink(mac)
    except SwitchStateUnreadable:
        raise _state_unreadable() from None
    if state.refusal:
        raise _uplink_error(state.refusal, state)
    if port == state.effective:
        raise _uplink_error("uplink_port", state)
    await _require_fresh_proof(http_request, current_user.username)
    await _refuse_admin_behind_switch(http_request, mac)
    await _refuse_unrouted_vlan(mac, request.vlan_id)

    try:
        success = await switch_orchestrator.set_device_port_vlan(
            mac, port, request.vlan_id
        )
    except SwitchWriteRefused as e:
        raise _uplink_error(e.code) from None
    except SwitchStateUnreadable:
        raise _state_unreadable() from None
    await _audit_switch(
        "switch_port_vlan_changed",
        current_user,
        {
            "switch_mac": mac,
            "port": port,
            "vlan_id": request.vlan_id,
            "uplink_port": state.effective,
            "uplink_verified": state.verified,
            "success": success,
        },
    )

    if not success:
        raise HTTPInternalError(
            detail=_("Failed to set port %(port)s to VLAN %(request_vlan_id)s")
            % {"port": port, "request_vlan_id": request.vlan_id},
        )

    if getattr(switch, "driver_id", None) == SnmpQBridgeDriver.DRIVER_ID:
        return standard_response(
            message=_(
                "Port %(port)s set to VLAN %(vlan_id)s. Save the configuration "
                "on the switch itself, or it loses the change when it restarts."
            )
            % {"port": port, "vlan_id": request.vlan_id}
        )
    return standard_response(
        message=_("Port %(port)s set to VLAN %(vlan_id)s")
        % {"port": port, "vlan_id": request.vlan_id}
    )


@switch_router.post(
    "/network/switch/{mac}/credentials",
    response_model=SimpleSuccessResponse,
    responses=WRITE_RESPONSES
    | {
        422: {"description": "Invalid request or switch login rejected"},
        503: {"description": "Switch web management or credential storage unavailable"},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Update management credentials for a switch and reconnect",
)
@crud_endpoint("switch credentials", "update")
async def update_switch_credentials(
    mac: str,
    request: SwitchCredentialsRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    mac = _validate_mac(mac)
    await _require_fresh_proof(http_request, current_user.username)
    switches = await switch_orchestrator.get_all_switches()
    if any(
        s.mac.upper() == mac and s.driver_id == SnmpQBridgeDriver.DRIVER_ID
        for s in switches
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "switch.error.snmp_use_register",
                "message": _(
                    "This switch uses SNMPv3 keys, not a password. Add it again "
                    "with the new keys."
                ),
            },
        )

    try:
        success = await switch_orchestrator.update_credentials(
            mac, request.username, request.password
        )
    except SwitchManagementUnreachable as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "switch.error.management_unreachable",
                "message": _(
                    "The router cannot reach the switch on its management LAN. Check its IP address and DHCP settings."
                ),
            },
        ) from exc
    except SwitchCredentialsStorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "switch.error.credentials_storage",
                "message": _(
                    "The switch accepted the login, but the router could not save the credentials."
                ),
            },
        ) from exc

    if not success:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "code": "switch.error.credentials_rejected",
                "message": _(
                    "Failed to reconnect to switch %(mac)s with new credentials"
                )
                % {"mac": mac},
            },
        )

    return standard_response(message=_("Credentials updated and switch reconnected"))


def _validate_mac(mac: str) -> str:
    mac = mac.upper().replace("-", ":")
    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        raise HTTPValidationError(
            detail=_("Invalid MAC address format: %(mac)s") % {"mac": mac},
        )
    return mac
