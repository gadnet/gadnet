from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.fresh_proof import has_fresh_proof
from ...i18n import _
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.ports import service, wan_switch
from ...network.ports.checks import best_practice_checks
from ...network.utilities import get_client_ip
from ...network.zones.utils import _finish_zone_write

if TYPE_CHECKING:
    from ..models.requests import ZoneCreateRequest

logger = get_module_logger(__name__)

ports_router = APIRouter(
    tags=["Ports"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_STEP_UP_WINDOW_SECONDS = 300


class PortsOverviewResponse(BaseModel):

    stage: str
    bridge: str
    ports: list[dict[str, Any]]
    absent_pins: list[dict[str, Any]] = Field(default_factory=list)
    unsupported: list[dict[str, Any]]
    wan: str | None = None
    wan_state: str | None = None
    topology: str | None = None
    network_mode: str
    kernel: str | None = None
    vlan_mode: bool = False
    wan_l3: str | None = None
    wan_config: dict[str, Any] = Field(default_factory=dict)
    pppoe_available: bool = False
    failover: dict[str, Any] = Field(default_factory=dict)
    zones: list[dict[str, Any]] = Field(default_factory=list)
    wan_switch: dict[str, Any] | None = None
    confirm_seconds: int
    checks: list[dict[str, Any]] = Field(default_factory=list)


class PortRoleRequest(BaseModel):
    role: Literal["wan", "wan2", "lan", "trunk", "off", "zone"]
    zone_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    previous_wan_role: Literal["off", "lan"] = "off"


class PortSettingsRequest(BaseModel):

    name: str | None = Field(default=None, max_length=32)
    description: str | None = Field(default=None, max_length=120)
    mtu: int | None = Field(default=None, ge=576, le=9216)
    clear_mtu: bool = False
    link: (
        Literal[
            "auto",
            "10-half",
            "10-full",
            "100-half",
            "100-full",
            "1000-full",
            "2500-full",
            "5000-full",
            "10000-full",
        ]
        | None
    ) = None


class TrunkZone(BaseModel):
    zone: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    vid: int | None = Field(default=None, ge=1, le=4094)


class PortTrunkRequest(BaseModel):
    native: str = Field(default="lan", pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    tagged: list[TrunkZone] = Field(default_factory=list, max_length=64)


class PortTrunkResponse(BaseModel):
    applied: bool
    trunk: dict[str, Any]
    changes: list[str] = Field(default_factory=list)


class PortSegmentRequest(BaseModel):

    zone_id: str = Field(min_length=2, max_length=10, pattern=r"^[a-z][a-z0-9_]*$")
    zone_name: str = Field(
        min_length=2, max_length=64, pattern=r"^[^\x00-\x1f\x7f,]{2,64}$"
    )
    vlan_id: int = Field(ge=2, le=4094)
    subnet: str = Field(pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$")
    dhcp_range_start: str = Field(max_length=15)
    dhcp_range_end: str = Field(max_length=15)
    internet_access: bool = True
    mode: Literal["access", "trunk"] = "access"
    subnet_v6: str | None = Field(default=None, max_length=43)
    gateway_v6: str | None = Field(default=None, max_length=39)
    ipv6_enabled: bool = False


class PortSegmentResponse(BaseModel):
    applied: bool
    zone: dict[str, Any]
    pin_error: dict[str, Any] | None = None
    wan_switch: dict[str, Any] | None = None


class SegmentSuggestionResponse(BaseModel):
    vlan_id: int | None = None
    subnet: str | None = None
    gateway: str | None = None
    dhcp_range_start: str | None = None
    dhcp_range_end: str | None = None


class WanConfigRequest(BaseModel):

    mode: Literal["dhcp", "static", "pppoe"] = "dhcp"
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    mac_clone: str = Field(default="", max_length=17)
    static_address: str = Field(default="", max_length=18)
    static_gateway: str = Field(default="", max_length=15)
    static_dns: list[str] = Field(default_factory=list, max_length=3)
    pppoe_user: str = Field(default="", max_length=64)
    pppoe_password: str = Field(default="", max_length=128)
    pppoe_mtu: int = Field(default=1492, ge=576, le=1492)


class BackupLinkRequest(BaseModel):

    mode: Literal["dhcp", "static"] = "dhcp"
    static_address: str = Field(default="", max_length=18)
    static_gateway: str = Field(default="", max_length=15)


class FailoverSettingsRequest(BaseModel):
    enabled: bool = False
    check_ips: list[str] = Field(default_factory=list, max_length=4)
    fail_count: int = Field(default=3, ge=1, le=30)
    recover_count: int = Field(default=6, ge=1, le=60)
    hold_seconds: int = Field(default=300, ge=60, le=3600)
    failback: bool = True


class FailoverSettingsResponse(BaseModel):
    applied: bool
    settings: dict[str, Any]


class PortSettingsResponse(BaseModel):
    applied: bool
    changed: dict[str, Any]


class PortRoleResponse(BaseModel):
    applied: bool
    restart_required: bool
    wan_switch: dict[str, Any] | None = None


class WanSwitchResponse(BaseModel):
    wan_switch: dict[str, Any] | None = None


class PortPinRemovedResponse(BaseModel):
    applied: bool
    removed: str


def _error(exc: service.PortRoleError) -> HTTPException:
    return HTTPException(
        status_code=exc.status, detail={"code": exc.code, "message": exc.message}
    )


async def _refused(
    exc: service.PortRoleError, username: str, action: str, **details: Any
) -> HTTPException:
    await audit_logger.log_event(
        "network_port_change_refused",
        username=username,
        details={"action": action, "code": exc.code, "status": exc.status, **details},
        severity="WARNING",
    )
    return _error(exc)


async def _require_fresh_proof(request: Request, username: str) -> None:
    if not service.household_active():
        return
    if await has_fresh_proof(request, username, _STEP_UP_WINDOW_SECONDS):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
            "message": _(
                "Confirm it is you (passkey sign-in within the last 5 minutes, "
                "or the admin certificate) before changing a network port."
            ),
            "step_up_required": True,
            "return_to": "/admin/ports",
            "username": username,
        },
    )


@ports_router.get(
    "/ports",
    response_model=PortsOverviewResponse,
    responses=ADMIN_RESPONSES,
    summary="List network ports, their roles and proposals",
)
async def list_ports(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
) -> PortsOverviewResponse:
    data = await service.overview(get_client_ip(request))
    data["checks"] = await best_practice_checks(data)
    return PortsOverviewResponse(**data)


@ports_router.post(
    "/ports/{mac}/restart",
    responses=ADMIN_RESPONSES,
    summary="Restart an enabled wired network adapter",
)
async def restart_port(
    mac: str,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    await _require_fresh_proof(request, current_user.username)
    await audit_logger.log_event(
        "network_port_restart_requested",
        username=current_user.username,
        details={"mac": mac.lower()},
    )
    try:
        result = await service.restart_port(mac, client_ip=get_client_ip(request))
    except service.PortRoleError as exc:
        raise await _refused(
            exc, current_user.username, "restart", mac=mac.lower()
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    await audit_logger.log_event(
        "network_port_restarted",
        username=current_user.username,
        details=result,
    )
    return result


@ports_router.post(
    "/ports/{mac}/role",
    response_model=PortRoleResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        404: {"model": ErrorEnvelope, "description": "No port with this MAC."},
        409: {"model": ErrorEnvelope, "description": "The change is refused."},
    },
    summary="Give a network port a role",
)
async def set_port_role(
    mac: str,
    body: PortRoleRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> PortRoleResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        result = await service.set_role(
            mac,
            body.role,
            previous_wan_role=body.previous_wan_role,
            client_ip=get_client_ip(request),
            zone_id=body.zone_id,
        )
    except service.PortRoleError as exc:
        raise await _refused(
            exc, current_user.username, "role", mac=mac.lower(), role=body.role
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    await audit_logger.log_event(
        "network_port_role_changed",
        username=current_user.username,
        details={"mac": mac.lower(), "role": body.role, **result},
    )
    return PortRoleResponse(**result)


@ports_router.put(
    "/ports/{mac}/settings",
    response_model=PortSettingsResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        404: {"model": ErrorEnvelope, "description": "No port with this MAC."},
        409: {"model": ErrorEnvelope, "description": "The change is refused."},
    },
    summary="Name a port and set its MTU and link mode",
)
async def set_port_settings(
    mac: str,
    body: PortSettingsRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> PortSettingsResponse:
    if body.mtu is not None or body.link is not None or body.clear_mtu:
        await _require_fresh_proof(request, current_user.username)
    try:
        result = await service.update_settings(
            mac,
            name=body.name,
            description=body.description,
            mtu=body.mtu,
            link=body.link,
            clear_mtu=body.clear_mtu,
            client_ip=get_client_ip(request),
        )
    except service.PortRoleError as exc:
        raise await _refused(
            exc, current_user.username, "settings", mac=mac.lower()
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    await audit_logger.log_event(
        "network_port_settings_changed",
        username=current_user.username,
        details={"mac": mac.lower(), **result["changed"]},
    )
    return PortSettingsResponse(**result)


@ports_router.put(
    "/ports/{mac}/trunk",
    response_model=PortTrunkResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        404: {"model": ErrorEnvelope, "description": "No such port or zone."},
        409: {"model": ErrorEnvelope, "description": "Refused (flat mode, own port)."},
        422: {"model": ErrorEnvelope, "description": "Invalid VLAN layout."},
    },
    summary="Make a port a VLAN trunk with chosen zones",
)
async def set_port_trunk(
    mac: str,
    body: PortTrunkRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> PortTrunkResponse:
    await _require_fresh_proof(request, current_user.username)
    tagged: dict[str, int | None] = {}
    for item in body.tagged:
        if item.zone in tagged:
            raise HTTPException(
                status_code=422, detail={"message": f"zone {item.zone} listed twice"}
            )
        tagged[item.zone] = item.vid
    try:
        result = await service.set_trunk(
            mac, native=body.native, tagged=tagged, client_ip=get_client_ip(request)
        )
    except service.PortRoleError as exc:
        raise await _refused(
            exc, current_user.username, "trunk", mac=mac.lower()
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    await audit_logger.log_event(
        "network_port_trunk_changed",
        username=current_user.username,
        details={"mac": mac.lower(), "trunk": result["trunk"]},
    )
    return PortTrunkResponse(**result)


@ports_router.get(
    "/ports/segment-suggest",
    response_model=SegmentSuggestionResponse,
    responses=ADMIN_RESPONSES,
    summary="Suggest a free VLAN id and subnet for a new segment",
)
async def suggest_segment(
    current_user: User = Depends(require_roles(["admin"])),
) -> SegmentSuggestionResponse:
    from ...network.ports.zones import suggest_segment as _suggest

    suggestion = await _suggest()
    return SegmentSuggestionResponse(**suggestion)


@ports_router.post(
    "/ports/{mac}/segment",
    response_model=PortSegmentResponse,
    status_code=status.HTTP_201_CREATED,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        404: {"model": ErrorEnvelope, "description": "No port with this MAC."},
        409: {
            "model": ErrorEnvelope,
            "description": "Flat mode, zone or VLAN id taken.",
        },
        422: {"model": ErrorEnvelope, "description": "Invalid or overlapping subnet."},
    },
    summary="Create a zone for a port (VLAN id, subnet, DHCP) and assign it",
)
async def create_port_segment(
    mac: str,
    body: PortSegmentRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> PortSegmentResponse:
    await _require_fresh_proof(request, current_user.username)
    from pydantic import ValidationError

    from ..models.requests import ZoneCreateRequest
    from .zones import _enforce_zone_rate_limit

    try:
        mac = service.store.normalise_mac(mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    try:
        zone_request = ZoneCreateRequest(
            zone_id=body.zone_id,
            zone_name=body.zone_name,
            vlan_id=body.vlan_id,
            subnet=body.subnet,
            dhcp_range_start=body.dhcp_range_start,
            dhcp_range_end=body.dhcp_range_end,
            internet_access=body.internet_access,
            subnet_v6=body.subnet_v6,
            gateway_v6=body.gateway_v6,
            ipv6_enabled=body.ipv6_enabled,
        )
    except ValidationError as exc:
        messages = "; ".join(str(err.get("msg", "")) for err in exc.errors())
        raise HTTPException(
            status_code=422, detail={"message": messages or str(exc)}
        ) from exc
    client_ip = get_client_ip(request)
    try:
        await service.precheck_segment(
            mac,
            zone_id=zone_request.zone_id,
            vlan_id=body.vlan_id,
            mode=body.mode,
            client_ip=client_ip,
        )
    except service.PortRoleError as exc:
        raise await _refused(exc, current_user.username, "segment", mac=mac) from exc

    await _enforce_zone_rate_limit("create", current_user.username)
    return await _finish_zone_write(
        _create_and_pin_segment(
            mac, zone_request, body.mode, current_user.username, client_ip
        )
    )


async def _create_and_pin_segment(
    mac: str,
    zone_request: ZoneCreateRequest,
    mode: Literal["access", "trunk"],
    username: str,
    client_ip: str,
) -> PortSegmentResponse:
    from .zones import create_zone_from_request

    new_zone, _notice = await create_zone_from_request(zone_request)
    zone = {
        "zone_id": new_zone.zone_id,
        "zone_name": new_zone.zone_name,
        "vlan_id": new_zone.vlan_id,
        "subnet": new_zone.subnet,
        "bridge_name": new_zone.bridge_name,
    }
    await audit_logger.log_event(
        "port_segment_created",
        username=username,
        details={"mac": mac, "mode": mode, **zone},
    )
    try:
        if mode == "access":
            result = await service.set_role(
                mac, "zone", zone_id=new_zone.zone_id, client_ip=client_ip
            )
        else:
            result = await service.add_tagged_zone(
                mac, new_zone.zone_id, client_ip=client_ip
            )
    except service.PortRoleError as exc:
        await _refused(exc, username, "segment_pin", mac=mac)
        return PortSegmentResponse(
            applied=False,
            zone=zone,
            pin_error={"code": exc.code, "message": exc.message},
        )
    await audit_logger.log_event(
        "network_port_role_changed",
        username=username,
        details={"mac": mac, "role": f"zone:{new_zone.zone_id}", "mode": mode},
    )
    return PortSegmentResponse(
        applied=bool(result.get("applied", True)),
        zone=zone,
        wan_switch=result.get("wan_switch"),
    )


@ports_router.put(
    "/ports/wan/config",
    response_model=WanSwitchResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        409: {
            "model": ErrorEnvelope,
            "description": "No WAN, PPPoE not installed, or a change running.",
        },
        422: {"model": ErrorEnvelope, "description": "Invalid settings."},
    },
    summary="Set how the WAN connects (DHCP, static, PPPoE, VLAN, MAC)",
)
async def set_wan_config(
    body: WanConfigRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> WanSwitchResponse:
    await _require_fresh_proof(request, current_user.username)
    from ...network.ports.wan_config import WanConfig

    cfg = WanConfig(
        mode=body.mode,
        vlan_id=body.vlan_id,
        mac_clone=body.mac_clone.strip().lower().replace("-", ":"),
        static_address=body.static_address.strip(),
        static_gateway=body.static_gateway.strip(),
        static_dns=[d.strip() for d in body.static_dns if d.strip()],
        pppoe_user=body.pppoe_user.strip(),
        pppoe_mtu=body.pppoe_mtu,
    )
    try:
        result = await service.set_wan_config(cfg, pppoe_password=body.pppoe_password)
    except service.PortRoleError as exc:
        raise await _refused(exc, current_user.username, "wan_config") from exc
    await audit_logger.log_event(
        "network_wan_config_changed",
        username=current_user.username,
        details={"wan": cfg.to_dict()},
    )
    return WanSwitchResponse(wan_switch=result["wan_switch"])


@ports_router.put(
    "/ports/wan/backup",
    response_model=WanSwitchResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        409: {"model": ErrorEnvelope, "description": "No WAN, or a change running."},
        422: {"model": ErrorEnvelope, "description": "Invalid settings."},
    },
    summary="Set how the spare uplink connects (DHCP or static)",
)
async def set_backup_link(
    body: BackupLinkRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> WanSwitchResponse:
    await _require_fresh_proof(request, current_user.username)
    from ...network.ports.failover import BackupLink

    link = BackupLink(
        mode=body.mode,
        static_address=body.static_address.strip(),
        static_gateway=body.static_gateway.strip(),
    )
    try:
        result = await service.set_backup_link(link)
    except service.PortRoleError as exc:
        raise await _refused(exc, current_user.username, "wan_backup") from exc
    await audit_logger.log_event(
        "network_wan_backup_changed",
        username=current_user.username,
        details={"backup": link.to_dict()},
    )
    return WanSwitchResponse(wan_switch=result["wan_switch"])


@ports_router.put(
    "/ports/wan/failover",
    response_model=FailoverSettingsResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        422: {"model": ErrorEnvelope, "description": "Invalid settings."},
    },
    summary="Turn failover to the spare uplink on or off and tune it",
)
async def set_failover_settings(
    body: FailoverSettingsRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> FailoverSettingsResponse:
    await _require_fresh_proof(request, current_user.username)
    from ...network.ports.failover import FailoverSettings

    settings = FailoverSettings(
        enabled=body.enabled,
        check_ips=[ip.strip() for ip in body.check_ips if ip.strip()],
        fail_count=body.fail_count,
        recover_count=body.recover_count,
        hold_seconds=body.hold_seconds,
        failback=body.failback,
    )
    try:
        result = await service.set_failover_settings(settings)
    except service.PortRoleError as exc:
        raise await _refused(exc, current_user.username, "wan_failover") from exc
    await audit_logger.log_event(
        "network_wan_failover_changed",
        username=current_user.username,
        details=result["settings"],
    )
    return FailoverSettingsResponse(**result)


@ports_router.post(
    "/ports/{mac}/dismiss",
    response_model=PortRoleResponse,
    responses=ADMIN_RESPONSES,
    summary="Keep a new port unused without choosing a role",
)
async def dismiss_port(
    mac: str, current_user: User = Depends(require_roles(["admin"]))
) -> PortRoleResponse:
    try:
        await service.dismiss(mac)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    await audit_logger.log_event(
        "network_port_dismissed",
        username=current_user.username,
        details={"mac": mac.lower()},
    )
    return PortRoleResponse(applied=True, restart_required=False)


@ports_router.delete(
    "/ports/{mac}/pin",
    response_model=PortPinRemovedResponse,
    responses=ADMIN_RESPONSES
    | {
        401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
        404: {"model": ErrorEnvelope, "description": "No pin for this MAC."},
        409: {
            "model": ErrorEnvelope,
            "description": "The port is plugged in, or a WAN change is running.",
        },
    },
    summary="Forget the role of a port that is not plugged in",
)
async def forget_port_pin(
    mac: str,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> PortPinRemovedResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        result = await service.forget_absent_pin(mac)
    except service.PortRoleError as exc:
        raise await _refused(
            exc, current_user.username, "forget_pin", mac=mac.lower()
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"message": str(exc)}) from exc
    await audit_logger.log_event(
        "network_port_pin_removed",
        username=current_user.username,
        details={"mac": mac.lower(), **result},
    )
    return PortPinRemovedResponse(**result)


@ports_router.post(
    "/ports/wan-switch/confirm",
    response_model=WanSwitchResponse,
    responses=ADMIN_RESPONSES
    | {409: {"model": ErrorEnvelope, "description": "The helper is not waiting yet."}},
    summary="Confirm that the panel works after a WAN port change",
)
async def confirm_wan_switch(
    current_user: User = Depends(require_roles(["admin"])),
) -> WanSwitchResponse:
    try:
        record = await wan_switch.confirm()
    except wan_switch.WanSwitchNotReady as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "ports.error.switch_not_ready",
                "message": _(
                    "The router is still restarting the network. Confirm when "
                    "the page shows the countdown."
                ),
            },
        ) from exc
    if record:
        await audit_logger.log_event(
            "network_wan_switch_confirmed",
            username=current_user.username,
            details={"target": record.get("target_name")},
        )
    return WanSwitchResponse(wan_switch=service._public_switch(record))
