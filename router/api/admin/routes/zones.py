#!/usr/bin/env python3

import re
import time
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, Response, status

from api.i18n import _
from api.infrastructure.logging.logger_factory import get_module_logger

from ...auth import User, require_roles
from ...auth.dependencies import require_admin, verify_csrf_token_state_changing
from ...core.config import get_config, vlan_subif_name
from ...core.database import db
from ...core.exceptions import (
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
    NetworkError,
    ValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.ports.zones import ports_using_zone
from ...network.zones import (
    NetworkTopology,
    NetworkZone,
    ZoneUpdateRequest,
    zone_manager,
)
from ...network.zones.manager import unknown_inter_zone_targets
from .._etag import apply_etag_headers, make_etag, maybe_304
from ..models.requests import ZoneCreateRequest
from ..models.responses import (
    CreateZoneResponse,
    DeleteZoneDryRunResponse,
    DeleteZoneResponse,
    GetZoneInfoResponse,
    ListZonesResponse,
    MoveDeviceToZoneResponse,
    UpdateZoneResponse,
    ZoneIPv6StatusResponse,
    ZoneStatisticsResponse,
)
from ._common import crud_endpoint, standard_response

_audit_silent_logger = get_module_logger(__name__)
zones_router = APIRouter(
    tags=["Zones"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


async def _enforce_zone_rate_limit(action: str, username: str) -> None:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:zone_{action}:{username}",
        max_requests=5,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before performing another zone %(action)s."
            )
            % {"remaining": remaining, "action": action},
        )


async def create_zone_from_request(
    request: ZoneCreateRequest, *, accept_ipv6_unprotected: bool = False
) -> tuple[NetworkZone, str | None]:
    existing_zone = await zone_manager.get_zone_info(request.zone_id)
    if existing_zone:
        raise HTTPConflictError(
            detail=_("Zone '%(request_zone_id)s' already exists")
            % {"request_zone_id": request.zone_id}
        )

    all_zones = await zone_manager.list_zones()
    is_flat = getattr(zone_manager, "topology", None) == NetworkTopology.FLAT_NETWORK
    vlan_id = _validate_zone_creation_options(
        request, all_zones, is_flat, accept_ipv6_unprotected
    )
    new_zone = _build_zone_from_request(request, vlan_id, is_flat)
    try:
        success = await zone_manager.create_zone(new_zone, check_subnet_overlap=True)
    except ValidationError as e:
        raise HTTPValidationError(detail=str(e)) from e

    if not success:
        raise HTTPInternalError(
            detail=_("Failed to create zone - check system logs for details"),
        )

    notice = (
        None
        if accept_ipv6_unprotected
        else await _zone_ipv6_protection_notice(new_zone.zone_id)
    )
    return new_zone, notice


def _validate_zone_creation_options(
    request: ZoneCreateRequest,
    all_zones: list[NetworkZone],
    is_flat: bool,
    accept_ipv6_unprotected: bool,
) -> int:
    vlan_id = request.vlan_id
    if vlan_id is not None:
        for zone in all_zones:
            if zone.vlan_id == vlan_id:
                raise HTTPConflictError(
                    detail=_(
                        "VLAN ID %(request_vlan_id)s is already used by zone '%(z_zone_id)s'"
                    )
                    % {"request_vlan_id": request.vlan_id, "z_zone_id": zone.zone_id},
                )

    if request.inter_zone_access:
        if request.zone_id in request.inter_zone_access:
            raise HTTPValidationError(
                detail=_("inter_zone_access must not reference the zone itself")
            )
        unknown = unknown_inter_zone_targets(
            set(request.inter_zone_access),
            {z.zone_id for z in all_zones} | {request.zone_id},
        )
        if unknown:
            raise HTTPValidationError(
                detail=_("inter_zone_access names unknown zones: %(unknown)s")
                % {"unknown": ", ".join(sorted(unknown))},
            )

    if is_flat and request.dhcp_max_leases is not None:
        raise HTTPValidationError(
            detail=_("Per-zone DHCP lease limits apply only in VLAN mode.")
        )
    if is_flat and request.subnet_v6 is None and not accept_ipv6_unprotected:
        raise HTTPValidationError(
            detail=_(
                "subnet_v6 is required for zones in flat topology so per-zone "
                "IPv6 FORWARD rules can be installed (RFC 4193 ULA recommended). "
                "Pass ?accept_ipv6_unprotected=true to override and accept the "
                "warn-only `zone_ipv6_unprotected:%(zone_id)s` flag instead."
            )
            % {"zone_id": request.zone_id},
        )

    if vlan_id is None:
        if not is_flat:
            raise HTTPValidationError(
                detail=_("vlan_id is required when the router runs in VLAN mode."),
            )
        taken = {z.vlan_id for z in all_zones if z.vlan_id}
        vlan_id = next((c for c in range(2, 4095) if c not in taken), None)
        if vlan_id is None:
            raise HTTPValidationError(
                detail=_("No free VLAN ID is available for the new zone."),
            )
    return vlan_id


def _build_zone_from_request(
    request: ZoneCreateRequest, vlan_id: int, is_flat: bool
) -> NetworkZone:
    from ...network.zones import ZoneStatus, ZoneType

    try:
        zone_type = (
            ZoneType(request.zone_type) if request.zone_type else ZoneType.CUSTOM
        )
    except ValueError:
        zone_type = ZoneType.CUSTOM

    network = get_config().network
    lan_bridge = network.ROUTER_INTERFACE
    interface_name = (
        lan_bridge if is_flat else vlan_subif_name(network.VLAN_BASE_INTERFACE, vlan_id)
    )
    bridge_name = lan_bridge if is_flat else f"br-{request.zone_id}"
    now = datetime.now(UTC)
    return NetworkZone(
        zone_id=request.zone_id,
        zone_name=request.zone_name,
        zone_type=zone_type,
        vlan_id=vlan_id,
        subnet=request.subnet,
        interface_name=interface_name,
        bridge_name=bridge_name,
        dhcp_enabled=request.dhcp_enabled,
        dhcp_range_start=request.dhcp_range_start,
        dhcp_range_end=request.dhcp_range_end,
        internet_access=request.internet_access,
        inter_zone_access=request.inter_zone_access or {},
        qos_priority=request.qos_priority,
        bandwidth_limit_mbps=request.bandwidth_limit_mbps,
        upload_bandwidth_limit_mbps=request.upload_bandwidth_limit_mbps,
        dhcp_lease_time=request.dhcp_lease_time,
        dhcp_max_leases=request.dhcp_max_leases,
        **{
            key: value
            for key in ("dns_servers", "dhcp_domain_name")
            if (value := getattr(request, key)) is not None
        },
        subnet_v6=request.subnet_v6,
        gateway_v6=request.gateway_v6,
        ipv6_enabled=request.ipv6_enabled,
        flat_mode_ip_start=request.flat_mode_ip_start,
        flat_mode_ip_end=request.flat_mode_ip_end,
        status=ZoneStatus.PENDING,
        device_count=0,
        created_at=now,
        last_modified=now,
    )


async def _zone_ipv6_protection_notice(zone_id: str) -> str | None:
    try:
        flag = await db.get(f"zone_ipv6_unprotected:{zone_id}")
        if flag:
            return (
                f"Zone '{zone_id}' was created without per-zone IPv6 "
                "isolation (flat mode + missing subnet_v6). Pass "
                "`?accept_ipv6_unprotected=true` to suppress this warning "
                "after deliberate review."
            )
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    return None


@zones_router.post(
    "/zones",
    response_model=CreateZoneResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new network zone",
)
@crud_endpoint("zone", "create")
async def create_zone(
    request: ZoneCreateRequest,
    accept_ipv6_unprotected: bool = Query(
        False,
        description=(
            "AP-P1-001: explicit acknowledgement that this zone will run "
            "with NO IPv6 isolation in flat mode (subnet_v6 is unset and "
            "the topology is flat). Default False = warn-only via the "
            "`zone_ipv6_unprotected:*` Redis flag (current behaviour); "
            "set to True from a UI checkbox to suppress the warning, or "
            "leave False and the firewall_service installs the flag at "
            "/firewall/reload time so the admin dashboard can render the "
            "warning banner via /admin/api/zones/ipv6-status."
        ),
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_zone_rate_limit("create", current_user.username)
    new_zone, ipv6_notice = await create_zone_from_request(
        request, accept_ipv6_unprotected=accept_ipv6_unprotected
    )
    response = standard_response(
        message=_("Zone '%(zone_name)s' created successfully")
        % {"zone_name": request.zone_name},
        zone={
            "zone_id": new_zone.zone_id,
            "zone_name": new_zone.zone_name,
            "vlan_id": new_zone.vlan_id,
            "subnet": new_zone.subnet,
            "bridge_name": new_zone.bridge_name,
            "dhcp_enabled": new_zone.dhcp_enabled,
            "internet_access": new_zone.internet_access,
        },
    )
    if ipv6_notice:
        response["ipv6_warning"] = ipv6_notice
    return response


@zones_router.get(
    "/zones",
    response_model=ListZonesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all network zones",
)
@crud_endpoint("zones", "list", audit_log=False)
async def list_zones(
    request: Request,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
):
    zones = await zone_manager.list_zones()

    network_mode = (
        zone_manager.topology.value if hasattr(zone_manager, "topology") else "vlan"
    )

    from ...network.internet_access.service import zone_internet_states

    internet = await zone_internet_states(zones)
    payload = standard_response(
        zones=[
            {
                **zone.to_api_dict(),
                "internet_effective": internet.get(zone.zone_id),
                "is_default": zone.zone_id in zone_manager.DEFAULT_ZONE_IDS,
                "assigned_ports": ports_using_zone(zone.zone_id),
            }
            for zone in zones
        ],
        total_zones=len(zones),
        network_mode=network_mode,
    )

    etag = make_etag(payload)
    if (not_modified := maybe_304(request, etag)) is not None:
        return not_modified
    apply_etag_headers(response, etag)
    return payload


@zones_router.get(
    "/zones/statistics",
    response_model=ZoneStatisticsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get network zone statistics",
)
@crud_endpoint("zone statistics", "get", audit_log=False)
async def get_zone_statistics(current_user: User = Depends(require_roles(["admin"]))):
    stats = await zone_manager.get_zone_statistics()

    return standard_response(statistics=stats)


_IPV6_WARNING_ZONE_ID = re.compile(r"[a-zA-Z0-9_-]{1,20}")


async def read_zone_ipv6_warnings() -> tuple[list[dict[str, str]], bool]:
    try:
        members = await db.smembers_confirmed(
            "zones:ipv6_unprotected:index", primary_only=True
        )
        zone_ids = sorted(
            member
            for member in members
            if isinstance(member, str) and _IPV6_WARNING_ZONE_ID.fullmatch(member)
        )
        flags = await db.mget_primary(
            [f"zone_ipv6_unprotected:{zone_id}" for zone_id in zone_ids]
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Could not read zone IPv6 warnings: %s", type(exc).__name__
        )
        return [], False
    if len(flags) != len(zone_ids):
        return [], False

    warnings = []
    complete = len(zone_ids) == len(members)
    for zone_id, flag in zip(zone_ids, flags, strict=True):
        if flag is None:
            continue
        if not isinstance(flag, dict) or flag.get("zone_id") != zone_id:
            complete = False
            continue
        warnings.append(
            {
                key: value
                for key in ("zone_id", "zone_name", "reason")
                if isinstance(value := flag.get(key), str)
            }
        )
    return warnings, complete


@zones_router.get(
    "/zones/ipv6-status",
    response_model=ZoneIPv6StatusResponse,
    responses=ADMIN_RESPONSES,
    summary="Read retained warnings about skipped per-zone IPv6 enforcement",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("zones ipv6 status", "get", audit_log=False)
async def get_zones_ipv6_status(
    current_user: User = Depends(require_roles(["admin"])),
):
    unprotected, verified = await read_zone_ipv6_warnings()
    return standard_response(
        unprotected_zones=unprotected,
        count=len(unprotected),
        verified=verified,
    )


async def _live_device_names(macs) -> dict[str, str]:
    raw_macs = [m for m in macs if m]
    if not raw_macs:
        return {}
    try:
        from ...core.database_keys import DatabaseKeys
        from ...devices.identity import resolve_identities

        identities = await resolve_identities(raw_macs)
        out: dict[str, str] = {}
        for raw in raw_macs:
            try:
                identity = identities.get(DatabaseKeys.normalize_mac_for_key(raw))
            except ValueError:
                continue
            if identity is not None:
                out[raw] = identity.name
        return out
    except Exception:  # noqa: BLE001
        return {}


@zones_router.get(
    "/zones/{zone_id}",
    response_model=GetZoneInfoResponse,
    responses=ADMIN_RESPONSES | {404: {"description": "Zone not found"}},
    status_code=status.HTTP_200_OK,
    summary="Get detailed information about specific zone",
)
@crud_endpoint("zone", "get", audit_log=False)
async def get_zone_info(
    zone_id: str, current_user: User = Depends(require_roles(["admin"]))
):
    zone = await zone_manager.get_zone_info(zone_id)

    if not zone:
        raise HTTPNotFoundError(
            detail=_("Zone '%(zone_id)s' not found") % {"zone_id": zone_id}
        )

    assignments = await zone_manager.get_zone_devices(zone_id)
    live_names = await _live_device_names(
        getattr(a, "device_mac", None)
        for a in assignments
        if getattr(a, "device_mac", None)
    )
    zone_devices = [
        {
            "device_mac": getattr(a, "device_mac", None),
            "device_name": live_names.get(getattr(a, "device_mac", None))
            or getattr(a, "device_name", ""),
            "ip_address": getattr(a, "current_ip", None)
            or getattr(a, "ip_address", None),
            "assigned_by": getattr(a, "assigned_by", "system"),
            "assigned_at": (
                a.assigned_at.isoformat()
                if hasattr(getattr(a, "assigned_at", None), "isoformat")
                else getattr(a, "assigned_at", "")
            ),
            "assignment_type": (
                getattr(a, "assignment_type", None)
                or (
                    "certificate"
                    if getattr(a, "certificate_serial", None)
                    and not getattr(a, "device_mac", None)
                    else "mac"
                )
            ),
            "certificate_serial": getattr(a, "certificate_serial", None),
            "is_certificate": bool(
                getattr(a, "assignment_type", None) == "certificate"
                or (
                    getattr(a, "certificate_serial", None)
                    and not getattr(a, "device_mac", None)
                )
            ),
        }
        for a in assignments
    ]

    physical_count = sum(
        1
        for a in assignments
        if getattr(a, "assignment_type", None) != "certificate"
        and getattr(a, "device_mac", None)
    )
    cert_count = sum(
        1
        for a in assignments
        if getattr(a, "assignment_type", None) == "certificate"
        or not getattr(a, "device_mac", None)
    )
    if assignments and (physical_count or cert_count):
        zone.device_count = physical_count
        zone.certificate_count = cert_count

    return standard_response(zone=zone.to_api_dict(), devices=zone_devices)


@zones_router.put(
    "/zones/{zone_id}",
    response_model=UpdateZoneResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Update zone configuration with LIVE RELOAD (NO SYSTEM RESTART)",
)
@crud_endpoint("zone", "update")
async def update_zone(
    zone_id: str,
    request: ZoneUpdateRequest,
    accept_ipv6_unprotected: bool = Query(
        False,
        description=(
            "AP-P1-001: required to acknowledge that this zone will keep "
            "running without subnet_v6 in flat topology. When the request "
            "explicitly clears `subnet_v6` (sets it to null) on a flat-mode "
            "zone, pass true to confirm — otherwise the update is rejected "
            "with 422 to prevent a silent IPv6 isolation regression."
        ),
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_zone_rate_limit("update", current_user.username)
    updates = request.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPValidationError(
            detail=_(
                "No changes to save. Modify at least one field before submitting."
            ),
        )

    if "inter_zone_access" in updates and updates["inter_zone_access"] is not None:
        all_zones = await zone_manager.list_zones()
        expected = {z.zone_id for z in all_zones} - {zone_id}
        missing = expected - set(updates["inter_zone_access"].keys())
        if missing:
            raise HTTPValidationError(
                detail=_(
                    "inter_zone_access must declare all other zones; missing: %(missing)s"
                )
                % {"missing": ", ".join(sorted(missing))},
            )
        unknown = unknown_inter_zone_targets(
            set(updates["inter_zone_access"].keys()),
            {z.zone_id for z in all_zones},
        )
        if unknown:
            raise HTTPValidationError(
                detail=_("inter_zone_access names unknown zones: %(unknown)s")
                % {"unknown": ", ".join(sorted(unknown))},
            )

    if (
        "subnet_v6" in updates
        and updates["subnet_v6"] is None
        and not accept_ipv6_unprotected
        and getattr(zone_manager, "topology", None) == NetworkTopology.FLAT_NETWORK
    ):
        raise HTTPValidationError(
            detail=_(
                "Clearing subnet_v6 on a flat-topology zone removes per-zone "
                "IPv6 isolation. Pass ?accept_ipv6_unprotected=true to "
                "confirm — otherwise provide a valid IPv6 CIDR."
            ),
        )

    try:
        await zone_manager.update_zone(zone_id, updates)
    except ValidationError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except NetworkError as e:
        raise HTTPInternalError(detail=_("Failed to apply network changes")) from e

    updated_zone = await zone_manager.get_zone_info(zone_id)

    if not updated_zone:
        raise HTTPNotFoundError(
            detail=_("Zone '%(zone_id)s' not found after update") % {"zone_id": zone_id}
        )

    return standard_response(
        message=_(
            "Zone '%(zone_id)s' updated successfully (changes applied immediately)"
        )
        % {"zone_id": zone_id},
        zone=updated_zone.to_api_dict(),
        applied_changes=list(updates.keys()),
    )


@zones_router.post(
    "/zones/{zone_id}/devices/{device_id}/move",
    response_model=MoveDeviceToZoneResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Move a device to a different zone",
)
@crud_endpoint("device", "move")
async def move_device_to_zone(
    zone_id: str, device_id: str, current_user: User = Depends(require_roles(["admin"]))
):
    try:
        result = await zone_manager.move_device_to_zone(
            device_id=device_id,
            target_zone_id=zone_id,
            admin_username=current_user.username,
        )
    except ValidationError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except NetworkError as e:
        raise HTTPInternalError(detail=_("Internal server error")) from e

    return standard_response(
        message=_("Device '%(device)s' moved to zone '%(zone)s'")
        % {"device": result["device_name"], "zone": zone_id},
        **result,
    )


@zones_router.delete(
    "/zones/{zone_id}",
    response_model=DeleteZoneResponse | DeleteZoneDryRunResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Delete network zone with automatic cleanup and device migration",
)
@crud_endpoint("zone", "delete")
async def delete_zone(
    zone_id: str,
    target_zone_id: str | None = Query(
        None,
        description="Target zone for device migration (required if zone has devices)",
    ),
    force: bool = Query(
        False, description="Force deletion of default zones (dangerous!)"
    ),
    dry_run: bool = Query(
        False, description="Preview deletion without executing (returns devices list)"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    if not dry_run:
        await _enforce_zone_rate_limit("delete", current_user.username)
    if dry_run:
        devices = await zone_manager.get_zone_devices(zone_id)

        affected_zones = []
        for other_zone_id, other_zone in zone_manager.zones.items():
            if other_zone_id != zone_id and zone_id in other_zone.inter_zone_access:
                affected_zones.append(other_zone_id)

        live_names = await _live_device_names(d.device_mac for d in devices)
        return {
            "dry_run": True,
            "zone_id": zone_id,
            "device_count": len(devices),
            "devices": [
                {
                    "device_mac": d.device_mac,
                    "device_name": live_names.get(d.device_mac) or d.device_name,
                    "assigned_at": d.assigned_at.isoformat(),
                }
                for d in devices
            ],
            "affected_zones": affected_zones,
            "requires_migration": len(devices) > 0,
            "is_default_zone": zone_id in zone_manager.DEFAULT_ZONE_IDS,
            "ports": ports_using_zone(zone_id),
            "message": _(
                "Dry-run: Would delete zone '%(zone)s' "
                "(%(devices)s devices, %(affected)s affected zones)"
            )
            % {
                "zone": zone_id,
                "devices": len(devices),
                "affected": len(affected_zones),
            },
        }

    try:
        success, message = await zone_manager.delete_zone(
            zone_id=zone_id,
            target_zone_id=target_zone_id,
            force=force,
            admin_username=current_user.username,
        )
    except ValidationError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except NetworkError as e:
        raise HTTPInternalError(detail=_("Internal server error")) from e

    if not success:
        raise HTTPInternalError(detail=message)

    return standard_response(
        message=message,
        zone_id=zone_id,
        deleted_by=current_user.username,
        target_zone=target_zone_id,
    )
