#!/usr/bin/env python3

import asyncio
import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import BaseModel

from api.i18n import _
from api.infrastructure.logging.audit_logger import audit_logger

from ...auth import User, get_current_user_from_request, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.db_utils.constants import (
    TTL_DEVICE_BINDING,
    mac_cert_binding_key,
)
from ...core.db_utils.optimistic_lock import atomic_list_add, atomic_list_remove
from ...core.decorators.retry import DEFAULT_BASE_DELAY, DEFAULT_MAX_ATTEMPTS
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ...devices import device_manager, device_ownership_manager, policy_manager
from ...devices.manager import DeviceStats
from ...devices.scanner import NetworkScanStatus, nmap_scanner
from ...infrastructure.configuration.config_store import get_config_store
from ...infrastructure.errors import ADMIN_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope, NotFoundEnvelope
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...infrastructure.notifications.dispatch import notify_admin_alert
from ...infrastructure.validation.validators.unified import MAC_PATTERN
from ...network.zones import operation_ownership as zone_change_ownership
from ...network.zones import zone_manager
from ...updates import family_dns_sync
from ...updates.family_dns import RouterRegistrationStatus
from .._etag import apply_etag_headers, make_etag, maybe_304
from ..models.requests import (
    DeviceAuthorizationRequest,
    DeviceBlockRequest,
    DeviceOwnerRequest,
    DeviceTrustConfirmRequest,
    DeviceZoneAssignmentRequest,
    ScanRequest,
)
from ..models.responses import (
    AdminDeviceInfoResponse,
    BlockDeviceResponse,
    DeviceAssignZoneResponse,
    DeviceAuthorizeResponse,
    DeviceConfirmTrustResponse,
    DeviceIsolateResponse,
    DeviceListResponse,
    DeviceOwnerResponse,
    DeviceRenameResponse,
    DeviceRevokeResponse,
    DeviceScanResultResponse,
    DeviceScanStartResponse,
    DeviceScanTriggerResponse,
    DeviceTagsAddResponse,
    DeviceTagsRemoveResponse,
    DeviceTagsResponse,
    RecoverPreAdminResponse,
    ZoneChangeStatusResponse,
)
from ._common import crud_endpoint

_audit_silent_logger = get_module_logger(__name__)
AUDIT_LOG_TTL = 86400 * 30
PENDING_AUTH_TTL = 86400 * 7

from .._bg_tasks import spawn_bg as _spawn_bg_impl  # noqa: E402

_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _spawn_bg(coro, name: str) -> asyncio.Task:
    return _spawn_bg_impl(coro, name, registry=_BACKGROUND_TASKS, module_name=__name__)


ZONE_CHANGE_STATUS_TTL = 180
ZONE_CHANGE_INFLIGHT_TTL = 180
_ZONE_CHANGE_TERMINAL = {"done", "failed"}


def _zone_change_status_key(device_id: str) -> str:
    return f"zone_change_status:{device_id}"


def _zone_change_inflight_key(device_id: str) -> str:
    return f"zone_change_inflight:{device_id}"


async def _coalesced_zone_change_status(device_id: str, zone: str) -> dict[str, Any]:
    claim, current = await zone_change_ownership.read_existing_operation(db, device_id)
    if claim.get("zone_id") != zone:
        raise HTTPConflictError(
            detail=_(
                "Another zone change is in progress. Wait for it to finish before choosing a different zone."
            )
        )
    return current


async def _apply_browser_only_owner_default(mac: str, owner_username: str) -> None:
    from ...network.internet_access.service import is_games_vod_device

    if await is_games_vod_device(mac):
        return
    from ...network.browser.mode_manager import (
        default_for_owner,
        get_browser_only_manager,
    )
    from ...network.zones.manager import zone_manager

    if not await default_for_owner(owner_username):
        return
    device_service = zone_manager.device_service
    if device_service is None:
        return
    target = mac.lower()
    for zone_id in list(zone_manager.zones):
        for assignment in await device_service.get_zone_devices(zone_id):
            if not assignment.device_mac or assignment.device_mac.lower() != target:
                continue
            if getattr(assignment, "browser_only", False):
                return
            assignment.browser_only = True
            await device_service.save_zone_device(zone_id, assignment)
            get_module_logger(__name__).info(
                f"Device {mac} flagged browser-only by default (owner {owner_username}'s roles)"
            )
            mgr = get_browser_only_manager()
            if mgr is not None:
                await mgr.reapply(reason=f"owner default for {mac}")
            return


_KEEP_OWNER = object()


async def _apply_device_owner(
    mac: str, target: str | None, actor: str
) -> tuple[bool, bool, str | None]:
    previous, previous_uuid = await device_ownership_manager.get_device_owner(
        mac, require_confirmed=True
    )
    has_owner = bool(previous or previous_uuid)
    if target == previous and (target is not None or not has_owner):
        return True, False, previous
    if target is None:
        ok = await device_ownership_manager.remove_ownership(mac, actor)
    elif has_owner:
        ok = await device_ownership_manager.transfer_ownership(mac, target, actor)
    else:
        ok = await device_ownership_manager.assign_ownership(mac, target, actor)
    return ok, ok, previous


async def _set_zone_change_status(
    device_id: str,
    mac: str,
    zone_id: str,
    stage: str,
    error: str | None = None,
    *,
    claim_owner: str,
) -> bool:
    record: dict[str, Any] = {
        "device_id": device_id,
        "mac": mac,
        "zone_id": zone_id,
        "stage": stage,
        "updated_at": datetime.now(UTC).isoformat(),
        "operation_id": claim_owner,
    }
    if error:
        record["error"] = error
    try:
        from ...network.zones.services.application_recovery import current_key

        revision = await db.get(current_key(mac))
        if isinstance(revision, str) and revision:
            record["assignment_revision"] = revision
        stored = await zone_change_ownership.owned_action(
            db, device_id, claim_owner, record=record, ttl=ZONE_CHANGE_STATUS_TTL
        )
        if not stored:
            return False
    except Exception as status_err:
        get_module_logger(__name__).debug(
            f"zone-change status write failed for {device_id}: {status_err}"
        )
        return False
    try:
        from .websocket import notify_device_change

        public_record = dict(record)
        public_record.pop("operation_id", None)
        public_record.pop("assignment_revision", None)
        await notify_device_change("zone_change_progress", mac, public_record)
    except Exception as ws_err:
        get_module_logger(__name__).debug(
            f"zone-change SSE push failed for {device_id}: {ws_err}"
        )

    return True


def _make_zone_change_reporter(
    device_id: str, mac: str, zone_id: str, *, claim_owner: str
):

    async def _reporter(stage: str) -> None:
        await _set_zone_change_status(
            device_id, mac, zone_id, stage, claim_owner=claim_owner
        )

    return _reporter


BLOCK_DURATION_MAP = {
    "1h": 3600,
    "24h": 86400,
    "7d": 604800,
    "30d": 2592000,
    "permanent": None,
}
BLOCK_RECORD_TTL = 86400 * 365


_DEVICE_ACTION_RATE_LIMIT = (10, 60)


async def _enforce_action_rate_limit(action: str, username: str) -> None:
    max_requests, window_seconds = _DEVICE_ACTION_RATE_LIMIT
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:device_{action}:{username}",
        max_requests=max_requests,
        window_seconds=window_seconds,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before performing another %(action)s action."
            )
            % {"remaining": remaining, "action": action},
        )


async def _atomic_add_tag(
    device_key: str, tag: str, mac_address: str
) -> tuple[bool, list[str] | None, str | None]:
    redis_client = None
    if db.use_redis and db.redis_backend and db.redis_backend.client:
        redis_client = db.redis_backend.client

    return await atomic_list_add(
        redis_client=redis_client,
        key=device_key,
        list_field="tags",
        item=tag,
        default_data={"mac_address": mac_address},
        max_attempts=DEFAULT_MAX_ATTEMPTS,
        base_delay=DEFAULT_BASE_DELAY,
        db_fallback=db,
        timestamp_field="tags_updated_at",
    )


async def _atomic_remove_tag(
    device_key: str, tag: str
) -> tuple[bool, list[str] | None, str | None]:
    redis_client = None
    if db.use_redis and db.redis_backend and db.redis_backend.client:
        redis_client = db.redis_backend.client

    return await atomic_list_remove(
        redis_client=redis_client,
        key=device_key,
        list_field="tags",
        item=tag,
        max_attempts=DEFAULT_MAX_ATTEMPTS,
        base_delay=DEFAULT_BASE_DELAY,
        db_fallback=db,
        timestamp_field="tags_updated_at",
    )


devices_router = APIRouter(
    tags=["Devices"],
    dependencies=[
        Depends(require_admin),
        Depends(verify_csrf_token_state_changing),
    ],
)


@devices_router.get(
    "/devices",
    response_model=DeviceListResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all devices (discovered + authorized) with optional filters",
)
async def list_devices(
    request: Request,
    response: Response,
    zone: str | None = Query(None, description="Filter by zone"),
    status: str | None = Query(
        None, description="Filter by status (discovered/authorized/connected)"
    ),
    limit: int = Query(
        100, ge=1, le=1000, description="Maximum number of devices to return (P2-4)"
    ),
    offset: int = Query(
        0, ge=0, description="Number of devices to skip for pagination (P2-4)"
    ),
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        if current_user.is_admin():
            devices = await device_manager.get_all_devices()

            if zone:
                devices = [d for d in devices if d.get("zone") == zone]

            if status:
                devices = [d for d in devices if d.get("status") == status]

            total_count = len(devices)
            devices = devices[offset : offset + limit]
            devices = await _with_owners(devices)

            payload = {
                "devices": devices,
                "count": len(devices),
                "total": total_count,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(devices) < total_count,
            }
        else:
            user_policies = await policy_manager.get_user_policies(
                current_user.username, current_user
            )
            policies_list = [policy.model_dump() for policy in user_policies]

            total_count = len(policies_list)
            policies_list = policies_list[offset : offset + limit]

            payload = {
                "devices": policies_list,
                "count": len(policies_list),
                "total": total_count,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(policies_list) < total_count,
            }

        etag = make_etag(payload)
        if (not_modified := maybe_304(request, etag)) is not None:
            return not_modified
        apply_etag_headers(response, etag)
        return payload

    except Exception as e:
        get_module_logger(__name__).exception(
            f"Error listing devices: {type(e).__name__}: {e}"
        )
        raise HTTPInternalError(detail=_("Failed to list devices")) from e


async def _with_owners(devices: list[dict]) -> list[dict]:
    try:
        owners = await device_ownership_manager.owners_for(
            [d.get("mac_address") or "" for d in devices]
        )
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).warning(f"device owner lookup failed: {exc}")
        owners = {}
    return [{**d, "owner": owners.get(d.get("mac_address") or "")} for d in devices]


async def _note_admin_zone_decision(mac: str, zone: str, username: str) -> None:
    try:
        from ...detection.enforcement_gate import note_admin_zone_decision

        result = await note_admin_zone_decision(mac, zone, username)
        if zone != "isolation" and (
            not isinstance(result, dict) or result.get("complete") is not True
        ):
            raise RuntimeError("IPS cleanup unconfirmed")
    except Exception as exc:
        get_module_logger(__name__).warning(
            "IPS state not cleared for %s on zone change: %s", mac, exc
        )
        raise HTTPInternalError(detail=_("Authorization failed")) from exc


async def _record_interrupted_zone_change(
    device_id: str, mac: str, zone: str, error: str, *, claim_owner: str
) -> None:
    try:
        device_manager.invalidate_devices_cache()
        await _set_zone_change_status(
            device_id, mac, zone, "failed", error=error, claim_owner=claim_owner
        )
    except Exception as status_err:
        get_module_logger(__name__).warning(
            "Cancelled zone change status unavailable: %s", status_err
        )


async def _apply_authorization_owner(
    mac: str, username: str, owner: Any
) -> tuple[str | None, bool]:
    log = get_module_logger(__name__)
    resolved_owner: str | None = None
    try:
        if owner is _KEEP_OWNER:
            current_owner, _uuid = await device_ownership_manager.get_device_owner(mac)
            resolved_owner = current_owner or username
        else:
            resolved_owner = owner
        ownership_assigned, owner_changed, _prev = await _apply_device_owner(
            mac, resolved_owner, username
        )
        if owner_changed:
            device_manager.invalidate_devices_cache()
            from ...auth.roles.store import schedule_dns_reapply

            schedule_dns_reapply(f"device-owner:{mac}")
    except Exception as own_err:
        ownership_assigned = False
        log.warning(f"Failed to assign ownership for device {mac}: {own_err}")
    if resolved_owner:
        try:
            await _apply_browser_only_owner_default(mac, resolved_owner)
        except Exception as bo_err:  # noqa: BLE001
            log.debug(f"browser-only owner default for {mac} skipped: {bo_err}")
    return resolved_owner, ownership_assigned


async def _report_device_authorization(
    mac: str,
    zone: str,
    username: str,
    duration_hours: int,
    resolved_owner: str | None,
    ownership_assigned: bool,
) -> None:
    log = get_module_logger(__name__)
    try:
        await db.set(
            f"device_auth_log:{int(datetime.now(UTC).timestamp())}:{uuid.uuid4().hex[:8]}",
            {
                "admin": username,
                "device_mac": mac,
                "zone": zone,
                "duration_hours": duration_hours,
                "timestamp": datetime.now(UTC).isoformat(),
                "ownership_assigned": ownership_assigned,
                "owner": resolved_owner,
            },
            expire=AUDIT_LOG_TTL,
        )
        await audit_logger.log_security_event(
            event_type="device_authorized",
            username=username,
            details={
                "device_mac": mac,
                "zone": zone,
                "duration_hours": duration_hours,
                "ownership_assigned": ownership_assigned,
                "owner": resolved_owner,
            },
            severity="medium",
        )
    except Exception as audit_err:
        log.debug(f"authorize audit emission failed for {mac}: {audit_err}")
    await notify_admin_alert(
        "device_zone_changed",
        event_key=f"{mac}:{zone}",
        title="Device approved",
        body=f"{username} approved {mac} into the {zone} zone.",
        severity="low",
        cooldown_seconds=60,
        url="/admin/devices",
    )


async def _apply_device_authorization_locked(
    device_id: str,
    mac: str,
    zone: str,
    username: str,
    duration_hours: int,
    certificate_serial: str | None,
    device_uuid: str | None,
    device_name: str,
    owner: Any = _KEEP_OWNER,
    *,
    claim_owner: str,
) -> None:
    await zone_change_ownership.require_claim(db, device_id, claim_owner)
    reporter = _make_zone_change_reporter(device_id, mac, zone, claim_owner=claim_owner)
    await _set_zone_change_status(
        device_id, mac, zone, "applying_firewall", claim_owner=claim_owner
    )
    await _note_admin_zone_decision(mac, zone, username)
    success, message = await device_manager.authorize_device(
        mac=mac,
        zone=zone,
        username=username,
        duration_hours=duration_hours,
        certificate_serial=certificate_serial,
        device_uuid=device_uuid,
    )
    if not success:
        await _set_zone_change_status(
            device_id, mac, zone, "failed", error=message, claim_owner=claim_owner
        )
        return

    resolved_owner, ownership_assigned = await _apply_authorization_owner(
        mac, username, owner
    )
    _, old_zone_ids = await zone_manager.begin_zone_change(
        device_mac=mac,
        device_name=device_name,
        zone_id=zone,
        assigned_by=username,
    )
    await zone_manager.apply_zone_network_effects(
        device_mac=mac,
        device_name=device_name,
        zone_id=zone,
        assigned_by=username,
        old_zone_ids=old_zone_ids,
        status_reporter=reporter,
    )

    device_manager.invalidate_devices_cache()

    await _report_device_authorization(
        mac, zone, username, duration_hours, resolved_owner, ownership_assigned
    )
    await _set_zone_change_status(device_id, mac, zone, "done", claim_owner=claim_owner)


async def _run_device_authorization(
    device_id: str,
    mac: str,
    zone: str,
    username: str,
    duration_hours: int,
    certificate_serial: str | None,
    device_uuid: str | None,
    device_name: str,
    owner: Any = _KEEP_OWNER,
    *,
    claim_owner: str,
) -> None:
    log = get_module_logger(__name__)
    try:
        from ...detection.enforcement_gate import admin_zone_mutation_guard

        async with admin_zone_mutation_guard():
            await _apply_device_authorization_locked(
                device_id,
                mac,
                zone,
                username,
                duration_hours,
                certificate_serial,
                device_uuid,
                device_name,
                owner,
                claim_owner=claim_owner,
            )
    except asyncio.CancelledError:
        await _record_interrupted_zone_change(
            device_id, mac, zone, _("Authorization failed"), claim_owner=claim_owner
        )
        raise
    except Exception as e:
        log.exception(f"Zone change effects failed for {mac}: {e}")
        device_manager.invalidate_devices_cache()
        await _set_zone_change_status(
            device_id, mac, zone, "failed", error=str(e), claim_owner=claim_owner
        )
    finally:
        try:
            await zone_change_ownership.owned_action(db, device_id, claim_owner)
        except Exception as cleanup_err:
            log.debug(f"inflight cleanup failed for {device_id}: {cleanup_err}")


async def _run_zone_assignment_effects(
    device_id: str,
    mac: str,
    device_name: str,
    zone_id: str,
    assigned_by: str,
    old_zone_ids: list[str] | None,
    *,
    claim_owner: str,
    expected_assigned_at: str,
) -> None:
    reporter = _make_zone_change_reporter(
        device_id, mac, zone_id, claim_owner=claim_owner
    )
    log = get_module_logger(__name__)
    completed = False
    try:
        from ...detection.enforcement_gate import admin_zone_mutation_guard

        async with admin_zone_mutation_guard():
            await zone_change_ownership.require_claim(db, device_id, claim_owner)
            await zone_change_ownership.require_assignment(
                db, mac, zone_id, assigned_by, expected_assigned_at
            )
            await _note_admin_zone_decision(mac, zone_id, assigned_by)
            await zone_manager.apply_zone_network_effects(
                device_mac=mac,
                device_name=device_name,
                zone_id=zone_id,
                assigned_by=assigned_by,
                old_zone_ids=old_zone_ids,
                status_reporter=reporter,
            )
            completed = (
                await _set_zone_change_status(
                    device_id, mac, zone_id, "done", claim_owner=claim_owner
                )
                is True
            )
    except asyncio.CancelledError:
        await _record_interrupted_zone_change(
            device_id,
            mac,
            zone_id,
            _("Failed to assign device to zone"),
            claim_owner=claim_owner,
        )
        raise
    except Exception as e:
        log.exception(f"Zone assignment effects failed for {mac}: {e}")
        await _set_zone_change_status(
            device_id, mac, zone_id, "failed", error=str(e), claim_owner=claim_owner
        )
    finally:
        try:
            await zone_change_ownership.owned_action(db, device_id, claim_owner)
        except Exception as cleanup_err:
            log.debug(f"inflight cleanup failed for {device_id}: {cleanup_err}")

    if completed:
        await notify_admin_alert(
            "device_zone_changed",
            event_key=f"{mac}:{zone_id}",
            title=_("Device moved to another zone"),
            body=_("%(admin)s moved %(mac)s to the %(zone)s zone.")
            % {"admin": assigned_by, "mac": mac, "zone": zone_id},
            severity="low",
            cooldown_seconds=60,
            url="/admin/devices",
        )


async def _refuse_own_admin_device(
    http_request: Request, device_id: str, target_zone: str, username: str
) -> None:
    if target_zone == "admin":
        return
    from ...network.utilities import get_client_ip, get_mac_from_ip

    try:
        caller_mac = await get_mac_from_ip(get_client_ip(http_request))
    except Exception as mac_err:
        get_module_logger(__name__).debug(f"caller MAC lookup failed: {mac_err}")
        return
    if not caller_mac:
        return
    try:
        _key, target_mac = await resolve_device_identifier(device_id)
    except Exception:
        target_mac = device_id
    if (target_mac or "").lower() != caller_mac.lower():
        return

    try:
        await audit_logger.log_security_event(
            event_type="admin_self_lockout_prevented",
            username=username,
            severity="medium",
            details={"device_mac": caller_mac, "target_zone": target_zone},
        )
    except Exception:
        pass
    raise HTTPConflictError(
        detail=_(
            "This is the device you are using to manage the router. Moving it "
            "to %(zone)s would cut it off from the admin panel."
        )
        % {"zone": target_zone}
    )


async def _require_admin_zone_device(mac: str, zone: str, username: str) -> None:
    if zone != "admin":
        return
    via = None
    try:
        binding = await db.get(mac_cert_binding_key(mac))
        if isinstance(binding, dict) and binding.get("username"):
            if binding["username"] == username:
                via = "own_binding"
        else:
            owner, _owner_uuid = await device_ownership_manager.get_device_owner(mac)
            if owner == username:
                via = "own_device"
            elif not await zone_manager.get_zone_devices("admin"):
                via = "admin_zone_empty"
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Admin device ownership check failed", exc_info=exc
        )
    try:
        await audit_logger.log_security_event(
            event_type=(
                "admin_device_zone_assigned_manual"
                if via
                else "admin_device_zone_assigned_manual_denied"
            ),
            username=username,
            severity="medium" if via else "high",
            details={"device_mac": mac, "via": via},
        )
    except Exception:
        pass
    if not via:
        raise HTTPAuthorizationError(
            detail=_(
                "Assign this device to your administrator account before moving it "
                "to the Admin zone. A device bound to another administrator cannot "
                "be moved to your Admin zone."
            )
        )


async def _refuse_port_fixed_zone(mac: str, zone: str) -> None:
    from ...network.zones.bridge_zone import PortFixedZoneError, check_zone_allowed

    try:
        await check_zone_allowed(mac, zone)
    except PortFixedZoneError as exc:
        raise HTTPConflictError(
            detail=_(
                "This device is connected through %(bridge)s, the segment of the "
                "%(fixed)s zone (a port or a switch VLAN). It can only be approved "
                "into %(fixed)s. To put it in %(zone)s, change the VLAN on the "
                "switch or the port's zone on the Ports page."
            )
            % {"bridge": exc.bridge, "fixed": exc.fixed_zone, "zone": zone}
        ) from exc


@devices_router.post(
    "/devices/authorize",
    response_model=DeviceAuthorizeResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Authorize device for network access",
)
async def authorize_device(
    request: DeviceAuthorizationRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_action_rate_limit("authorize", current_user.username)
    await _refuse_own_admin_device(
        http_request, request.mac_address, request.zone, current_user.username
    )

    await _require_admin_zone_device(
        request.mac_address, request.zone, current_user.username
    )
    await _refuse_port_fixed_zone(request.mac_address, request.zone)

    owner_choice: Any = _KEEP_OWNER
    if "owner_username" in request.model_fields_set:
        owner_choice = request.owner_username
        if owner_choice and not await db.get_user_by_username(owner_choice):
            raise HTTPNotFoundError(detail=_("User not found"))

    device_id = request.mac_address.lower()
    claim_owner = ""
    try:
        claim_owner = uuid.uuid4().hex
        claimed = await db.set_nx(
            _zone_change_inflight_key(device_id),
            {
                "started_at": datetime.now(UTC).isoformat(),
                "operation_id": claim_owner,
                "zone_id": request.zone,
            },
            expire=ZONE_CHANGE_INFLIGHT_TTL,
        )
        if claimed is not True:
            current = await _coalesced_zone_change_status(device_id, request.zone)
            return {
                "success": True,
                "message": _("Zone change already in progress"),
                "device_mac": request.mac_address,
                "zone": request.zone,
                "status": "in_progress",
                "stage": current.get("stage", "queued"),
            }

        device_name = request.mac_address
        try:
            di = await db.get(DatabaseKeys.device_info_key(request.mac_address))
            if isinstance(di, dict):
                device_name = di.get("name") or di.get("hostname") or device_name
        except Exception:
            pass

        await _set_zone_change_status(
            device_id,
            request.mac_address,
            request.zone,
            "queued",
            claim_owner=claim_owner,
        )

        await zone_change_ownership.require_claim(db, device_id, claim_owner)
        _spawn_bg(
            _run_device_authorization(
                device_id=device_id,
                mac=request.mac_address,
                zone=request.zone,
                username=current_user.username,
                duration_hours=request.duration_hours,
                certificate_serial=request.certificate_serial,
                device_uuid=request.device_uuid,
                device_name=device_name,
                owner=owner_choice,
                claim_owner=claim_owner,
            ),
            name=f"zone-change:{device_id}",
        )

        return {
            "success": True,
            "message": _("Zone change started — the device is reconnecting."),
            "device_mac": request.mac_address,
            "zone": request.zone,
            "status": "queued",
            "stage": "queued",
            "owner": None if owner_choice is _KEEP_OWNER else owner_choice,
        }

    except HTTPConflictError:
        raise
    except asyncio.CancelledError:
        await _record_interrupted_zone_change(
            device_id,
            request.mac_address,
            request.zone,
            _("Authorization failed"),
            claim_owner=claim_owner,
        )
        try:
            await zone_change_ownership.owned_action(db, device_id, claim_owner)
        except Exception as cleanup_err:
            get_module_logger(__name__).warning(
                "Cancelled authorization claim cleanup failed: %s", cleanup_err
            )
        raise
    except Exception as e:
        get_module_logger(__name__).exception("Device authorization error")
        try:
            await zone_change_ownership.owned_action(db, device_id, claim_owner)
        except Exception:
            pass
        raise HTTPInternalError(detail=_("Authorization failed")) from e


@devices_router.post(
    "/devices/revoke",
    response_model=DeviceRevokeResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Revoke device network access",
)
async def revoke_device_access(
    mac_address: str = Query(
        ...,
        pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$",
        description="Device MAC address to revoke access for",
        examples=["aa:bb:cc:dd:ee:ff"],
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_action_rate_limit("revoke", current_user.username)
    try:
        success, message = await device_manager.revoke_device_access(mac_address)

        if success:
            await db.set(
                f"device_revoke_log:{int(datetime.now(UTC).timestamp())}:{uuid.uuid4().hex[:8]}",
                {
                    "admin": current_user.username,
                    "device_mac": mac_address,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
                expire=AUDIT_LOG_TTL,
            )
            await audit_logger.log_security_event(
                event_type="device_revoked",
                username=current_user.username,
                details={"device_mac": mac_address},
                severity="high",
            )

        return {"success": success, "message": message, "device_mac": mac_address}

    except Exception as e:
        get_module_logger(__name__).exception(f"Device revocation error: {e}")
        raise HTTPInternalError(detail=_("Revocation failed")) from e


@devices_router.get(
    "/devices/stats",
    response_model=DeviceStats,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get device statistics",
)
async def get_device_statistics(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        from ..pwa import get_device_stats_panel

        stats = await get_device_stats_panel()
        if stats:
            return stats
        return (await device_manager.get_device_stats()).model_dump()

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting device stats: {e}")
        raise HTTPInternalError(detail=_("Failed to get statistics")) from e


@devices_router.get(
    "/devices/merge-proposals",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Devices that look like a known device under a new MAC",
)
async def list_device_merge_proposals() -> dict[str, Any]:
    from ...devices import merge_proposals

    return {"proposals": await merge_proposals.list_proposals()}


def _proposal_mac(mac: str) -> str:
    if not MAC_PATTERN.fullmatch(mac.lower().replace("-", ":")):
        raise HTTPValidationError(detail=_("Invalid MAC address"))
    return mac.lower().replace("-", ":")


@devices_router.post(
    "/devices/merge-proposals/{mac}/accept",
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Move a device's name, zone and rules onto its new MAC",
)
async def accept_device_merge_proposal(
    mac: str, current_user: User = Depends(require_roles(["admin"]))
) -> dict[str, Any]:
    from ...devices import merge_proposals

    try:
        result = await merge_proposals.accept(_proposal_mac(mac), current_user.username)
    except LookupError as exc:
        raise HTTPNotFoundError(detail=_("No such proposal")) from exc
    device_manager.invalidate_devices_cache()
    return {"success": True, **result}


@devices_router.post(
    "/devices/merge-proposals/{mac}/dismiss",
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Dismiss a same-device proposal",
)
async def dismiss_device_merge_proposal(
    mac: str, current_user: User = Depends(require_roles(["admin"]))
) -> dict[str, Any]:
    from ...devices import merge_proposals

    try:
        await merge_proposals.dismiss(_proposal_mac(mac), current_user.username)
    except LookupError as exc:
        raise HTTPNotFoundError(detail=_("No such proposal")) from exc
    return {"success": True}


@devices_router.put(
    "/devices/{device_id}/name",
    response_model=DeviceRenameResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Update device display name",
)
@crud_endpoint("device", "rename")
async def update_device_name(
    device_id: str,
    name: str = Query(
        ..., min_length=1, max_length=64, description="New device name"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        device_key, mac_address = await resolve_device_identifier(device_id)

        from ...infrastructure.validation.validators.unified import validate_device_name

        sanitized_name = validate_device_name(
            name, max_length=64
        )

        if not sanitized_name:
            raise HTTPValidationError(
                detail=_(
                    "Invalid device name (empty or contains forbidden characters)"
                ),
            )

        updates = {
            "name": sanitized_name,
            "name_updated_at": datetime.now(UTC).isoformat(),
            "name_updated_by": current_user.username,
            "mac_address": mac_address,
        }
        await db.update_fields_atomic(
            device_key, updates, default_data={"mac_address": mac_address}
        )

        device_manager.invalidate_devices_cache()

        get_module_logger(__name__).info(
            f"Device name updated: {mac_address} -> '{sanitized_name}' by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Device name updated"),
            "data": {
                "device_id": device_id,
                "device_mac": mac_address,
                "name": sanitized_name,
            },
        }

    except HTTPValidationError:
        raise
    except Exception as e:
        get_module_logger(__name__).exception(
            f"Error updating device name for {device_id}: {e}"
        )
        raise HTTPInternalError(detail=_("Failed to update device name")) from e


@devices_router.put(
    "/devices/{device_id}/owner",
    response_model=DeviceOwnerResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Device or user not found."}},
    status_code=status.HTTP_200_OK,
    summary="Assign a device to a person, or make it unowned",
)
@crud_endpoint("device", "assign_owner")
async def set_device_owner(
    device_id: str,
    body: DeviceOwnerRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    _device_key, mac = await resolve_device_identifier(device_id)
    target = body.username

    if target and not await db.get_user_by_username(target):
        raise HTTPNotFoundError(detail=_("User not found"))

    ok, changed, previous = await _apply_device_owner(
        mac, target, current_user.username
    )
    if not ok:
        raise HTTPInternalError(detail=_("Failed to update device owner"))
    if not changed:
        return {
            "success": True,
            "message": _("Device owner unchanged"),
            "device_mac": mac,
            "owner": previous,
            "previous_owner": previous,
        }

    if target:
        try:
            await _apply_browser_only_owner_default(mac, target)
        except Exception as bo_err:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"browser-only owner default for {mac} skipped: {bo_err}"
            )

    device_manager.invalidate_devices_cache()
    from ...auth.roles.store import schedule_dns_reapply

    schedule_dns_reapply(f"device-owner:{mac}")
    get_module_logger(__name__).info(
        f"Device owner changed: {mac} {previous!r} -> {target!r} by {current_user.username}"
    )
    return {
        "success": True,
        "message": (
            _("Device assigned to %(username)s") % {"username": target}
            if target
            else _("Device no longer assigned to anyone")
        ),
        "device_mac": mac,
        "owner": target,
        "previous_owner": previous,
    }


@devices_router.get(
    "/devices/{device_id}/tags",
    response_model=DeviceTagsResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get tags assigned to a specific device",
)
async def get_device_tags_for_device(
    device_id: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        device_key, mac_address = await resolve_device_identifier(device_id)

        if not current_user.is_admin():
            try:
                await device_ownership_manager.validate_device_access(
                    mac_address=mac_address,
                    current_user=current_user,
                    operation="view_tags",
                )
            except Exception:
                get_module_logger(__name__).warning(
                    f"IDOR attempt blocked: {current_user.username} tried to view tags for {device_id}",
                    exc_info=True,
                )
                raise HTTPAuthorizationError(
                    detail=_("Access denied: You do not own this device")
                )

        device_data = await db.get(device_key) or {}
        tags = device_data.get("tags", [])

        return {"device_mac": mac_address, "tags": tags}

    except HTTPAuthorizationError:
        raise
    except Exception as e:
        get_module_logger(__name__).exception(
            f"Error getting device tags for {device_id}: {e}"
        )
        raise HTTPInternalError(detail=_("Failed to get device tags")) from e


@devices_router.post(
    "/devices/{device_id}/tags",
    response_model=DeviceTagsAddResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_201_CREATED,
    summary="Add a predefined tag to a device",
)
async def add_tag_to_device(
    device_id: str,
    tag: str = Query(
        ..., pattern=r"^[a-z0-9_]{1,32}$", description="Tag value from predefined list"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        device_key, mac_address = await resolve_device_identifier(device_id)

        config_store = get_config_store()
        available_tags = await config_store.get_device_tags()
        tag_values = [t["value"] for t in available_tags]

        if tag not in tag_values:
            raise HTTPValidationError(
                detail=_("Tag '%(tag)s' is not in the predefined list.") % {"tag": tag},
            )

        success, current_tags, error = await _atomic_add_tag(
            device_key, tag, mac_address
        )

        if not success:
            if "already exists" in (error or ""):
                raise HTTPConflictError(
                    detail=_("Tag is already assigned to this device")
                )
            get_module_logger(__name__).warning(f"Failed to add tag: {error}")
            raise HTTPInternalError(detail=_("Failed to add tag"))

        device_manager.invalidate_devices_cache()

        get_module_logger(__name__).info(
            f"Tag '{tag}' added to device {mac_address} by {current_user.username}"
        )

        await audit_logger.log_security_event(
            event_type="device_tag_added",
            username=current_user.username,
            details={
                "device_mac": mac_address,
                "tag": tag,
                "current_tags": current_tags,
            },
            severity="low",
        )

        return {
            "success": True,
            "message": _("Tag '%(tag)s' added to device") % {"tag": tag},
            "data": {"device_mac": mac_address, "tags": current_tags},
        }

    except (HTTPValidationError, HTTPConflictError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).exception(
            f"Error adding tag to device {device_id}: {e}"
        )
        raise HTTPInternalError(detail=_("Failed to add tag to device")) from e


@devices_router.delete(
    "/devices/{device_id}/tags/{tag}",
    response_model=DeviceTagsRemoveResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Remove a tag from a device",
)
async def remove_tag_from_device(
    device_id: str, tag: str, current_user: User = Depends(require_roles(["admin"]))
):
    try:
        device_key, mac_address = await resolve_device_identifier(device_id)

        success, current_tags, error = await _atomic_remove_tag(device_key, tag)

        if not success:
            if "not found" in (error or ""):
                raise HTTPNotFoundError(detail=_("Tag not found on this device"))
            get_module_logger(__name__).warning(f"Failed to remove tag: {error}")
            raise HTTPInternalError(detail=_("Failed to remove tag"))

        device_manager.invalidate_devices_cache()

        get_module_logger(__name__).info(
            f"Tag '{tag}' removed from device {mac_address} by {current_user.username}"
        )

        await audit_logger.log_security_event(
            event_type="device_tag_removed",
            username=current_user.username,
            details={
                "device_mac": mac_address,
                "tag": tag,
                "current_tags": current_tags,
            },
            severity="low",
        )

        return {
            "success": True,
            "message": _("Tag '%(tag)s' removed from device") % {"tag": tag},
            "data": {"device_mac": mac_address, "tags": current_tags},
        }

    except (HTTPNotFoundError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).exception(
            f"Error removing tag from device {device_id}: {e}"
        )
        raise HTTPInternalError(detail=_("Failed to remove tag from device")) from e


async def _persist_assigned_device_zone(
    mac_address: str, zone_id: str, device_info: dict[str, Any]
) -> None:
    device_info["zone"] = zone_id
    await db.set(
        DatabaseKeys.device_info_key(mac_address),
        device_info,
        expire=TTL_DEVICE_BINDING,
    )
    session_data = await db.get(DatabaseKeys.device_session_key(mac_address))
    if session_data and isinstance(session_data, dict):
        session_data["zone"] = zone_id
        await db.set(
            DatabaseKeys.device_session_key(mac_address),
            session_data,
            expire=TTL_DEVICE_BINDING,
        )

    device_manager.invalidate_devices_cache()


async def _create_assigned_device_policy(
    mac_address: str, zone_id: str, device_name: str, username: str
) -> None:
    try:
        await policy_manager.create_device_policy(
            username=username,
            device_mac=mac_address,
            device_name=device_name,
            allowed_zones=[zone_id],
            created_by=username,
            session_duration_hours=24,
        )
        get_module_logger(__name__).info(
            f"Created device policy for {mac_address} in zone {zone_id}"
        )
    except Exception as policy_error:
        get_module_logger(__name__).warning(
            f"Failed to create device policy: {policy_error}",
            exc_info=True,
        )


async def _queue_zone_assignment_locked(
    device_status_id: str,
    mac_address: str,
    request: DeviceZoneAssignmentRequest,
    username: str,
    device_info: dict[str, Any],
    zone_name: str,
    *,
    claim_owner: str,
) -> dict[str, Any]:
    await zone_change_ownership.require_claim(db, device_status_id, claim_owner)
    await _note_admin_zone_decision(mac_address, request.zone_id, username)
    assignment, old_zone_ids = await zone_manager.begin_zone_change(
        device_mac=mac_address,
        device_name=request.device_name,
        zone_id=request.zone_id,
        assigned_by=username,
    )
    await _persist_assigned_device_zone(mac_address, request.zone_id, device_info)
    await _create_assigned_device_policy(
        mac_address, request.zone_id, request.device_name, username
    )
    await _set_zone_change_status(
        device_status_id,
        mac_address,
        request.zone_id,
        "queued",
        claim_owner=claim_owner,
    )
    response: dict[str, Any] = {
        "success": True,
        "message": _("Zone change started — the device is reconnecting."),
        "assignment": {
            "device_mac": assignment.device_mac,
            "device_name": assignment.device_name,
            "zone_id": assignment.zone_id,
            "zone_name": zone_name,
            "assigned_by": assignment.assigned_by,
            "assigned_at": assignment.assigned_at.isoformat(),
        },
        "status": "queued",
        "stage": "queued",
    }
    if request.zone_id == "isolation":
        response["warning"] = _(
            "Isolation is enforced immediately by MAC. The device's IP may"
            " not change until it reconnects."
        )
    await zone_change_ownership.require_claim(db, device_status_id, claim_owner)
    _spawn_bg(
        _run_zone_assignment_effects(
            device_id=device_status_id,
            mac=mac_address,
            device_name=request.device_name,
            zone_id=request.zone_id,
            assigned_by=username,
            old_zone_ids=old_zone_ids,
            expected_assigned_at=assignment.assigned_at.isoformat(),
            claim_owner=claim_owner,
        ),
        name=f"zone-change:{device_status_id}",
    )
    return response


async def _run_claimed_zone_assignment(
    device_status_id: str,
    mac_address: str,
    request: DeviceZoneAssignmentRequest,
    username: str,
    device_info: dict[str, Any],
    zone_name: str,
    *,
    claim_owner: str,
) -> dict[str, Any]:
    handed_off = False
    try:
        from ...detection.enforcement_gate import admin_zone_mutation_guard

        async with admin_zone_mutation_guard():
            response = await _queue_zone_assignment_locked(
                device_status_id,
                mac_address,
                request,
                username,
                device_info,
                zone_name,
                claim_owner=claim_owner,
            )
            handed_off = True
        return response
    except asyncio.CancelledError:
        if not handed_off:
            await _record_interrupted_zone_change(
                device_status_id,
                mac_address,
                request.zone_id,
                _("Failed to assign device to zone"),
                claim_owner=claim_owner,
            )
        raise
    finally:
        if not handed_off:
            try:
                await zone_change_ownership.owned_action(
                    db, device_status_id, claim_owner
                )
            except Exception as cleanup_err:
                get_module_logger(__name__).warning(
                    "Failed zone assignment claim cleanup: %s", cleanup_err
                )


@devices_router.post(
    "/devices/{device_id}/assign-zone",
    response_model=DeviceAssignZoneResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_201_CREATED,
    summary="Assign device to network zone",
)
async def assign_device_to_zone(
    device_id: str,
    request: DeviceZoneAssignmentRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    await _refuse_own_admin_device(
        http_request, device_id, request.zone_id, current_user.username
    )
    try:
        device_key, mac_address = await resolve_device_identifier(device_id)
        await _require_admin_zone_device(
            mac_address, request.zone_id, current_user.username
        )
        await _refuse_port_fixed_zone(mac_address, request.zone_id)

        get_module_logger(__name__).info(
            f"Device zone assignment requested by {current_user.username}: {mac_address} -> {request.zone_id}"
        )

        from ...devices.manager import DeviceUtils

        if not DeviceUtils.validate_zone(request.zone_id):
            raise HTTPValidationError(
                detail=_("Invalid zone format: '%(zone_id)s'")
                % {"zone_id": request.zone_id}
            )

        zone = await zone_manager.get_zone_info(request.zone_id)
        if not zone:
            raise HTTPNotFoundError(
                detail=_("Zone '%(zone_id)s' not found") % {"zone_id": request.zone_id}
            )

        device_info = await db.get(DatabaseKeys.device_info_key(mac_address))
        if not device_info:
            device_info = await db.get(device_key)

        if not device_info:
            raise HTTPNotFoundError(
                detail=_(
                    "Device not found. It must be discovered before zone assignment."
                ),
            )

        device_status_id = mac_address.lower()

        claim_owner = uuid.uuid4().hex
        claimed = await db.set_nx(
            _zone_change_inflight_key(device_status_id),
            {
                "started_at": datetime.now(UTC).isoformat(),
                "operation_id": claim_owner,
                "zone_id": request.zone_id,
            },
            expire=ZONE_CHANGE_INFLIGHT_TTL,
        )
        if claimed is not True:
            current = await _coalesced_zone_change_status(
                device_status_id, request.zone_id
            )
            return {
                "success": True,
                "message": _("Zone change already in progress"),
                "assignment": {
                    "device_mac": mac_address,
                    "device_name": request.device_name,
                    "zone_id": request.zone_id,
                    "zone_name": zone.zone_name,
                    "assigned_by": current_user.username,
                    "assigned_at": None,
                },
                "status": "in_progress",
                "stage": current.get("stage", "queued"),
            }

        return await _run_claimed_zone_assignment(
            device_status_id,
            mac_address,
            request,
            current_user.username,
            device_info,
            zone.zone_name,
            claim_owner=claim_owner,
        )

    except (
        HTTPAuthorizationError,
        HTTPConflictError,
        HTTPValidationError,
        HTTPNotFoundError,
    ):
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"Error assigning device to zone: {e}")
        raise HTTPInternalError(detail=_("Failed to assign device to zone")) from e


def _active_zone_change_status(
    claim: Any, record: Any, key_id: str, mac_address: str | None
) -> dict[str, Any] | None:
    if isinstance(claim, dict):
        owner = claim.get("operation_id") or claim.get("recovery_id")
        if isinstance(owner, str) and owner:
            current = (
                record
                if isinstance(record, dict) and record.get("operation_id") == owner
                else {}
            )
            return {
                "device_id": key_id,
                "mac": mac_address,
                "zone_id": claim.get("zone_id"),
                "stage": (
                    current["stage"]
                    if isinstance(current.get("stage"), str) and current["stage"]
                    else "queued"
                ),
                "error": current.get("error"),
                "updated_at": current.get("updated_at"),
            }
    return None


async def _confirmed_zone_change_history(
    mac: str, record: Any, application: Any
) -> tuple[Any, Any]:
    from ...network.zones.services.application_recovery import current_key, job_key

    try:
        revision_key = current_key(mac)
    except ValueError:
        return None, None
    versioned_application = (
        isinstance(application, dict) and "operation_id" in application
    )
    versioned_record = isinstance(record, dict) and "assignment_revision" in record
    if versioned_application:
        identity = {
            **application,
            "id": application.get("operation_id"),
            "zone_id": application.get("desired_zone"),
        }
        if await zone_change_ownership.is_current_assignment(db, mac, identity):
            if not (
                isinstance(record, dict)
                and record.get("assignment_revision") == application["operation_id"]
                and record.get("zone_id") == application["desired_zone"]
            ):
                record = None
            return record, application
    if versioned_record:
        revision = record.get("assignment_revision")
        if isinstance(revision, str) and revision:
            intent = await db.get(job_key(mac, revision))
            if (
                isinstance(intent, dict)
                and intent.get("id") == revision
                and intent.get("zone_id") == record.get("zone_id")
                and await zone_change_ownership.is_current_assignment(db, mac, intent)
            ):
                return record, None
    if not versioned_application and not versioned_record:
        if await db.get(revision_key) is None:
            return record, application
    return {"stage": "pending", "zone_id": None}, None


@devices_router.get(
    "/devices/{device_id}/zone-change-status",
    response_model=ZoneChangeStatusResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    summary="Get the progress of an in-flight device zone change",
)
async def get_zone_change_status(
    device_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        _device_key, mac_address = await resolve_device_identifier(device_id)
    except Exception:
        mac_address = device_id
    key_id = (mac_address or device_id).lower()
    return await read_zone_change_status(key_id, mac_address)


async def read_zone_change_status(key_id: str, mac_address: str | None) -> dict:
    claim, record = await zone_change_ownership.read_operation_snapshot(db, key_id)
    active = _active_zone_change_status(claim, record, key_id, mac_address)
    if active is not None:
        return active
    try:
        info_key = DatabaseKeys.device_info_key(mac_address or key_id)
    except ValueError:
        info_key = None
    info = await db.get(info_key) if info_key else None
    application = info.get("zone_application") if isinstance(info, dict) else None
    record, application = await _confirmed_zone_change_history(
        key_id, record, application
    )
    if not isinstance(record, dict) or (
        isinstance(application, dict)
        and str(application.get("updated_at") or "")
        > str(record.get("updated_at") or "")
    ):
        if isinstance(application, dict):
            state = application.get("state")
            return {
                "device_id": key_id,
                "mac": mac_address,
                "zone_id": application.get("desired_zone"),
                "stage": {"configured": "done", "failed": "failed"}.get(
                    state, "pending"
                ),
                "error": application.get("error"),
                "updated_at": application.get("updated_at"),
                "application": application,
            }
        return {
            "device_id": key_id,
            "mac": mac_address,
            "zone_id": None,
            "stage": "idle",
        }
    return {
        "device_id": key_id,
        "mac": record.get("mac", mac_address),
        "zone_id": record.get("zone_id"),
        "stage": record.get("stage", "idle"),
        "error": record.get("error"),
        "updated_at": record.get("updated_at"),
        "application": application,
    }


@devices_router.post(
    "/devices/{device_id}/isolate",
    response_model=DeviceIsolateResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_201_CREATED,
    summary="Isolate device (move to isolated zone)",
)
async def isolate_device(
    device_id: str,
    http_request: Request,
    device_name: str = Query(
        ..., min_length=1, max_length=64, description="Device name"
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    await _enforce_action_rate_limit("isolate", current_user.username)
    await _refuse_own_admin_device(
        http_request, device_id, "isolation", current_user.username
    )
    try:
        device_key, mac_address = await resolve_device_identifier(device_id)

        get_module_logger(__name__).warning(
            f"Device isolation requested by {current_user.username}: {mac_address}"
        )

        isolation_zone = await zone_manager.get_zone_info("isolation")
        if not isolation_zone:
            raise HTTPInternalError(detail=_("Isolation zone not configured"))

        assignment = await zone_manager.assign_device_to_zone(
            device_mac=mac_address,
            device_name=device_name,
            zone_id="isolation",
            assigned_by=current_user.username,
        )

        await audit_logger.log_security_event(
            event_type="device_isolated",
            username=current_user.username,
            details={
                "device_mac": mac_address,
                "device_name": device_name,
                "reason": "admin_action",
            },
            severity="high",
        )

        get_module_logger(__name__).warning(
            f"Device {mac_address} ISOLATED by {current_user.username}"
        )

        return {
            "success": True,
            "message": _("Device '%(device_name)s' has been isolated")
            % {"device_name": device_name},
            "warning": _(
                "Device is blocked from the internet and other zones "
                "immediately (enforced by MAC, regardless of its IP). Its IP "
                "may not change until it reconnects."
            ),
            "assignment": {
                "device_mac": assignment.device_mac,
                "device_name": assignment.device_name,
                "zone_id": "isolation",
                "assigned_by": assignment.assigned_by,
            },
        }

    except HTTPInternalError:
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"Error isolating device: {e}")
        raise HTTPInternalError(detail=_("Failed to isolate device")) from e


async def _apply_device_block(mac_address: str, username: str) -> list[dict[str, str]]:
    failed_steps: list[dict[str, str]] = []

    def record_step(step: str, exc: Exception) -> None:
        failed_steps.append({"step": step, "error": f"{type(exc).__name__}: {exc}"})
        get_module_logger(__name__).exception(
            f"Block: step '{step}' failed: {type(exc).__name__}: {exc}"
        )

    try:
        block_device_name = mac_address
        try:
            from ...devices.identity import resolve_identity

            identity = await resolve_identity(mac_address)
            if identity is not None:
                block_device_name = identity.name
        except Exception:  # noqa: BLE001
            pass
        await zone_manager.assign_device_to_zone(
            device_mac=mac_address,
            device_name=block_device_name,
            zone_id="isolation",
            assigned_by=username,
        )
    except Exception as zone_err:
        record_step("zone_isolation", zone_err)

    try:
        from ...network.firewall import FirewallAction, firewall_manager

        fw_result = await firewall_manager.add_device_rule(
            mac_address=mac_address,
            zone="isolation",
            action=FirewallAction.DROP,
            created_by=username,
        )
        if isinstance(fw_result, str) and fw_result.startswith("error"):
            record_step("firewall_drop_rule", RuntimeError(fw_result))
        elif fw_result == "disabled":
            record_step(
                "firewall_drop_rule",
                RuntimeError("dynamic firewall is disabled"),
            )
    except Exception as fw_err:
        record_step("firewall_drop_rule", fw_err)

    try:
        await device_manager.revoke_device_access(mac_address)
    except Exception as revoke_err:
        record_step("session_revoke", revoke_err)
    return failed_steps


async def _store_device_block(
    request: DeviceBlockRequest,
    mac_address: str,
    username: str,
    expires_at: str | None,
    duration_seconds: int | None,
) -> None:
    now = datetime.now(UTC)
    timestamp = now.isoformat()
    block_record = {
        "mac_address": mac_address,
        "reason": request.reason,
        "duration": request.duration,
        "notes": request.notes,
        "blocked_by": username,
        "blocked_at": timestamp,
        "expires_at": expires_at,
    }
    record_ttl = duration_seconds if duration_seconds is not None else BLOCK_RECORD_TTL
    await db.set(
        f"{DatabaseKeys.DEVICE_BLOCK_PREFIX}{mac_address}",
        block_record,
        expire=record_ttl,
    )

    await db.set(
        f"device_block_log:{int(now.timestamp())}:{uuid.uuid4().hex[:8]}",
        {
            "admin": username,
            "device_mac": mac_address,
            "reason": request.reason,
            "duration": request.duration,
            "notes": request.notes,
            "timestamp": timestamp,
        },
        expire=AUDIT_LOG_TTL,
    )


async def _audit_device_block(
    request: DeviceBlockRequest,
    mac_address: str,
    username: str,
    expires_at: str | None,
    failed_steps: list[dict[str, str]],
) -> None:
    critical_steps = {"zone_isolation", "firewall_drop_rule", "session_revoke"}
    failed_critical = {step["step"] for step in failed_steps} & critical_steps
    block_severity = "critical" if len(failed_critical) == 3 else "high"
    await audit_logger.log_security_event(
        event_type=(
            "device_block_failed"
            if failed_critical == critical_steps
            else "device_blocked"
        ),
        username=username,
        details={
            "device_mac": mac_address,
            "reason": request.reason,
            "duration": request.duration,
            "expires_at": expires_at or "permanent",
            "failed_steps": failed_steps if failed_steps else None,
        },
        severity=block_severity,
    )
    await notify_admin_alert(
        "device_blocked",
        event_key=mac_address,
        title="Device blocked",
        body=(
            f"{username} blocked {mac_address}"
            + (f": {request.reason}" if request.reason else ".")
        ),
        severity="low",
        cooldown_seconds=60,
        url="/admin/devices",
    )


async def _deactivate_blocked_device_connections(mac_address: str) -> None:
    try:
        from ...network.ui.network_map import network_map_service

        await network_map_service.deactivate_device_connections(mac_address)

    except Exception as conn_err:
        get_module_logger(__name__).exception(
            f"Block: connection deactivation failed for {mac_address}: {conn_err}"
        )


async def _invalidate_network_map_cache() -> None:
    try:
        cursor = 0
        pending = 0
        pipe = db.pipeline()
        while True:
            cursor, keys = await db.scan(
                cursor=cursor, match="network_map:*", count=100
            )
            for key in keys:
                pipe.delete(key)
                pending += 1
                if pending >= 100:
                    await pipe.execute()
                    pipe = db.pipeline()
                    pending = 0
            if cursor == 0:
                break
        if pending:
            await pipe.execute()
    except Exception as cache_err:
        get_module_logger(__name__).warning(
            f"Block: cache invalidation failed: {cache_err}",
            exc_info=True,
        )


def _device_block_response(
    request: DeviceBlockRequest,
    mac_address: str,
    expires_at: str | None,
    failed_steps: list[dict[str, str]],
    *,
    est_certificates_revoked: int = 0,
    active_est_certificates: int = 0,
) -> dict[str, object]:
    success_value = True if not failed_steps else "partial"
    message = (
        f"Device {mac_address} has been blocked"
        if not failed_steps
        else f"Device {mac_address} block PARTIAL — {len(failed_steps)} step(s) failed"
    )
    response: dict[str, object] = {
        "success": success_value,
        "message": message,
        "device_mac": mac_address,
        "reason": request.reason,
        "duration": request.duration,
        "expires_at": expires_at,
        "est_certificates_revoked": est_certificates_revoked,
        "active_est_certificates": active_est_certificates,
    }
    if failed_steps:
        response["failed_steps"] = failed_steps
        if any(step.get("step") == "firewall_drop_rule" for step in failed_steps):
            response["firewall_warning"] = _(
                "Firewall DROP rule failed to apply. Device may still "
                "have network access. Inspect iptables manually and "
                "re-run block once the firewall is healthy."
            )
    return response


@devices_router.post(
    "/devices/block",
    response_model=BlockDeviceResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Block a device from the network",
)
async def block_device(
    request: DeviceBlockRequest,
    http_request: Request,
    current_user: User = Depends(require_roles(["admin"])),
):
    username = current_user.username
    await _enforce_action_rate_limit("block", username)
    await _refuse_own_admin_device(
        http_request, request.mac_address, "blocked", username
    )

    try:
        _device_key, mac_address = await resolve_device_identifier(request.mac_address)
        logger = get_module_logger(__name__)
        logger.warning(
            f"Device block requested by {username}: {mac_address} reason={request.reason}"
        )

        duration_seconds = BLOCK_DURATION_MAP[request.duration]
        expires_at = None
        if duration_seconds is not None:
            expires_at = (
                datetime.now(UTC) + timedelta(seconds=duration_seconds)
            ).isoformat()

        failed_steps = await _apply_device_block(mac_address, username)
        await _store_device_block(
            request, mac_address, username, expires_at, duration_seconds
        )
        await _audit_device_block(
            request, mac_address, username, expires_at, failed_steps
        )

        await _deactivate_blocked_device_connections(mac_address)
        est_revoked = 0
        est_active = 0
        try:
            from ...certificates.est_enrollment import (
                count_active_certs_for_device,
                revoke_certs_for_device,
                revoke_tokens_for_device,
            )

            await revoke_tokens_for_device(mac_address, actor=username)
            if request.revoke_est_certificates:
                est_revoked = len(
                    await revoke_certs_for_device(mac_address, actor=username)
                )
            est_active = await count_active_certs_for_device(mac_address)
        except Exception as est_exc:
            logger.debug("EST void on block skipped: %s", est_exc)
        _spawn_bg(_invalidate_network_map_cache(), "network_map_cache_invalidate")
        logger.warning(f"Device {mac_address} BLOCKED by {username}")
        return _device_block_response(
            request,
            mac_address,
            expires_at,
            failed_steps,
            est_certificates_revoked=est_revoked,
            active_est_certificates=est_active,
        )

    except (HTTPNotFoundError, HTTPValidationError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"Error blocking device: {e}")
        raise HTTPInternalError(detail=_("Failed to block device")) from e


@devices_router.post(
    "/devices/confirm-device-trust",
    response_model=DeviceConfirmTrustResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Confirm or deny pending device trust authorization",
)
async def confirm_device_trust(
    request: DeviceTrustConfirmRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    try:
        device_uuid = request.device_uuid
        action = request.action

        pending_key = f"device_auth_pending:{device_uuid}"
        pending = await db.get(pending_key)
        if not pending and request.certificate_serial:
            pending_key = f"device_auth_pending:{request.certificate_serial}"
            pending = await db.get(pending_key)
        if not pending:
            raise HTTPNotFoundError(
                detail=_("No pending authorization found for this device")
            )

        pending_device_uuid = pending.get("device_uuid") or device_uuid
        cert_serial = pending.get("certificate_serial", "")

        if action == "confirm":
            await _assign_confirmed_admin_device(
                pending_device_uuid, cert_serial, pending
            )

            pending["status"] = "confirmed"
            pending["confirmed_at"] = datetime.now(UTC).isoformat()
            pending["confirmed_by"] = current_user.username
            await db.set(
                f"admin_device_confirmed:{device_uuid}",
                pending,
                expire=PENDING_AUTH_TTL,
            )

            await db.delete(pending_key)

            await audit_logger.log_security_event(
                event_type="admin_device_confirmed",
                username=current_user.username,
                ip_address=pending.get("client_ip"),
                details={
                    "cert_serial": cert_serial[:16] + "...",
                    "device_fingerprint": pending.get("device_fingerprint_hash", "")[
                        :16
                    ]
                    + "...",
                    "device_info": pending.get("device_info"),
                },
                severity="high",
            )

            get_module_logger(__name__).info(
                f"Admin device confirmed by {current_user.username}: cert:{cert_serial[:16]}..."
            )

            return {
                "status": "confirmed",
                "message": _("Device has been added to trusted devices"),
                "device_uuid": pending_device_uuid[:8] + "...",
            }

        await db.delete(pending_key)

        await audit_logger.log_security_event(
            event_type="admin_device_denied",
            username=current_user.username,
            details={
                "device_uuid": pending_device_uuid[:8] + "...",
                "device_fingerprint": pending.get("device_fingerprint_hash", "")[:16]
                + "...",
            },
            severity="high",
        )

        get_module_logger(__name__).warning(
            f"Admin device denied by {current_user.username}: cert:{cert_serial[:16]}..."
        )

        return {
            "status": "denied",
            "message": _("Device authorization has been denied"),
            "device_uuid": pending_device_uuid[:8] + "...",
        }

    except (HTTPNotFoundError, HTTPValidationError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"Error confirming device trust: {e}")
        raise HTTPInternalError(
            detail=_("Failed to process device trust confirmation")
        ) from e


async def _assign_confirmed_admin_device(
    pending_device_uuid: str, cert_serial: str, pending: dict[str, Any]
) -> None:
    from ...auth.services.zone_assigner import zone_assigner

    pending_username = pending.get("username")
    pending_client_ip = pending.get("client_ip")
    if not pending_username:
        raise HTTPValidationError(
            detail=_("Pending authorization missing required username field"),
        )

    zone_result = await zone_assigner.assign_admin_device(
        device_uuid=pending_device_uuid,
        cert_serial=cert_serial,
        username=pending_username,
        client_ip=pending_client_ip or "unknown",
        zone="admin",
    )

    if not zone_result.success:
        get_module_logger(__name__).error(
            f"Zone assignment failed: {zone_result.error_message}"
        )
        raise HTTPInternalError(
            detail=_(
                "Could not move the device to this zone. Verify the "
                "zone still exists, then retry."
            ),
        )


@devices_router.get(
    "/devices/admin-device-info",
    response_model=AdminDeviceInfoResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get information about the current admin's device and any pending authorizations",
)
async def get_admin_device_info(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
):
    from ...network.utilities import get_client_ip

    try:
        admin_device, pending_devices = await asyncio.gather(
            device_manager.get_admin_device(
                current_user.username,
                request.headers,
                client_ip=get_client_ip(request),
            ),
            device_manager.get_pending_devices(current_user.username),
        )

        zone_migration_status = None
        if admin_device and admin_device.get("ip"):
            import ipaddress as _ipaddress

            try:
                current_ip = admin_device["ip"]
                from ...core.config import _get_system_value

                start_str = _get_system_value("FLAT_ADMIN_IP_START", "192.168.1.2")
                end_str = _get_system_value("FLAT_ADMIN_IP_END", "192.168.1.10")
                try:
                    from api.network.zones import zone_manager

                    admin_zone = await zone_manager.get_zone_info("admin")
                    if admin_zone:
                        if admin_zone.flat_mode_ip_start:
                            start_str = admin_zone.flat_mode_ip_start
                        if admin_zone.flat_mode_ip_end:
                            end_str = admin_zone.flat_mode_ip_end
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )
                ip_obj = _ipaddress.IPv4Address(current_ip)
                is_in_range = (
                    _ipaddress.IPv4Address(start_str)
                    <= ip_obj
                    <= _ipaddress.IPv4Address(end_str)
                )
                zone_migration_status = {
                    "is_in_admin_range": is_in_range,
                    "admin_range": f"{start_str}-{end_str}",
                    "current_ip": current_ip,
                }
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        return {
            "admin_username": current_user.username,
            "admin_device": admin_device,
            "pending_devices": pending_devices,
            "pending_count": len(pending_devices),
            "zone_migration_status": zone_migration_status,
        }

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting admin device info: {e}")
        raise HTTPInternalError(
            detail=_("Failed to get admin device information")
        ) from e


async def resolve_device_identifier(identifier: str) -> tuple[str, str]:
    identifier = identifier.strip()

    if MAC_PATTERN.match(identifier):
        try:
            device_key = DatabaseKeys.device_key(identifier)
            mac_normalized = identifier.lower().replace("-", ":")
            return device_key, mac_normalized
        except ValueError as e:
            raise HTTPValidationError(detail=_("Invalid MAC address format")) from e

    device_uuid_key = DatabaseKeys.device_uuid_key(identifier.lower())
    device_data = await db.get(device_uuid_key)
    if not device_data:
        raise HTTPNotFoundError(detail=_("Device UUID not found"))

    mac_address = device_data.get("mac_address")
    if not mac_address:
        raise HTTPNotFoundError(detail=_("MAC address not linked to UUID"))

    try:
        device_key = DatabaseKeys.device_key(mac_address)
    except ValueError as e:
        get_module_logger(__name__).warning(
            f"Invalid device key for MAC {mac_address}: {e}"
        )
        raise HTTPValidationError(detail=_("Invalid MAC address")) from e

    return device_key, mac_address


class FamilyDnsStatus(BaseModel):
    enabled: bool
    configured: bool = False
    revoking: bool = False
    registration: RouterRegistrationStatus | None = None


class FamilyDnsInvitation(BaseModel):
    url: str


@devices_router.get(
    "/devices/{device_id}/family-dns",
    response_model=FamilyDnsStatus,
    responses=ADMIN_RESPONSES,
)
async def get_family_dns(
    device_id: str,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
) -> FamilyDnsStatus:
    response.headers["Cache-Control"] = "no-store"
    enabled = family_dns_sync.enabled()
    _device_key, mac = await resolve_device_identifier(device_id)
    record = await family_dns_sync.registration(mac)
    registration = None
    if record is None:
        registration = RouterRegistrationStatus(state="not_enrolled")
    elif not record.revoking:
        registration = await family_dns_sync.remote_registration_status(record)
    return FamilyDnsStatus(
        enabled=enabled,
        configured=record is not None,
        revoking=bool(record and record.revoking),
        registration=registration,
    )


@devices_router.post(
    "/devices/{device_id}/family-dns",
    response_model=FamilyDnsInvitation,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
)
@crud_endpoint("family_dns", "invite")
async def invite_family_dns(
    device_id: str,
    response: Response,
    current_user: User = Depends(require_roles(["admin"])),
) -> FamilyDnsInvitation:
    if not family_dns_sync.enabled():
        raise HTTPNotFoundError(detail=_("Family DNS is disabled"))
    _device_key, mac = await resolve_device_identifier(device_id)
    try:
        url = await family_dns_sync.issue_invitation(mac)
    except family_dns_sync.DeviceIneligible as exc:
        raise HTTPConflictError(
            detail=_(
                "Assign this device to a person and move it out of isolation first"
            )
        ) from exc
    except (OSError, ValueError, KeyError) as exc:
        raise HTTPServiceUnavailableError(
            detail=_("Could not register the device with Family DNS")
        ) from exc
    response.headers["Cache-Control"] = "no-store"
    return FamilyDnsInvitation(url=url)


@devices_router.delete(
    "/devices/{device_id}/family-dns",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
@crud_endpoint("family_dns", "revoke")
async def revoke_family_dns(
    device_id: str,
    current_user: User = Depends(require_roles(["admin"])),
) -> Response:
    _device_key, mac = await resolve_device_identifier(device_id)
    try:
        await family_dns_sync.revoke(mac)
    except OSError as exc:
        raise HTTPServiceUnavailableError(
            detail=_("Could not revoke Family DNS access")
        ) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@devices_router.post(
    "/devices/scan",
    response_model=DeviceScanStartResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Start a network scan with the specified profile",
)
@crud_endpoint("network scan", "start")
async def start_network_scan(
    request: ScanRequest,
    current_user: User = Depends(require_roles(["admin"])),
):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:network_scan:{current_user.username}",
        max_requests=3,
        window_seconds=3600,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before starting another network scan."
            )
            % {"remaining": remaining},
        )
    try:
        from ...core.config import get_config

        target = request.target or get_config().network.ROUTER_SUBNET
        scan_id = await nmap_scanner.start_scan(target, request.profile)
        return {
            "success": True,
            "scan_id": scan_id,
            "message": _("Scan started with profile '%(profile)s'")
            % {"profile": request.profile},
        }
    except RuntimeError as e:
        get_module_logger(__name__).warning(f"Scan conflict: {e}")
        raise HTTPConflictError(
            detail=_("Scan is already running or conflicts with another operation")
        ) from e
    except ValueError as e:
        get_module_logger(__name__).warning(f"Invalid scan request: {e}")
        raise HTTPValidationError(detail=_("Invalid scan request")) from e
    except Exception as e:
        get_module_logger(__name__).exception(f"Failed to start scan: {e}")
        raise HTTPInternalError(detail=_("Failed to start scan")) from e


@devices_router.get(
    "/devices/scan/{scan_id}",
    response_model=NetworkScanStatus,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get the status of a network scan",
)
async def get_scan_status(
    scan_id: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    status = await nmap_scanner.get_scan_status(scan_id)
    if not status:
        raise HTTPNotFoundError(detail=_("Scan not found"))
    return status.model_dump()


@devices_router.get(
    "/devices/{mac}/scan-results",
    response_model=DeviceScanResultResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Get nmap scan results for a specific device",
)
async def get_device_scan_results(
    mac: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    result = await nmap_scanner.get_scan_results(mac)
    identity = await _best_known_identity(mac)
    if not result:
        return {
            "success": True,
            "result": None,
            "identity": identity,
            "message": _("No scan results available"),
        }
    return {"success": True, "result": result.model_dump(), "identity": identity}


async def _best_known_identity(mac: str) -> dict[str, Any] | None:
    try:
        from ...devices.identity import resolve_identities
        from ...devices.manager import DeviceManager

        identities = await resolve_identities([mac])
        if not identities:
            return None
        key, identity = next(iter(identities.items()))
        public = identity.to_public_dict()
        info = await db.get(DatabaseKeys.device_info_key(key))
        if isinstance(info, dict):
            if info.get("hostname_source"):
                public["hostname_source"] = info["hostname_source"]
            fingerprint = DeviceManager._public_fingerprint(info.get("fingerprint"))
            if fingerprint:
                public["fingerprint"] = fingerprint
        return public
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            f"best-known identity for {mac} unavailable: {exc}"
        )
        return None


async def _lookup_ip_from_arp(mac: str) -> str | None:
    try:
        proc = await asyncio.create_subprocess_exec(
            "ip",
            "neigh",
            "show",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
        mac_lower = mac.lower()
        for line in stdout.decode().splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[4].lower() == mac_lower:
                found_ip = parts[0]
                device_key = DatabaseKeys.device_info_key(mac)
                device_data = await db.get(device_key)
                if device_data and not device_data.get("ip_address"):
                    device_data["ip_address"] = found_ip
                    await db.set(device_key, device_data)
                return found_ip
    except (OSError, TimeoutError) as e:
        get_module_logger(__name__).debug(f"ARP lookup failed for {mac}: {e}")
    return None


@devices_router.post(
    "/devices/{mac}/scan",
    response_model=DeviceScanTriggerResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": NotFoundEnvelope, "description": "Resource not found."}},
    status_code=status.HTTP_200_OK,
    summary="Start a scan for a single device by MAC address",
)
@crud_endpoint("device scan", "start")
async def scan_single_device(
    mac: str,
    current_user: User = Depends(require_roles(["admin"])),
):
    normalized_mac = mac.upper().replace("-", ":")
    if not normalized_mac or not re.match(
        r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", normalized_mac
    ):
        raise HTTPValidationError(detail=_("Invalid MAC address"))
    device_key = DatabaseKeys.device_info_key(normalized_mac)
    device_data = await db.get(device_key)
    if not device_data:
        raise HTTPNotFoundError(detail=_("Device not found"))

    ip = device_data.get("ip_address")
    if not ip:
        ip = await _lookup_ip_from_arp(normalized_mac)
    if not ip:
        raise HTTPValidationError(
            detail=_("Device has no known IP address. It may be offline."),
        )

    try:
        scan_id = await nmap_scanner.scan_single_device(ip, mac)
        return {
            "success": True,
            "scan_id": scan_id,
            "target": ip,
            "message": _("Scan started for device %(mac)s") % {"mac": mac},
        }
    except RuntimeError as e:
        get_module_logger(__name__).warning(f"Device scan conflict for {mac}: {e}")
        raise HTTPConflictError(
            detail=_("Scan is already running or conflicts with another operation")
        ) from e
    except ValueError as e:
        get_module_logger(__name__).warning(
            f"Invalid device scan request for {mac}: {e}"
        )
        raise HTTPValidationError(detail=_("Invalid scan request")) from e
    except Exception as e:
        get_module_logger(__name__).exception(f"Failed to scan device {mac}: {e}")
        raise HTTPInternalError(detail=_("Failed to start device scan")) from e


@devices_router.post(
    "/devices/recover-pre-admin",
    response_model=RecoverPreAdminResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Recover devices stuck in isolation that pre-date admin-tier auth",
)
async def recover_pre_admin_devices(
    target_zone: str = Query(
        "trusted",
        pattern=r"^[a-z][a-z0-9_-]{0,49}$",
        description="Zone to migrate recovered devices into (defaults to trusted).",
    ),
    dry_run: bool = Query(
        False,
        description="When True, list candidates without performing the migration.",
    ),
    current_user: User = Depends(require_roles(["admin"])),
):
    isolation_zone = await zone_manager.get_zone_info("isolation")
    if not isolation_zone:
        raise HTTPNotFoundError(detail=_("Isolation zone not configured"))

    target_zone_obj = await zone_manager.get_zone_info(target_zone)
    if not target_zone_obj:
        raise HTTPValidationError(
            detail=_("Target zone '%(zone)s' not found") % {"zone": target_zone}
        )

    candidates: list[dict] = []
    try:
        all_devices = await device_manager.get_all_devices()
    except Exception as e:
        get_module_logger(__name__).exception(
            f"recover_pre_admin: failed to enumerate devices: {e}"
        )
        raise HTTPInternalError(detail=_("Failed to enumerate devices")) from e

    isolated_devices = [
        device
        for device in all_devices
        if device.get("zone") == "isolation" and device.get("mac_address")
    ]
    isolated_macs = [device["mac_address"] for device in isolated_devices]
    try:
        binding_values = (
            await db.mget([mac_cert_binding_key(mac) for mac in isolated_macs])
            if isolated_macs
            else []
        )
        bindings = dict(zip(isolated_macs, binding_values, strict=True))
    except Exception as exc:
        get_module_logger(__name__).exception("Could not verify recoverable devices")
        raise HTTPInternalError(detail=_("Failed to verify device bindings")) from exc

    for device in isolated_devices:
        mac = device["mac_address"]
        if bindings.get(mac):
            continue
        candidates.append(
            {
                "mac_address": mac,
                "ip_address": device.get("ip_address"),
                "hostname": device.get("hostname"),
                "first_seen": device.get("first_seen"),
            }
        )

    if dry_run:
        return {
            "dry_run": True,
            "target_zone": target_zone,
            "candidates": candidates,
            "candidate_count": len(candidates),
        }

    recovered: list[dict] = []
    failed: list[dict] = []
    for c in candidates:
        mac = c["mac_address"]
        try:
            await zone_manager.assign_device_to_zone(
                device_mac=mac,
                device_name=c.get("hostname") or mac,
                zone_id=target_zone,
                assigned_by=current_user.username,
            )
            try:
                await device_manager.revoke_device_access(mac)
            except Exception as revoke_err:
                get_module_logger(__name__).warning(
                    f"recover_pre_admin: lease release failed for {mac}: {revoke_err}",
                    exc_info=True,
                )
            await audit_logger.log_security_event(
                event_type="pre_admin_recovery",
                username=current_user.username,
                details={
                    "device_mac": mac,
                    "from_zone": "isolation",
                    "to_zone": target_zone,
                    "had_binding": False,
                },
                severity="high",
            )
            recovered.append(c)
        except Exception as e:
            get_module_logger(__name__).exception(
                f"recover_pre_admin: migration failed for {mac}: {e}"
            )
            failed.append({**c, "error": f"{type(e).__name__}: {e}"})

    return {
        "success": True if not failed else "partial",
        "target_zone": target_zone,
        "recovered": recovered,
        "recovered_count": len(recovered),
        "failed": failed,
        "failed_count": len(failed),
    }
