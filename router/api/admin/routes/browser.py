from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Path
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import HTTPInternalError, HTTPNotFoundError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_MAC_PATTERN = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

browser_devices_router = APIRouter(
    tags=["Browser"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class BrowserOnlyDeviceEntry(BaseModel):
    device_mac: str
    device_name: str
    zone_id: str
    is_active: bool
    browser_only: bool
    current_ip: str | None = None
    owner_username: str | None = None
    owner_paired_browsers: int | None = None


class BrowserOnlyDevicesResponse(BaseModel):
    success: bool = True
    devices: list[BrowserOnlyDeviceEntry]


class BrowserOnlyStatusResponse(BaseModel):
    success: bool = True
    ready: bool = Field(description="The chain manager is initialised (Stage 2).")
    flagged_count: int
    enforced_macs: list[str]
    os_allow_domains: list[str]
    os_allow_ports: list[str]
    gateway_enabled: bool = False


class BrowserOnlyUpdateRequest(BaseModel):
    browser_only: bool


class BrowserOnlyUpdateResponse(BaseModel):
    success: bool = True
    device_mac: str
    browser_only: bool
    enforced: bool = True
    message: str


async def _find_assignment_by_mac(device_mac: str):
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    if device_service is None:
        return (None, None)
    target = device_mac.lower()
    for zone_id in zone_manager.zones:
        for d in await device_service.get_zone_devices(zone_id):
            if d.device_mac and d.device_mac.lower() == target:
                return (zone_id, d)
    return (None, None)


async def _owner_info(
    mac: str, paired_by_owner: dict[str, int | None]
) -> tuple[str | None, int | None]:
    try:
        from ...devices import device_ownership_manager

        owner, _uuid = await device_ownership_manager.get_device_owner(mac)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"browser-only listing: owner of {mac} unknown: {exc}")
        return (None, None)
    if not owner:
        return (None, None)
    if owner not in paired_by_owner:
        try:
            from ...browser.store import list_sessions

            paired_by_owner[owner] = len(await list_sessions(owner))
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"browser-only listing: sessions of {owner}: {exc}")
            paired_by_owner[owner] = None
    return (owner, paired_by_owner[owner])


@browser_devices_router.get(
    "/browser/status",
    response_model=BrowserOnlyStatusResponse,
    responses=ADMIN_RESPONSES,
    summary="Browser-only enforcement status",
)
async def browser_only_status(
    current_user: User = Depends(require_admin),
) -> BrowserOnlyStatusResponse:
    from ...browser.gateway import gateway_enabled
    from ...core.config import get_config
    from ...network.browser.mode_manager import get_browser_only_manager

    network = get_config().network
    mgr = get_browser_only_manager()
    flagged = 0
    enforced: list[str] = []
    if mgr is not None:
        try:
            flagged = len(await mgr.collect_devices())
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"browser-only status: device walk failed: {exc}")
        enforced = mgr.enforced_macs()
    return BrowserOnlyStatusResponse(
        ready=mgr is not None,
        flagged_count=flagged,
        enforced_macs=enforced,
        os_allow_domains=network.browser_os_allow_domains_list,
        os_allow_ports=network.browser_os_allow_ports_list,
        gateway_enabled=gateway_enabled(),
    )


@browser_devices_router.get(
    "/browser/devices",
    response_model=BrowserOnlyDevicesResponse,
    responses=ADMIN_RESPONSES,
    summary="Devices flagged 'GADNET Browser only' (or every MAC-bearing device)",
)
async def browser_only_devices(
    candidates: bool = False,
    current_user: User = Depends(require_admin),
) -> BrowserOnlyDevicesResponse:
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    out: list[BrowserOnlyDeviceEntry] = []
    if device_service is None:
        return BrowserOnlyDevicesResponse(devices=out)
    paired_by_owner: dict[str, int | None] = {}
    for zone_id in zone_manager.zones:
        for d in await device_service.get_zone_devices(zone_id):
            if not d.device_mac:
                continue
            flagged = bool(getattr(d, "browser_only", False))
            if not candidates and not flagged:
                continue
            owner, paired = await _owner_info(d.device_mac, paired_by_owner)
            out.append(
                BrowserOnlyDeviceEntry(
                    device_mac=d.device_mac,
                    device_name=getattr(d, "device_name", "") or "",
                    zone_id=d.zone_id,
                    is_active=d.is_active,
                    browser_only=flagged,
                    current_ip=getattr(d, "current_ip", None),
                    owner_username=owner,
                    owner_paired_browsers=paired,
                )
            )
    return BrowserOnlyDevicesResponse(devices=out)


@browser_devices_router.put(
    "/browser/devices/{device_mac}/browser-only",
    response_model=BrowserOnlyUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Flag or unflag a device as 'GADNET Browser only'",
)
async def set_browser_only(
    request: BrowserOnlyUpdateRequest,
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_admin),
) -> BrowserOnlyUpdateResponse:
    from ...network.browser.mode_manager import get_browser_only_manager
    from ...network.internet_access.service import is_games_vod_device
    from ...network.zones.manager import zone_manager

    if request.browser_only and await is_games_vod_device(device_mac):
        raise HTTPValidationError(
            detail=_("Change Games and VOD mode before enabling GADNET Browser only.")
        )

    zone_id, assignment = await _find_assignment_by_mac(device_mac)
    if assignment is None:
        raise HTTPNotFoundError(detail=_("Device not found."))

    device_service = zone_manager.device_service
    if device_service is None:
        raise HTTPInternalError(detail=_("Device service unavailable."))

    previous = bool(getattr(assignment, "browser_only", False))
    assignment.browser_only = request.browser_only
    try:
        await device_service.save_zone_device(zone_id, assignment)
    except Exception as exc:  # noqa: BLE001
        raise HTTPInternalError(detail=_("Browser-only update failed.")) from exc

    await audit_logger.log_event(
        "browser_only:device_flag_changed",
        username=getattr(current_user, "username", "unknown"),
        details={
            "device_mac": device_mac,
            "zone_id": zone_id,
            "browser_only": request.browser_only,
            "previous_browser_only": previous,
        },
        severity="INFO",
    )

    enforced = False
    mgr = get_browser_only_manager()
    if mgr is None:
        _logger.warning("browser-only manager unavailable; flag saved, not enforced")
    else:
        try:
            enforced, msg = await mgr.reapply(reason=f"flag change for {device_mac}")
        except Exception as exc:  # noqa: BLE001
            enforced, msg = False, str(exc)
        if not enforced:
            _logger.warning(f"browser-only reapply after flag change: {msg}")

    if not enforced:
        message = _(
            "Saved, but the firewall could not be updated yet. The change "
            "takes effect after the next restart."
        )
    elif request.browser_only:
        message = _("This device now reaches the web only through the GADNET Browser.")
    else:
        message = _("This device browses freely again.")
    return BrowserOnlyUpdateResponse(
        device_mac=device_mac,
        browser_only=request.browser_only,
        enforced=enforced,
        message=message,
    )


__all__ = ["browser_devices_router"]
