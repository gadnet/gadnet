#!/usr/bin/env python3

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Path, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from api.i18n import _
from api.infrastructure.errors.responses import media_response

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.cameras import credential_vault, store
from ...network.cameras.addressing import url_is_on_host
from ...network.cameras.capabilities import probe_camera
from ...network.cameras.discovery import merge_camera_evidence, probe_ws_discovery
from ...network.cameras.models import CameraMode, resolve_transports
from ...network.cameras.preview import camera_preview_service

_logger = get_module_logger(__name__)

_MAC_PATTERN = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
_VALID_MODES = ("disabled", "discover", "preview")

cameras_router = APIRouter(
    tags=["Cameras"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class CameraDeviceEntry(BaseModel):
    device_mac: str
    device_name: str
    zone_id: str
    is_active: bool
    camera_target: bool
    camera_recorder: bool
    current_ip: str | None = None
    zone_name: str = ""
    zone_type: str = ""
    zone_internet_access: bool | None = None
    manufacturer: str = ""
    model: str = ""
    detected_type: str = "unknown"
    identity_source: str = ""
    manufacturer_source: str = ""
    type_source: str = ""
    probed_at: str | None = None


class CameraDevicesResponse(BaseModel):
    success: bool = True
    devices: list[CameraDeviceEntry]


class CameraStatusResponse(BaseModel):
    success: bool = True
    mode: CameraMode
    mode_source: str = Field(
        description="'override' (flat file), 'system.conf', or 'default'."
    )
    camera_count: int
    recorder_count: int
    grid_max: int
    service_ready: bool = False
    snapshot_interval_sec: int = 3
    pinhole_ports: list[str] = Field(default_factory=list)
    recorder_discovery_enabled: bool = False
    live_session: dict[str, Any] | None = Field(
        default=None,
        description="The one in-flight preview, or null when nobody is watching.",
    )


class CameraModeUpdateRequest(BaseModel):
    mode: CameraMode
    reason: str = Field(default="admin UI change", max_length=200)


class CameraModeUpdateResponse(BaseModel):
    success: bool
    mode: CameraMode
    previous_mode: CameraMode
    message: str


class CameraCapabilityUpdateRequest(BaseModel):
    camera_target: bool
    camera_recorder: bool


class CameraCapabilityUpdateResponse(BaseModel):
    success: bool = True
    device_mac: str
    camera_target: bool
    camera_recorder: bool
    message: str


class CameraCredentialRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=256)


class CameraCredentialResponse(BaseModel):
    success: bool = True
    device_mac: str
    configured: bool
    username: str
    message: str


class CameraDiscoverResponse(BaseModel):
    success: bool = True
    found: int
    cameras: list[dict[str, Any]]
    message: str


class CameraProbeResponse(BaseModel):
    success: bool
    device_mac: str
    capabilities: dict[str, Any] | None = None
    message: str


class CameraGridTile(BaseModel):
    device_mac: str
    name: str
    vendor: str = ""
    model: str = ""
    grid_source: str
    live_transport: str
    frame_age_sec: float | None = None
    has_frame: bool = False
    probe_error: str | None = None
    encodings: list[str] = Field(default_factory=list)
    mjpeg: str = "unknown"


class CameraGridResponse(BaseModel):
    success: bool = True
    mode: CameraMode
    tiles: list[CameraGridTile]
    truncated: bool = Field(
        default=False,
        description="True when more cameras are flagged than CAMERA_GRID_MAX allows.",
    )


class CameraLiveOpenResponse(BaseModel):
    success: bool
    session_id: str | None = None
    device_mac: str
    transport: str
    message: str


class CameraLiveAckResponse(BaseModel):
    success: bool
    message: str


def _get_camera_mode_manager():
    from ...network.zones.manager import zone_manager

    return getattr(zone_manager, "_camera_mode_manager", None)


def _resolve_mode_with_source() -> dict[str, str]:
    import os

    from ...core.config import _get_system_value, _printing_overlay_path

    overlay = _printing_overlay_path("camera_mode")
    if os.path.exists(overlay):
        try:
            with open(overlay, encoding="utf-8") as fh:
                raw = fh.read().strip().lower()
            if raw in _VALID_MODES:
                return {"mode": raw, "source": "override"}
        except OSError:
            pass

    raw = str(_get_system_value("CAMERA_MODE", "disabled")).strip().lower()
    if raw in _VALID_MODES:
        return {"mode": raw, "source": "system.conf"}
    return {"mode": "disabled", "source": "default"}


async def _collect_camera_devices(
    *,
    include_candidates: bool = False,
    resolve_addresses: bool = True,
    strict: bool = False,
) -> list[CameraDeviceEntry]:
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    zones = tuple(zone_manager.zones.items())
    if device_service is None or not zones:
        if strict:
            raise RuntimeError("Camera assignments are unavailable")
        return []

    out: list[CameraDeviceEntry] = []
    for zone_id, zone in zones:
        assignments = (
            await device_service.get_zone_devices(zone_id, raise_on_error=True)
            if strict
            else await device_service.get_zone_devices(zone_id)
        )
        for d in assignments:
            if not d.device_mac:
                continue
            flagged = getattr(d, "camera_target", False) or getattr(
                d, "camera_recorder", False
            )
            if not include_candidates and not flagged:
                continue
            out.append(
                CameraDeviceEntry(
                    device_mac=d.device_mac,
                    device_name=getattr(d, "device_name", "") or "",
                    zone_id=d.zone_id,
                    is_active=d.is_active,
                    camera_target=getattr(d, "camera_target", False),
                    camera_recorder=getattr(d, "camera_recorder", False),
                    current_ip=getattr(d, "current_ip", None),
                    zone_name=getattr(zone, "zone_name", zone_id),
                    zone_type=getattr(zone, "zone_type", ""),
                    zone_internet_access=getattr(zone, "internet_access", None),
                )
            )
    firewall = getattr(zone_manager, "firewall_service", None)
    if resolve_addresses and firewall is not None and out:
        from ...network.pinhole_targets import with_lease_ips

        out = await with_lease_ips(out, firewall)
    return out


async def _find_assignment_by_mac(mac: str) -> tuple[str, Any]:
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    if device_service is None:
        return ("", None)
    target = mac.lower()
    for zone_id in zone_manager.zones:
        for d in await device_service.get_zone_devices(zone_id):
            if (d.device_mac or "").lower() == target:
                return (zone_id, d)
    return ("", None)


@cameras_router.get(
    "/cameras/status",
    operation_id="Admin API-get_camera_status",
    response_model=CameraStatusResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Camera mode, device counts and the current live session",
)
async def get_status(
    current_user: User = Depends(require_admin),
) -> CameraStatusResponse:
    from ...core.config import get_config

    resolved = _resolve_mode_with_source()
    config = get_config().network
    devices = await _collect_camera_devices(resolve_addresses=False)

    live = camera_preview_service.live_session()
    live_view = None
    if live is not None and not live.closed:
        live_view = {
            "session_id": live.session_id,
            "device_mac": live.mac,
            "transport": live.transport,
            "idle_sec": round(live.idle_sec(), 1),
        }

    return CameraStatusResponse(
        mode=resolved["mode"],
        mode_source=resolved["source"],
        camera_count=sum(1 for d in devices if d.camera_target),
        recorder_count=sum(1 for d in devices if d.camera_recorder),
        grid_max=int(config.CAMERA_GRID_MAX),
        service_ready=_get_camera_mode_manager() is not None,
        snapshot_interval_sec=int(getattr(config, "CAMERA_SNAPSHOT_INTERVAL_SEC", 3)),
        pinhole_ports=[
            p.strip()
            for p in str(getattr(config, "CAMERA_PINHOLE_PORTS", "")).split(",")
            if p.strip()
        ],
        recorder_discovery_enabled=bool(
            getattr(config, "CAMERA_RECORDER_DISCOVERY_ENABLED", False)
        ),
        live_session=live_view,
    )


@cameras_router.post(
    "/cameras/mode",
    operation_id="Admin API-set_camera_mode",
    response_model=CameraModeUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Switch between disabled / discover / preview",
)
async def set_mode(
    request: CameraModeUpdateRequest,
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraModeUpdateResponse:
    manager = _get_camera_mode_manager()
    if manager is None:
        raise HTTPInternalError(detail=_("Camera service is not ready yet."))

    previous = manager.current_mode()
    ok, msg = await manager.apply_mode_transition(
        request.mode,
        actor=getattr(current_user, "username", "unknown"),
        reason=request.reason,
    )
    return CameraModeUpdateResponse(
        success=ok,
        mode=manager.current_mode(),
        previous_mode=previous,
        message=msg if ok else _("Mode change failed: %(detail)s") % {"detail": msg},
    )


@cameras_router.get(
    "/cameras/devices",
    operation_id="Admin API-list_camera_devices",
    response_model=CameraDevicesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Devices flagged as cameras or as the recorder",
)
async def list_devices(
    include_candidates: bool = False,
    current_user: User = Depends(require_admin),
) -> CameraDevicesResponse:
    from ...devices.identity import resolve_identities

    devices = await _collect_camera_devices(include_candidates=include_candidates)
    macs = [d.device_mac.lower() for d in devices]
    identities = await resolve_identities(macs)
    records = await store.load_many(macs)
    for device in devices:
        mac = device.device_mac.lower()
        identity = identities.get(mac)
        if identity:
            if identity.name_source not in (
                "mac_fallback",
                "unnamed",
                "vendor_fallback",
            ):
                device.device_name = identity.name
            device.manufacturer = identity.vendor or ""
            device.manufacturer_source = "device_identity" if identity.vendor else ""
            device.detected_type = identity.device_type or "unknown"
            device.type_source = identity.identity_source or "device_identity"
            device.identity_source = "device_identity"
        camera, caps = records.get(mac, (None, None))
        if camera and camera.ip and camera.ip != device.current_ip:
            continue
        if camera and "ws_discovery" in camera.evidence:
            device.detected_type = "camera"
            device.type_source = "ws_discovery"
            device.model = camera.model
        if caps:
            device.probed_at = caps.probed_at.isoformat()
            if caps.manufacturer:
                device.manufacturer = caps.manufacturer
                device.manufacturer_source = "onvif"
            if caps.model:
                device.model = caps.model
            if caps.manufacturer or caps.model:
                device.identity_source = "onvif"
    return CameraDevicesResponse(devices=devices)


@cameras_router.post(
    "/cameras/{device_mac}/web-panel",
    responses=WRITE_RESPONSES,
    summary="Check for an answering device web interface without signing in",
)
async def check_web_panel(
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    from ...network.cameras.web_panel import find_web_panel

    devices = await _collect_camera_devices(include_candidates=True)
    device = next(
        (d for d in devices if d.device_mac.lower() == device_mac.lower()), None
    )
    if device is None:
        raise HTTPNotFoundError(detail=_("Device not found."))
    if not device.current_ip:
        return {
            "success": False,
            "url": None,
            "message": _("No current IP address is available for this device."),
        }
    camera, _caps = await store.load(device_mac)
    service_url = (
        camera.onvif_service_url if camera and camera.ip == device.current_ip else None
    )
    try:
        url = await find_web_panel(device.current_ip, service_url)
    except ValueError as exc:
        raise HTTPValidationError(
            detail=_("No current IP address is available for this device.")
        ) from exc
    return {
        "success": bool(url),
        "url": url,
        "message": (
            _("Device web interface answered. Sign in directly on the device.")
            if url
            else _("Could not confirm a web interface at the current device address.")
        ),
    }


@cameras_router.put(
    "/cameras/devices/{device_mac}/capability",
    operation_id="Admin API-set_camera_capability",
    response_model=CameraCapabilityUpdateResponse,
    responses=WRITE_RESPONSES,
    summary="Set camera_target / camera_recorder flags on a device",
)
async def set_capability(
    request: CameraCapabilityUpdateRequest,
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraCapabilityUpdateResponse:
    from ...network.zones.manager import zone_manager

    if request.camera_target and request.camera_recorder:
        raise HTTPValidationError(
            detail=_("A device cannot be both a camera and the recorder.")
        )

    zone_id, assignment = await _find_assignment_by_mac(device_mac)
    if assignment is None:
        raise HTTPNotFoundError(detail=_("Device not found."))

    device_service = zone_manager.device_service
    if device_service is None:
        raise HTTPInternalError(detail=_("Device service unavailable."))

    previous = (assignment.camera_target, assignment.camera_recorder)
    assignment.camera_target = request.camera_target
    assignment.camera_recorder = request.camera_recorder
    try:
        await device_service.save_zone_device(zone_id, assignment)
    except Exception as exc:  # noqa: BLE001
        assignment.camera_target, assignment.camera_recorder = previous
        raise HTTPInternalError(detail=_("Capability update failed.")) from exc

    await audit_logger.log_event(
        "cameras:capability_changed",
        details={
            "device_mac": device_mac,
            "zone_id": zone_id,
            "camera_target": request.camera_target,
            "camera_recorder": request.camera_recorder,
            "actor": getattr(current_user, "username", "unknown"),
        },
        severity="INFO",
    )

    manager = _get_camera_mode_manager()
    if manager is not None:
        try:
            result = await manager.reapply(reason=f"capability change for {device_mac}")
        except Exception:  # noqa: BLE001
            _logger.exception("Camera role saved but firewall reapply failed")
            result = (False, "reapply failed")
        if result is not None and not result[0]:
            return CameraCapabilityUpdateResponse(
                success=False,
                device_mac=device_mac,
                camera_target=request.camera_target,
                camera_recorder=request.camera_recorder,
                message=_(
                    "Device role saved, but camera firewall rules could not be applied."
                ),
            )
    elif _resolve_mode_with_source()["mode"] != "disabled":
        return CameraCapabilityUpdateResponse(
            success=False,
            device_mac=device_mac,
            camera_target=request.camera_target,
            camera_recorder=request.camera_recorder,
            message=_(
                "Device role saved, but camera firewall rules could not be applied."
            ),
        )

    return CameraCapabilityUpdateResponse(
        device_mac=device_mac,
        camera_target=request.camera_target,
        camera_recorder=request.camera_recorder,
        message=_("Camera capability updated."),
    )


@cameras_router.post(
    "/cameras/discover",
    response_model=CameraDiscoverResponse,
    responses=WRITE_RESPONSES,
    summary="Run a WS-Discovery sweep and merge it with existing evidence",
)
async def discover(
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraDiscoverResponse:
    from ...core.config import get_config
    from ...network.zones.manager import zone_manager

    manager = _get_camera_mode_manager()
    if manager is None or manager.current_mode() == "disabled":
        raise HTTPValidationError(
            detail=_("Enable camera discovery before running a sweep.")
        )

    device_service = zone_manager.device_service
    if device_service is None:
        raise HTTPInternalError(detail=_("Device service unavailable."))

    bridges: list[str] = []
    assignments: list[Any] = []
    for zone_id, zone in zone_manager.zones.items():
        bridge = getattr(zone, "bridge_name", None)
        if bridge and bridge not in bridges:
            bridges.append(bridge)
        assignments.extend(await device_service.get_zone_devices(zone_id))

    firewall = getattr(zone_manager, "firewall_service", None)
    if firewall is not None:
        from ...network.pinhole_targets import with_lease_ips

        assignments = await with_lease_ips(assignments, firewall)

    timeout = float(get_config().network.CAMERA_WS_DISCOVERY_TIMEOUT_SEC)
    matches = await probe_ws_discovery(bridge_names=bridges, timeout=timeout)

    from ...devices.identity import resolve_identities

    identities = await resolve_identities(
        [a.device_mac for a in assignments if a.device_mac]
    )
    cameras = merge_camera_evidence(
        assignments=assignments,
        ws_matches=matches,
        device_types={
            mac: identity.device_type for mac, identity in identities.items()
        },
        device_vendors={
            mac: identity.vendor or "" for mac, identity in identities.items()
        },
        device_type_sources={
            mac: identity.identity_source or "device_identity"
            for mac, identity in identities.items()
        },
    )
    for cam in cameras:
        existing_cam, existing_caps = await store.load(cam.mac)
        if (
            cam.onvif_service_url is None
            and existing_cam is not None
            and url_is_on_host(existing_cam.onvif_service_url, cam.ip)
        ):
            cam.onvif_service_url = existing_cam.onvif_service_url
        await store.save(cam, existing_caps)

    await audit_logger.log_event(
        "cameras:discovery_sweep",
        details={
            "actor": getattr(current_user, "username", "unknown"),
            "bridges": bridges,
            "ws_matches": len(matches),
            "candidates": len(cameras),
        },
        severity="INFO",
    )

    return CameraDiscoverResponse(
        found=len(cameras),
        cameras=[c.to_dict() for c in cameras],
        message=_("Discovery sweep complete."),
    )


@cameras_router.post(
    "/cameras/{device_mac}/probe",
    response_model=CameraProbeResponse,
    responses=WRITE_RESPONSES,
    summary="Ask one camera what it supports, and verify the answer",
)
async def probe(
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraProbeResponse:
    manager = _get_camera_mode_manager()
    if manager is None or manager.current_mode() != "preview":
        raise HTTPValidationError(
            detail=_("Switch to preview mode before probing a camera.")
        )

    camera, _caps = await store.load(device_mac)
    if camera is None:
        raise HTTPNotFoundError(detail=_("Run a discovery sweep first."))
    if not camera.onvif_service_url or not url_is_on_host(
        camera.onvif_service_url, camera.ip
    ):
        return CameraProbeResponse(
            success=False,
            device_mac=device_mac,
            message=_("This device did not answer the ONVIF discovery probe."),
        )

    credential = await credential_vault.get(device_mac)
    caps = await probe_camera(base_url=camera.onvif_service_url, credential=credential)
    await store.save(camera, caps)

    grid_source, live_transport = resolve_transports(caps)
    await audit_logger.log_event(
        "cameras:probed",
        details={
            "device_mac": device_mac,
            "actor": getattr(current_user, "username", "unknown"),
            "grid_source": grid_source,
            "live_transport": live_transport,
            "mjpeg": caps.mjpeg,
            "media2": caps.media2,
            "probe_error": caps.probe_error,
        },
        severity="INFO",
    )

    return CameraProbeResponse(
        success=caps.probe_error is None,
        device_mac=device_mac,
        capabilities=caps.to_dict(),
        message=caps.probe_error or _("Probe complete."),
    )


@cameras_router.get(
    "/cameras/{device_mac}/credentials",
    response_model=CameraCredentialResponse,
    responses=ADMIN_RESPONSES,
    summary="Whether a credential is held for this camera, and as whom",
)
async def get_credentials(
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_admin),
) -> CameraCredentialResponse:
    described = await credential_vault.describe(device_mac)
    return CameraCredentialResponse(
        device_mac=device_mac,
        configured=bool(described["configured"]),
        username=str(described["username"]),
        message=_("Credential status."),
    )


@cameras_router.put(
    "/cameras/{device_mac}/credentials",
    response_model=CameraCredentialResponse,
    responses=WRITE_RESPONSES,
    summary="Store the ONVIF credential for one camera",
)
async def put_credentials(
    request: CameraCredentialRequest,
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraCredentialResponse:
    ok = await credential_vault.store(
        device_mac,
        request.username,
        request.password,
        actor=getattr(current_user, "username", "unknown"),
    )
    if not ok:
        raise HTTPInternalError(detail=_("Could not store the credential."))
    return CameraCredentialResponse(
        device_mac=device_mac,
        configured=True,
        username=request.username,
        message=_("Credential stored."),
    )


@cameras_router.delete(
    "/cameras/{device_mac}/credentials",
    response_model=CameraCredentialResponse,
    responses=WRITE_RESPONSES,
    summary="Forget the stored credential for one camera",
)
async def delete_credentials(
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraCredentialResponse:
    await credential_vault.delete(
        device_mac, actor=getattr(current_user, "username", "unknown")
    )
    return CameraCredentialResponse(
        device_mac=device_mac,
        configured=False,
        username="",
        message=_("Credential removed."),
    )


async def camera_grid_targets(
    *, strict: bool = False
) -> tuple[list[CameraDeviceEntry], bool]:
    from ...core.config import get_config

    entries = (
        await _collect_camera_devices(resolve_addresses=False, strict=True)
        if strict
        else await _collect_camera_devices()
    )
    targets = [entry for entry in entries if entry.camera_target]
    limit = int(get_config().network.CAMERA_GRID_MAX)
    return targets[:limit], len(targets) > limit


@cameras_router.get(
    "/cameras/grid",
    response_model=CameraGridResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Tiles for the camera grid, and a heartbeat that keeps polling alive",
)
async def get_grid(
    current_user: User = Depends(require_admin),
) -> CameraGridResponse:
    resolved = _resolve_mode_with_source()
    mode: CameraMode = resolved["mode"]

    devices, truncated = await camera_grid_targets()

    macs = [d.device_mac.lower() for d in devices]
    records = await store.load_many(macs)

    if mode == "preview":
        camera_preview_service.note_viewer()
        await camera_preview_service.ensure_pollers(macs)

    ages = camera_preview_service.frame_ages()
    tiles: list[CameraGridTile] = []
    for d in devices:
        mac = d.device_mac.lower()
        _cam, caps = records.get(mac, (None, None))
        if caps is None:
            tiles.append(
                CameraGridTile(
                    device_mac=d.device_mac,
                    name=d.device_name,
                    grid_source="none",
                    live_transport="none",
                    probe_error="not probed yet",
                )
            )
            continue
        grid_source, live_transport = resolve_transports(caps)
        tiles.append(
            CameraGridTile(
                device_mac=d.device_mac,
                name=d.device_name or caps.model,
                vendor=caps.manufacturer,
                model=caps.model,
                grid_source=grid_source,
                live_transport=live_transport,
                frame_age_sec=round(ages[mac], 1) if mac in ages else None,
                has_frame=mac in ages,
                probe_error=caps.probe_error,
                encodings=sorted({p.encoding for p in caps.profiles}),
                mjpeg=caps.mjpeg,
            )
        )

    return CameraGridResponse(mode=mode, tiles=tiles, truncated=truncated)


@cameras_router.get(
    "/cameras/{device_mac}/frame",
    responses=ADMIN_RESPONSES
    | {200: media_response("Cached JPEG frame.", binary=("image/jpeg",))},
    summary="The most recent cached frame for one camera",
    response_class=Response,
)
async def get_frame(
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_admin),
) -> Response:
    camera_preview_service.note_viewer()
    frame = camera_preview_service.frame(device_mac)
    if frame is None:
        raise HTTPNotFoundError(detail=_("No frame has arrived from this camera yet."))
    return Response(
        content=frame.data,
        media_type="image/jpeg",
        headers={
            "Cache-Control": "no-store, max-age=0",
            "ETag": frame.etag,
        },
    )


@cameras_router.post(
    "/cameras/{device_mac}/live",
    response_model=CameraLiveOpenResponse,
    responses=WRITE_RESPONSES,
    summary="Open the live preview for one camera, closing any other",
)
async def open_live(
    device_mac: str = Path(..., pattern=_MAC_PATTERN.pattern),
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraLiveOpenResponse:
    manager = _get_camera_mode_manager()
    if manager is None or manager.current_mode() != "preview":
        raise HTTPValidationError(detail=_("Switch to preview mode first."))

    session, message = await camera_preview_service.open_live(
        device_mac, actor=getattr(current_user, "username", "unknown")
    )
    if session is None:
        return CameraLiveOpenResponse(
            success=False,
            device_mac=device_mac,
            transport="none",
            message=message,
        )
    return CameraLiveOpenResponse(
        success=True,
        session_id=session.session_id,
        device_mac=device_mac,
        transport=session.transport,
        message=_("Live preview opened."),
    )


@cameras_router.get(
    "/cameras/live/{session_id}/stream",
    responses=ADMIN_RESPONSES
    | {
        200: media_response(
            "Live multipart JPEG frames.", binary=("multipart/x-mixed-replace",)
        )
    },
    summary="The live multipart JPEG stream for an opened session",
    response_class=Response,
)
async def live_stream(
    session_id: str,
    current_user: User = Depends(require_admin),
) -> Response:
    session = camera_preview_service.live_session()
    if session is None or session.closed or session.session_id != session_id:
        raise HTTPNotFoundError(detail=_("That preview session is no longer open."))

    camera_preview_service.keepalive(session_id)
    prepared = await camera_preview_service.stream(session)
    if prepared is None:
        raise HTTPInternalError(detail=_("This camera has no usable live transport."))

    content_type, frames = prepared
    return StreamingResponse(
        frames,
        media_type=content_type,
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@cameras_router.post(
    "/cameras/live/{session_id}/keepalive",
    response_model=CameraLiveAckResponse,
    responses=WRITE_RESPONSES,
    summary="Confirm the browser is still watching",
)
async def live_keepalive(
    session_id: str,
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraLiveAckResponse:
    ok = camera_preview_service.keepalive(session_id)
    return CameraLiveAckResponse(
        success=ok,
        message=_("Still watching.") if ok else _("That session is no longer open."),
    )


@cameras_router.delete(
    "/cameras/live/{session_id}",
    response_model=CameraLiveAckResponse,
    responses=WRITE_RESPONSES,
    summary="Close the live preview",
)
async def close_live(
    session_id: str,
    current_user: User = Depends(require_roles(["admin"])),
) -> CameraLiveAckResponse:
    closed = await camera_preview_service.close_live(
        reason="closed by operator", session_id=session_id
    )
    return CameraLiveAckResponse(
        success=closed,
        message=(
            _("Live preview closed.")
            if closed
            else _("That session was already closed.")
        ),
    )


__all__ = ["cameras_router"]
