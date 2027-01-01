from __future__ import annotations

from datetime import UTC, datetime
from typing import NamedTuple

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .models import (
    CameraCapabilities,
    CameraProfile,
    DiscoveredCamera,
    GridSource,
    LiveTransport,
    resolve_transports,
)

_logger = get_module_logger(__name__)

CAMERA_RECORD_PREFIX = "camera:record:"
CAMERA_INDEX_KEY = "camera:index"

_RECORD_TTL_SEC = 14 * 24 * 3600


class SavedCameraProbe(NamedTuple):
    ip: str
    probed_at: datetime
    grid_source: GridSource
    live_transport: LiveTransport


def _key(mac: str) -> str:
    return f"{CAMERA_RECORD_PREFIX}{mac.lower()}"


def _caps_from_dict(raw: dict) -> CameraCapabilities:
    profiles = [
        CameraProfile(
            token=str(p.get("token", "")),
            name=str(p.get("name", "")),
            encoding=p.get("encoding", "unknown"),
            width=p.get("width"),
            height=p.get("height"),
            fps=p.get("fps"),
            bitrate_kbps=p.get("bitrate_kbps"),
        )
        for p in raw.get("profiles", [])
    ]
    probed_at = datetime.now(UTC)
    if raw.get("probed_at"):
        try:
            probed_at = datetime.fromisoformat(str(raw["probed_at"]))
        except ValueError:
            pass

    return CameraCapabilities(
        manufacturer=str(raw.get("manufacturer", "")),
        model=str(raw.get("model", "")),
        firmware=str(raw.get("firmware", "")),
        serial=str(raw.get("serial", "")),
        profiles=profiles,
        substream_token=raw.get("substream_token"),
        snapshot_uri=raw.get("snapshot_uri"),
        snapshot_verified=bool(raw.get("snapshot_verified", False)),
        mjpeg=raw.get("mjpeg", "unknown"),
        mjpeg_uri=raw.get("mjpeg_uri"),
        encodings_supported=list(raw.get("encodings_supported", [])),
        media2=bool(raw.get("media2", False)),
        probe_error=raw.get("probe_error"),
        probed_at=probed_at,
    )


async def save(
    camera: DiscoveredCamera, caps: CameraCapabilities | None = None
) -> bool:
    payload: dict = {"camera": camera.to_dict()}
    if caps is not None:
        stored_caps = caps.to_dict()
        stored_caps["snapshot_uri"] = caps.snapshot_uri
        stored_caps["mjpeg_uri"] = caps.mjpeg_uri
        payload["capabilities"] = stored_caps

    ok = await db.set(_key(camera.mac), payload, expire=_RECORD_TTL_SEC)
    if ok:
        await db.sadd(CAMERA_INDEX_KEY, camera.mac.lower())
    return bool(ok)


async def load(mac: str) -> tuple[DiscoveredCamera | None, CameraCapabilities | None]:
    raw = await db.get(_key(mac))
    if not isinstance(raw, dict):
        return (None, None)

    cam_raw = raw.get("camera") or {}
    camera = DiscoveredCamera(
        mac=str(cam_raw.get("mac", mac)),
        ip=cam_raw.get("ip"),
        name=str(cam_raw.get("name", "")),
        vendor=str(cam_raw.get("vendor", "")),
        model=str(cam_raw.get("model", "")),
        onvif_service_url=cam_raw.get("onvif_service_url"),
        evidence=list(cam_raw.get("evidence", [])),
        open_ports=list(cam_raw.get("open_ports", [])),
        confidence=float(cam_raw.get("confidence", 0.0) or 0.0),
    )

    caps_raw = raw.get("capabilities")
    caps = _caps_from_dict(caps_raw) if isinstance(caps_raw, dict) else None
    return (camera, caps)


async def read_saved_probe(mac: str) -> SavedCameraProbe | None:
    (raw,) = await db.mget_primary([_key(mac)])
    if not isinstance(raw, dict):
        return None
    camera, capabilities = raw.get("camera"), raw.get("capabilities")
    if not isinstance(camera, dict) or not isinstance(capabilities, dict):
        return None
    if type(capabilities.get("snapshot_verified", False)) is not bool:
        return None
    if str(camera.get("mac", "")).lower() != mac.lower():
        return None
    address, recorded_at = camera.get("ip"), capabilities.get("probed_at")
    if not isinstance(address, str) or not address or not isinstance(recorded_at, str):
        return None
    try:
        stamp = datetime.fromisoformat(recorded_at)
        if stamp.tzinfo is None or stamp > datetime.now(UTC):
            return None
        stamp = stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    grid, live = resolve_transports(_caps_from_dict(capabilities))
    return SavedCameraProbe(address, stamp, grid, live)


async def load_many(
    macs: list[str],
) -> dict[str, tuple[DiscoveredCamera | None, CameraCapabilities | None]]:
    if not macs:
        return {}
    keys = [_key(m) for m in macs]
    values = await db.mget(keys)

    out: dict[str, tuple[DiscoveredCamera | None, CameraCapabilities | None]] = {}
    for mac, raw in zip(macs, values, strict=False):
        if not isinstance(raw, dict):
            out[mac] = (None, None)
            continue
        cam_raw = raw.get("camera") or {}
        camera = DiscoveredCamera(
            mac=str(cam_raw.get("mac", mac)),
            ip=cam_raw.get("ip"),
            name=str(cam_raw.get("name", "")),
            vendor=str(cam_raw.get("vendor", "")),
            model=str(cam_raw.get("model", "")),
            onvif_service_url=cam_raw.get("onvif_service_url"),
            evidence=list(cam_raw.get("evidence", [])),
            open_ports=list(cam_raw.get("open_ports", [])),
            confidence=float(cam_raw.get("confidence", 0.0) or 0.0),
        )
        caps_raw = raw.get("capabilities")
        caps = _caps_from_dict(caps_raw) if isinstance(caps_raw, dict) else None
        out[mac] = (camera, caps)
    return out


async def forget(mac: str) -> bool:
    await db.srem(CAMERA_INDEX_KEY, mac.lower())
    return bool(await db.delete(_key(mac)))


__all__ = [
    "CAMERA_INDEX_KEY",
    "CAMERA_RECORD_PREFIX",
    "forget",
    "load",
    "load_many",
    "save",
]
