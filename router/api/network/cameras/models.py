from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

CameraMode = Literal["disabled", "discover", "preview"]

VideoEncoding = Literal["H264", "H265", "JPEG", "MPEG4", "unknown"]

MjpegStatus = Literal["active", "supported_not_enabled", "absent", "unknown"]

GridSource = Literal["snapshot", "mjpeg", "none"]

LiveTransport = Literal["mjpeg", "snapshot_burst", "none"]

CAMERA_SERVICE_TYPES: tuple[str, ...] = (
    "_rtsp._tcp",
    "_onvif._tcp",
    "_axis-video._tcp",
)

EvidenceSource = Literal[
    "dhcp_fingerprint", "device_identity", "oui", "nmap_port", "mdns", "ws_discovery"
]


@dataclass(slots=True)
class CameraProfile:

    token: str
    name: str = ""
    encoding: VideoEncoding = "unknown"
    width: int | None = None
    height: int | None = None
    fps: int | None = None
    bitrate_kbps: int | None = None
    stream_uri: str | None = None
    snapshot_uri: str | None = None

    @property
    def pixels(self) -> int:
        if self.width and self.height:
            return int(self.width) * int(self.height)
        return 0


@dataclass(slots=True)
class CameraCapabilities:

    manufacturer: str = ""
    model: str = ""
    firmware: str = ""
    serial: str = ""
    profiles: list[CameraProfile] = field(default_factory=list)
    substream_token: str | None = None
    snapshot_uri: str | None = None
    snapshot_verified: bool = False
    mjpeg: MjpegStatus = "unknown"
    mjpeg_uri: str | None = None
    encodings_supported: list[VideoEncoding] = field(default_factory=list)
    media2: bool = False
    probe_error: str | None = None
    probed_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def substream(self) -> CameraProfile | None:
        for p in self.profiles:
            if p.token == self.substream_token:
                return p
        return None

    def to_dict(self) -> dict[str, object]:
        grid_source, live_transport = resolve_transports(self)
        return {
            "manufacturer": self.manufacturer,
            "model": self.model,
            "firmware": self.firmware,
            "serial": self.serial,
            "media2": self.media2,
            "profiles": [
                {
                    "token": p.token,
                    "name": p.name,
                    "encoding": p.encoding,
                    "width": p.width,
                    "height": p.height,
                    "fps": p.fps,
                    "bitrate_kbps": p.bitrate_kbps,
                }
                for p in self.profiles
            ],
            "substream_token": self.substream_token,
            "snapshot_verified": self.snapshot_verified,
            "mjpeg": self.mjpeg,
            "encodings_supported": list(self.encodings_supported),
            "grid_source": grid_source,
            "live_transport": live_transport,
            "probe_error": self.probe_error,
            "probed_at": self.probed_at.isoformat(),
        }


@dataclass(slots=True)
class DiscoveredCamera:

    mac: str
    ip: str | None = None
    name: str = ""
    vendor: str = ""
    model: str = ""
    onvif_service_url: str | None = None
    evidence: list[EvidenceSource] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    confidence: float = 0.0
    seen_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def add_evidence(self, source: EvidenceSource) -> None:
        if source not in self.evidence:
            self.evidence.append(source)

    def to_dict(self) -> dict[str, object]:
        return {
            "mac": self.mac,
            "ip": self.ip,
            "name": self.name,
            "vendor": self.vendor,
            "model": self.model,
            "onvif_service_url": self.onvif_service_url,
            "evidence": list(self.evidence),
            "open_ports": list(self.open_ports),
            "confidence": round(self.confidence, 2),
            "seen_at": self.seen_at.isoformat(),
        }


def resolve_transports(caps: CameraCapabilities) -> tuple[GridSource, LiveTransport]:
    if caps.mjpeg == "active" and caps.mjpeg_uri:
        grid: GridSource = (
            "snapshot" if caps.snapshot_verified and caps.snapshot_uri else "none"
        )
        return (grid, "mjpeg")
    if caps.snapshot_verified and caps.snapshot_uri:
        return ("snapshot", "snapshot_burst")
    return ("none", "none")


__all__ = [
    "CAMERA_SERVICE_TYPES",
    "CameraCapabilities",
    "CameraMode",
    "CameraProfile",
    "DiscoveredCamera",
    "EvidenceSource",
    "GridSource",
    "LiveTransport",
    "MjpegStatus",
    "VideoEncoding",
    "resolve_transports",
]
