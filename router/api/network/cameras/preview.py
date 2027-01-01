from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import aiohttp

from ...core.config import get_config
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from . import store
from .addressing import url_is_on_host
from .capabilities import (
    MAX_FRAME_BYTES,
    authorization_for_challenge,
    http_get_authenticated,
)
from .credential_vault import get as get_credential
from .models import CameraCapabilities, LiveTransport, resolve_transports

_logger = get_module_logger(__name__)

_BOUNDARY = "gadnetframe"
BURST_CONTENT_TYPE = f"multipart/x-mixed-replace; boundary={_BOUNDARY}"

_MAX_BACKOFF_SEC = 60.0


def _redact(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparseable>"
    if "@" in parts.netloc:
        host = parts.netloc.rsplit("@", 1)[1]
        parts = parts._replace(netloc=host)
    return urlunsplit(parts)


async def _read_frame(part: aiohttp.BodyPartReader) -> bytes:
    frame = bytearray()
    while not part.at_eof():
        frame.extend(await part.read_chunk())
        if len(frame) > MAX_FRAME_BYTES:
            raise aiohttp.ClientPayloadError("camera frame too large")
    return bytes(frame)


@dataclass(slots=True)
class Frame:

    data: bytes
    fetched_at: float
    etag: str

    def age_sec(self) -> float:
        return max(0.0, time.monotonic() - self.fetched_at)


@dataclass(slots=True)
class LiveSession:

    session_id: str
    mac: str
    transport: LiveTransport
    actor: str
    opened_at: float = field(default_factory=time.monotonic)
    last_keepalive: float = field(default_factory=time.monotonic)
    response: aiohttp.ClientResponse | None = None
    closed: bool = False

    def idle_sec(self) -> float:
        return max(0.0, time.monotonic() - self.last_keepalive)


class CameraPreviewService:

    def __init__(self) -> None:
        self._frames: dict[str, Frame] = {}
        self._pollers: dict[str, asyncio.Task] = {}
        self._last_viewer: float = 0.0
        self._live: LiveSession | None = None
        self._live_lock = asyncio.Lock()
        self._watchdog: asyncio.Task | None = None

    def note_viewer(self) -> None:
        self._last_viewer = time.monotonic()

    def _viewer_ttl(self) -> float:
        interval = int(get_config().network.CAMERA_SNAPSHOT_INTERVAL_SEC)
        return max(15.0, interval * 4.0)

    def viewer_present(self) -> bool:
        return (time.monotonic() - self._last_viewer) < self._viewer_ttl()

    async def ensure_pollers(self, macs: list[str]) -> None:
        wanted = {m.lower() for m in macs}

        for mac in list(self._pollers):
            if mac not in wanted or self._pollers[mac].done():
                task = self._pollers.pop(mac)
                if not task.done():
                    task.cancel()

        for mac in wanted:
            if mac not in self._pollers:
                self._pollers[mac] = asyncio.create_task(
                    self._poll_camera(mac), name=f"camera-snapshot-{mac}"
                )

    async def _poll_camera(self, mac: str) -> None:
        backoff = 0.0
        try:
            while True:
                if not self.viewer_present():
                    _logger.debug(f"camera {mac}: no viewer, poller stopping")
                    return

                interval = float(get_config().network.CAMERA_SNAPSHOT_INTERVAL_SEC)
                ok = await self._fetch_frame(mac)
                if ok:
                    backoff = 0.0
                    await asyncio.sleep(interval)
                else:
                    backoff = min(
                        _MAX_BACKOFF_SEC, backoff * 2 if backoff else interval
                    )
                    await asyncio.sleep(backoff)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"camera {mac}: poller stopped on {exc!r}")
        finally:
            self._pollers.pop(mac, None)

    async def _fetch_frame(self, mac: str) -> bool:
        camera, caps = await store.load(mac)
        if caps is None or not caps.snapshot_uri or not caps.snapshot_verified:
            return False
        if camera is None or not url_is_on_host(caps.snapshot_uri, camera.ip):
            return False

        credential = await get_credential(mac)
        timeout = aiohttp.ClientTimeout(
            total=int(get_config().network.CAMERA_PROBE_TIMEOUT_SEC)
        )
        try:
            connector = aiohttp.TCPConnector(limit=1, force_close=True)
            async with aiohttp.ClientSession(connector=connector) as session:
                status, _ctype, body = await http_get_authenticated(
                    session,
                    caps.snapshot_uri,
                    credential=credential,
                    timeout=timeout,
                )
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            _logger.debug(
                f"camera {mac}: snapshot fetch failed from "
                f"{_redact(caps.snapshot_uri)}: {exc!r}"
            )
            return False

        if status != 200 or not body.startswith(b"\xff\xd8"):
            return False

        self._frames[mac] = Frame(
            data=body,
            fetched_at=time.monotonic(),
            etag=secrets.token_hex(8),
        )
        return True

    def frame(self, mac: str) -> Frame | None:
        return self._frames.get(mac.lower())

    def frame_ages(self) -> dict[str, float]:
        return {mac: f.age_sec() for mac, f in self._frames.items()}

    def live_session(self) -> LiveSession | None:
        return self._live

    async def open_live(
        self, mac: str, *, actor: str
    ) -> tuple[LiveSession | None, str]:
        mac = mac.lower()
        _camera, caps = await store.load(mac)
        if caps is None:
            return (None, "camera has not been probed yet")

        _grid, transport = resolve_transports(caps)
        if transport == "none":
            return (
                None,
                "camera offers neither an MJPEG stream nor a working snapshot",
            )

        async with self._live_lock:
            if self._live is not None and not self._live.closed:
                await self._close_locked(reason=f"superseded by {mac}")

            session = LiveSession(
                session_id=secrets.token_urlsafe(16),
                mac=mac,
                transport=transport,
                actor=actor,
            )
            self._live = session

        await audit_logger.log_event(
            "cameras:preview_opened",
            details={
                "device_mac": mac,
                "transport": transport,
                "actor": actor,
                "session_id": session.session_id,
            },
            severity="INFO",
        )

        self._ensure_watchdog()
        return (session, "opened")

    def keepalive(self, session_id: str) -> bool:
        live = self._live
        if live is None or live.closed or live.session_id != session_id:
            return False
        live.last_keepalive = time.monotonic()
        return True

    async def close_live(self, *, reason: str, session_id: str | None = None) -> bool:
        async with self._live_lock:
            live = self._live
            if live is None or live.closed:
                return False
            if session_id is not None and live.session_id != session_id:
                return False
            await self._close_locked(reason=reason)
            return True

    async def _close_locked(self, *, reason: str) -> None:
        live = self._live
        if live is None:
            return
        live.closed = True
        if live.response is not None:
            try:
                live.response.close()
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"live response close: {exc!r}")
        self._live = None

        await audit_logger.log_event(
            "cameras:preview_closed",
            details={
                "device_mac": live.mac,
                "transport": live.transport,
                "actor": live.actor,
                "session_id": live.session_id,
                "duration_sec": round(time.monotonic() - live.opened_at, 1),
                "reason": reason,
            },
            severity="INFO",
        )

    def _ensure_watchdog(self) -> None:
        if self._watchdog is None or self._watchdog.done():
            self._watchdog = asyncio.create_task(
                self._watchdog_loop(), name="camera-live-watchdog"
            )

    async def _watchdog_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(2.0)
                live = self._live
                if live is None or live.closed:
                    return
                idle_limit = float(get_config().network.CAMERA_LIVE_IDLE_TIMEOUT_SEC)
                if live.idle_sec() > idle_limit:
                    await self.close_live(
                        reason=f"idle for {live.idle_sec():.0f}s",
                        session_id=live.session_id,
                    )
                    return
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"live watchdog stopped: {exc!r}")

    async def stream(
        self, session: LiveSession
    ) -> tuple[str, AsyncIterator[bytes]] | None:
        camera, caps = await store.load(session.mac)
        if camera is None or caps is None:
            return None

        if session.transport == "mjpeg" and url_is_on_host(caps.mjpeg_uri, camera.ip):
            return (BURST_CONTENT_TYPE, self._stream_mjpeg(session, caps))
        if session.transport == "snapshot_burst" and url_is_on_host(
            caps.snapshot_uri, camera.ip
        ):
            return (BURST_CONTENT_TYPE, self._stream_burst(session, caps))
        return None

    def _part(self, jpeg: bytes) -> bytes:
        return (
            (
                f"--{_BOUNDARY}\r\n"
                f"Content-Type: image/jpeg\r\n"
                f"Content-Length: {len(jpeg)}\r\n\r\n"
            ).encode()
            + jpeg
            + b"\r\n"
        )

    async def _stream_burst(
        self, session: LiveSession, caps: CameraCapabilities
    ) -> AsyncIterator[bytes]:
        if not caps.snapshot_uri:
            return
        credential = await get_credential(session.mac)
        fps = max(1, int(get_config().network.CAMERA_SNAPSHOT_BURST_FPS))
        delay = 1.0 / fps
        timeout = aiohttp.ClientTimeout(
            total=int(get_config().network.CAMERA_PROBE_TIMEOUT_SEC)
        )

        connector = aiohttp.TCPConnector(limit=2, force_close=False)
        async with aiohttp.ClientSession(connector=connector) as http:
            while self._live is session and not session.closed:
                started = time.monotonic()
                try:
                    status, _ctype, body = await http_get_authenticated(
                        http,
                        caps.snapshot_uri,
                        credential=credential,
                        timeout=timeout,
                    )
                except (aiohttp.ClientError, TimeoutError, OSError):
                    return
                if status != 200 or not body.startswith(b"\xff\xd8"):
                    return

                yield self._part(body)
                self._frames[session.mac] = Frame(
                    data=body, fetched_at=time.monotonic(), etag=secrets.token_hex(8)
                )

                elapsed = time.monotonic() - started
                await asyncio.sleep(max(0.0, delay - elapsed))

    async def _stream_mjpeg(
        self, session: LiveSession, caps: CameraCapabilities
    ) -> AsyncIterator[bytes]:
        if not caps.mjpeg_uri:
            return
        credential = await get_credential(session.mac)
        timeout = aiohttp.ClientTimeout(
            total=None,
            sock_connect=int(get_config().network.CAMERA_PROBE_TIMEOUT_SEC),
            sock_read=int(get_config().network.CAMERA_LIVE_IDLE_TIMEOUT_SEC),
        )

        connector = aiohttp.TCPConnector(limit=1, force_close=True)
        try:
            async with aiohttp.ClientSession(connector=connector) as http:
                resp = await http.get(
                    caps.mjpeg_uri, timeout=timeout, allow_redirects=False
                )
                if resp.status == 401:
                    answer = authorization_for_challenge(
                        list(resp.headers.getall("WWW-Authenticate", [])),
                        credential=credential,
                        url=caps.mjpeg_uri,
                    )
                    resp.release()
                    if answer is not None:
                        resp = await http.get(
                            caps.mjpeg_uri,
                            headers={"Authorization": answer},
                            timeout=timeout,
                            allow_redirects=False,
                        )
                async with resp:
                    if resp.status != 200:
                        _logger.debug(
                            f"camera {session.mac}: MJPEG endpoint returned "
                            f"{resp.status}"
                        )
                        return
                    session.response = resp
                    reader = aiohttp.MultipartReader.from_response(resp)
                    while not reader.at_eof():
                        if self._live is not session or session.closed:
                            return
                        part = await reader.next()
                        if part is None:
                            break
                        body = await _read_frame(part)
                        if not body.startswith(b"\xff\xd8"):
                            continue
                        self._frames[session.mac] = Frame(
                            data=body,
                            fetched_at=time.monotonic(),
                            etag=secrets.token_hex(8),
                        )
                        yield self._part(body)
        except (
            aiohttp.ClientError,
            TimeoutError,
            OSError,
            ValueError,
            AssertionError,
        ) as exc:
            _logger.debug(f"camera {session.mac}: MJPEG stream ended: {exc!r}")
        finally:
            session.response = None
            await self.close_live(
                reason="MJPEG stream ended", session_id=session.session_id
            )

    async def shutdown(self) -> None:
        for mac, task in list(self._pollers.items()):
            task.cancel()
            self._pollers.pop(mac, None)
        if self._watchdog is not None and not self._watchdog.done():
            self._watchdog.cancel()
            self._watchdog = None
        await self.close_live(reason="service shutdown")
        self._frames.clear()


camera_preview_service = CameraPreviewService()

__all__ = [
    "BURST_CONTENT_TYPE",
    "CameraPreviewService",
    "Frame",
    "LiveSession",
    "camera_preview_service",
]
