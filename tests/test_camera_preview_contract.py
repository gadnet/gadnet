import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.cameras import preview
from api.network.cameras.models import CameraCapabilities


@pytest.mark.asyncio
async def test_mjpeg_reframes_vendor_boundary_and_closes_ended_session(monkeypatch):
    jpeg = b"\xff\xd8actual-camera-frame\xff\xd9"
    body = (
        b"--vendor-boundary\r\nContent-Type: image/jpeg\r\nContent-Length: "
        + str(len(jpeg)).encode()
        + b"\r\n\r\n"
        + jpeg
        + b"\r\n--vendor-boundary--\r\n"
    )

    async def respond(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: multipart/x-mixed-replace; boundary=vendor-boundary\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    address = server.sockets[0].getsockname()
    monkeypatch.setattr(preview, "get_credential", AsyncMock(return_value=None))
    monkeypatch.setattr(preview.audit_logger, "log_event", AsyncMock())
    monkeypatch.setattr(
        preview,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(
                CAMERA_PROBE_TIMEOUT_SEC=2, CAMERA_LIVE_IDLE_TIMEOUT_SEC=5
            )
        ),
    )
    service = preview.CameraPreviewService()
    live = preview.LiveSession("test", "aa:bb:cc:dd:ee:ff", "mjpeg", "admin")
    service._live = live
    caps = CameraCapabilities(
        mjpeg="active", mjpeg_uri=f"http://127.0.0.1:{address[1]}/stream"
    )
    try:
        frames = [part async for part in service._stream_mjpeg(live, caps)]
        assert len(frames) == 1
        assert frames[0].startswith(b"--gadnetframe\r\n")
        assert jpeg in frames[0]
        assert service.frame(live.mac).data == jpeg
        assert live.closed
        assert service.live_session() is None
    finally:
        server.close()
        await server.wait_closed()
