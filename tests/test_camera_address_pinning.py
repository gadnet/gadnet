from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import aiohttp
import pytest

from api.network.cameras import capabilities, preview
from api.network.cameras.addressing import url_is_on_host
from api.network.cameras.credential_vault import CameraCredential
from api.network.cameras.discovery import merge_camera_evidence
from api.network.cameras.models import (
    CameraCapabilities,
    CameraProfile,
    DiscoveredCamera,
)

MAC = "aa:bb:cc:dd:ee:01"


@pytest.mark.parametrize(
    ("url", "ip", "expected"),
    [
        ("http://192.0.2.50:8080/onvif", "192.0.2.50", True),
        ("http://[2001:db8::1]/x", "2001:db8:0::1", True),
        ("http://127.0.0.1/", "192.0.2.50", False),
        ("http://192.0.2.50@127.0.0.1/", "192.0.2.50", False),
        ("http://camera.local/", "192.0.2.50", False),
        ("file://192.0.2.50/etc/passwd", "192.0.2.50", False),
        ("http://[bad", "192.0.2.50", False),
        (None, "192.0.2.50", False),
        ("http://192.0.2.50/", None, False),
    ],
)
def test_url_is_on_host(url, ip, expected):
    assert url_is_on_host(url, ip) is expected


@pytest.mark.parametrize(
    ("xaddrs", "saved"),
    [
        (["http://127.0.0.1/onvif"], None),
        (["http://127.0.0.1/onvif", "http://192.0.2.50/o"], "http://192.0.2.50/o"),
    ],
)
def test_discovery_keeps_only_the_senders_own_address(xaddrs, saved):
    match = SimpleNamespace(
        source_ip="192.0.2.50",
        is_video_transmitter=True,
        xaddrs=xaddrs,
        name="",
        hardware="",
    )
    cams = merge_camera_evidence(
        assignments=[
            SimpleNamespace(device_mac=MAC, current_ip="192.0.2.50", device_name="")
        ],
        ws_matches=[match],
    )
    assert cams[0].onvif_service_url == saved


async def _server(reply: bytes):
    seen: list[bytes] = []

    async def respond(reader, writer):
        seen.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(reply)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1], seen


async def test_redirects_are_not_followed():
    victim, victim_port, victim_seen = await _server(b"HTTP/1.1 200 OK\r\n\r\n")
    camera, port, _seen = await _server(
        f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{victim_port}/\r\n"
        "Content-Length: 0\r\nConnection: close\r\n\r\n".encode()
    )
    async with victim, camera, aiohttp.ClientSession() as session:
        status, _type, _body = await capabilities.http_get_authenticated(
            session,
            f"http://127.0.0.1:{port}/snap",
            credential=CameraCredential(username="admin", password="pw"),
            timeout=aiohttp.ClientTimeout(total=5),
        )
    assert status == 302
    assert victim_seen == []


async def test_oversized_snapshot_is_refused(monkeypatch):
    monkeypatch.setattr(capabilities, "MAX_FRAME_BYTES", 1024)
    server, port, _seen = await _server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
        + b"x" * 4096
    )
    async with server, aiohttp.ClientSession() as session:
        with pytest.raises(aiohttp.ClientPayloadError):
            await capabilities.http_get_authenticated(
                session,
                f"http://127.0.0.1:{port}/snap",
                credential=None,
                timeout=aiohttp.ClientTimeout(total=5),
            )


async def test_probe_ignores_a_snapshot_address_of_another_host(monkeypatch):
    client = SimpleNamespace(
        get_device_information=AsyncMock(
            return_value=dict.fromkeys(
                ("manufacturer", "model", "firmware", "serial"), ""
            )
        ),
        get_profiles=AsyncMock(return_value=([CameraProfile(token="t")], True)),
        get_supported_encodings=AsyncMock(return_value=[]),
        get_snapshot_uri=AsyncMock(return_value="http://127.0.0.1/victim"),
        get_stream_uri=AsyncMock(return_value="rtsp://192.0.2.50/"),
    )
    verify = AsyncMock(return_value=True)
    monkeypatch.setattr(capabilities, "OnvifClient", lambda **_kw: client)
    monkeypatch.setattr(capabilities, "_verify_snapshot", verify)
    monkeypatch.setattr(
        capabilities, "_probe_mjpeg", AsyncMock(return_value=(None, ""))
    )
    caps = await capabilities.probe_camera(
        base_url="http://192.0.2.50/onvif", credential=None
    )
    assert caps.snapshot_uri is None and caps.snapshot_verified is False
    verify.assert_not_awaited()


async def test_preview_does_not_use_an_address_saved_for_another_host(monkeypatch):
    record = (
        DiscoveredCamera(mac=MAC, ip="192.0.2.50"),
        CameraCapabilities(
            snapshot_uri="http://127.0.0.1/victim",
            snapshot_verified=True,
            mjpeg="active",
            mjpeg_uri="http://127.0.0.1/victim",
        ),
    )
    credential = AsyncMock()
    monkeypatch.setattr(preview.store, "load", AsyncMock(return_value=record))
    monkeypatch.setattr(preview, "get_credential", credential)
    service = preview.CameraPreviewService()
    assert await service._fetch_frame(MAC) is False
    for transport in ("mjpeg", "snapshot_burst"):
        live = preview.LiveSession("test", MAC, transport, "admin")
        assert await service.stream(live) is None
    credential.assert_not_awaited()
