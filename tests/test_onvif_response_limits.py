import asyncio
import gzip

import aiohttp
import pytest

from api.network.cameras import onvif_client as onvif


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["length", "chunked", "gzip", "error"])
async def test_oversized_camera_reply_is_rejected(monkeypatch, mode):
    monkeypatch.setattr(onvif, "_MAX_SOAP_RESPONSE_BYTES", 1024)
    payload = b"<Envelope>" + b"x" * 4096 + b"</Envelope>"
    if mode == "gzip":
        payload = gzip.compress(payload)

    async def respond(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            status = b"500 Internal Server Error" if mode == "error" else b"200 OK"
            headers = b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n"
            if mode == "chunked":
                writer.write(headers + b"Transfer-Encoding: chunked\r\n\r\n")
                for offset in range(0, len(payload), 256):
                    chunk = payload[offset : offset + 256]
                    writer.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                writer.write(b"0\r\n\r\n")
            else:
                if mode == "gzip":
                    headers += b"Content-Encoding: gzip\r\n"
                writer.write(
                    headers
                    + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                    + payload
                )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = onvif.OnvifClient(
        base_url=f"http://127.0.0.1:{port}/onvif/device_service",
        credential=None,
        timeout_sec=3,
    )
    async with server, aiohttp.ClientSession() as session:
        with pytest.raises(onvif.OnvifError, match="size limit"):
            await client.get_device_information(session)


@pytest.mark.asyncio
async def test_reply_exactly_at_limit_is_accepted(monkeypatch):
    payload = b"<Envelope><Manufacturer>Camera</Manufacturer></Envelope>"
    monkeypatch.setattr(onvif, "_MAX_SOAP_RESPONSE_BYTES", len(payload))

    async def respond(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                + f"Content-Length: {len(payload)}\r\n\r\n".encode()
                + payload
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = onvif.OnvifClient(
        base_url=f"http://127.0.0.1:{port}", credential=None, timeout_sec=3
    )
    async with server, aiohttp.ClientSession() as session:
        assert (await client.get_device_information(session))[
            "manufacturer"
        ] == "Camera"
