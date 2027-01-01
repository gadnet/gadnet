from __future__ import annotations

import asyncio

import aiohttp
import pytest

from api.network.cameras.capabilities import (
    authorization_for_challenge,
    http_get_authenticated,
)
from api.network.cameras.credential_vault import CameraCredential


def _cred() -> CameraCredential:
    return CameraCredential(username="admin", password="s3cret")


async def _camera(challenges: list[str] | None):
    seen: list[str | None] = []

    async def respond(reader, writer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        auth = None
        for line in head.split("\r\n")[1:]:
            if line.lower().startswith("authorization:"):
                auth = line.split(":", 1)[1].strip()
        seen.append(auth)
        if challenges and auth is None:
            lines = "".join(f"WWW-Authenticate: {c}\r\n" for c in challenges)
            writer.write(
                b"HTTP/1.1 401 Unauthorized\r\n"
                + lines.encode()
                + b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        else:
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\n"
                b"Content-Length: 4\r\nConnection: close\r\n\r\n\xff\xd8\xff\xd9"
            )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(respond, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, f"http://127.0.0.1:{port}/snap.jpg?ch=1", seen


async def _get(url: str, cred: CameraCredential | None):
    async with aiohttp.ClientSession() as session:
        return await http_get_authenticated(
            session, url, credential=cred, timeout=aiohttp.ClientTimeout(total=5)
        )


@pytest.mark.asyncio
async def test_open_camera_never_sees_credentials():
    server, url, seen = await _camera(None)
    try:
        status, _ctype, body = await _get(url, _cred())
    finally:
        server.close()
        await server.wait_closed()
    assert status == 200 and body == b"\xff\xd8\xff\xd9"
    assert seen == [None]


@pytest.mark.asyncio
async def test_digest_camera_gets_digest_not_basic():
    server, url, seen = await _camera(
        ['Digest realm="cam", nonce="abc", qop="auth"', 'Basic realm="cam"']
    )
    try:
        status, _ctype, _body = await _get(url, _cred())
    finally:
        server.close()
        await server.wait_closed()
    assert status == 200
    assert seen[0] is None
    assert seen[1] is not None and seen[1].startswith("Digest ")
    assert 'uri="/snap.jpg?ch=1"' in seen[1]
    assert not any(s and s.startswith("Basic") for s in seen)


@pytest.mark.asyncio
async def test_basic_only_camera_still_works_after_challenge():
    server, url, seen = await _camera(['Basic realm="cam"'])
    try:
        status, _ctype, _body = await _get(url, _cred())
    finally:
        server.close()
        await server.wait_closed()
    assert status == 200
    assert seen[0] is None
    assert seen[1] == aiohttp.BasicAuth("admin", "s3cret").encode()


def test_challenge_answer_rules():
    url = "http://10.0.0.5/x"
    assert (
        authorization_for_challenge(['Basic realm="a"'], credential=None, url=url)
        is None
    )
    assert (
        authorization_for_challenge(['Bearer realm="a"'], credential=_cred(), url=url)
        is None
    )
    assert (
        authorization_for_challenge(
            ['Digest realm="a"', 'Basic realm="a"'], credential=_cred(), url=url
        )
        is None
    )
    combined = authorization_for_challenge(
        ['Negotiate, Basic realm="a"'], credential=_cred(), url=url
    )
    assert combined is not None and combined.startswith("Basic ")
