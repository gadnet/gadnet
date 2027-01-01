from __future__ import annotations

import asyncio

import pytest
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from api.infrastructure.middleware.http_conformance import HttpConformanceMiddleware


def _app() -> FastAPI:
    app = FastAPI()

    @app.get("/thing")
    async def thing():
        return {"value": "x" * 50}

    @app.post("/write")
    async def write():
        return {"ok": True}

    app.add_middleware(HttpConformanceMiddleware)
    return app


def test_head_mirrors_get_without_a_body():
    client = TestClient(_app())
    get = client.get("/thing")
    head = client.head("/thing")
    assert head.status_code == 200
    assert head.content == b""
    assert head.headers["content-length"] == get.headers["content-length"]
    assert head.headers["content-type"] == get.headers["content-type"]


def test_head_on_post_only_route_is_405_like_get():
    client = TestClient(_app())
    assert client.head("/write").status_code == 405
    assert client.head("/missing").status_code == 404


async def _raw(app, method: str, headers: list[tuple[bytes, bytes]]):
    sent: list[dict] = []
    calls = {"n": 0}

    async def receive():
        calls["n"] += 1
        if calls["n"] == 1:
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.Event().wait()

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "https",
        "path": "/thing",
        "raw_path": b"/thing",
        "query_string": b"",
        "root_path": "",
        "headers": headers,
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 443),
    }
    await app(scope, receive, send)
    return scope, sent


@pytest.mark.asyncio
async def test_duplicate_host_lines_are_400():
    _scope, sent = await _raw(
        _app(), "GET", [(b"host", b"admin.gadnet.lan"), (b"host", b"evil.example")]
    )
    assert sent[0]["status"] == 400


@pytest.mark.asyncio
async def test_single_host_passes_and_server_scope_keeps_head():
    scope, sent = await _raw(_app(), "HEAD", [(b"host", b"admin.gadnet.lan")])
    assert sent[0]["status"] == 200
    assert scope["method"] == "HEAD"
    assert all(m.get("body", b"") == b"" for m in sent[1:])


@pytest.mark.asyncio
async def test_head_on_an_endless_stream_ends_after_the_headers():
    app = FastAPI()

    @app.get("/thing")
    async def endless():
        async def gen():
            while True:
                yield b"frame"
                await asyncio.sleep(0)

        return StreamingResponse(gen(), media_type="multipart/x-mixed-replace")

    app.add_middleware(HttpConformanceMiddleware)
    _scope, sent = await asyncio.wait_for(
        _raw(app, "HEAD", [(b"host", b"admin.gadnet.lan")]), timeout=5
    )
    assert sent[0]["status"] == 200
    assert sent[-1] == {"type": "http.response.body", "body": b"", "more_body": False}
