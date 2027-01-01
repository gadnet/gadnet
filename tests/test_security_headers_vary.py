from __future__ import annotations

from unittest.mock import MagicMock

import pytest


@pytest.fixture
def middleware():
    from api.infrastructure.middleware.security_headers import SecurityHeadersMiddleware

    return SecurityHeadersMiddleware()


def _call_add_headers(middleware, response, request=None):
    middleware._add_security_headers(response, nonce="n", request=request)


def test_vary_header_emitted(middleware):
    response = MagicMock()
    response.headers = {}
    request = MagicMock()
    request.url.scheme = "https"
    request.state = MagicMock(is_captive_portal=False)

    _call_add_headers(middleware, response, request)

    assert "Vary" in response.headers
    vary = response.headers["Vary"]
    assert "Accept" in vary
    assert "Accept-Encoding" in vary
    assert "Origin" in vary


def test_vary_merges_with_the_route_value():
    from fastapi import FastAPI, Request, Response
    from fastapi.testclient import TestClient

    from api.infrastructure.middleware.security_headers import (
        SecurityHeadersMiddleware,
        merge_vary,
    )

    app = FastAPI()
    mw = SecurityHeadersMiddleware()

    @app.middleware("http")
    async def _sec(request: Request, call_next):
        return await mw(request, call_next)

    @app.get("/x")
    async def x():
        return Response("x", headers={"Vary": "Cookie, Authorization, accept"})

    vary = (
        TestClient(app, base_url="https://admin.gadnet.lan").get("/x").headers["vary"]
    )
    assert vary == "Cookie, Authorization, accept, Accept-Encoding, Origin"
    assert merge_vary("*", ("Origin",)) == "*"
    assert merge_vary(None, ("Accept", "Origin")) == "Accept, Origin"


def test_api_json_defaults_to_no_store_but_route_policy_wins():
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, PlainTextResponse
    from fastapi.testclient import TestClient

    from api.infrastructure.middleware.security_headers import (
        SecurityHeadersMiddleware,
    )

    app = FastAPI()
    mw = SecurityHeadersMiddleware()

    @app.middleware("http")
    async def _sec(request: Request, call_next):
        return await mw(request, call_next)

    @app.get("/api/v1/thing")
    async def thing():
        return {"secret": 1}

    @app.get("/api/v1/cached")
    async def cached():
        return JSONResponse({"a": 1}, headers={"Cache-Control": "private, max-age=30"})

    @app.get("/static/app.json")
    async def static_json():
        return {"asset": True}

    @app.get("/page")
    async def page():
        return PlainTextResponse("p")

    c = TestClient(app, base_url="https://admin.gadnet.lan")
    assert c.get("/api/v1/thing").headers["cache-control"] == "no-store"
    assert c.get("/api/v1/cached").headers["cache-control"] == "private, max-age=30"
    assert "cache-control" not in c.get("/static/app.json").headers
    assert "cache-control" not in c.get("/page").headers
