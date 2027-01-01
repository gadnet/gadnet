from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.infrastructure.middleware.csrf.exempt import (
    EXCLUDED_PREFIXES,
    ORIGIN_ONLY_PREFIXES,
    is_csrf_exempt,
    matches_path_prefix,
)
from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware
from api.startup.middleware_config import _configure_cors


@pytest.mark.parametrize("prefix", EXCLUDED_PREFIXES)
def test_csrf_prefixes_do_not_exempt_siblings(prefix):
    base = prefix.rstrip("/")
    middleware = CSRFProtectionMiddleware(FastAPI())
    for path in (base, base + "/child"):
        assert middleware._should_exclude_path(path)
        assert is_csrf_exempt(path, "POST")
    for path in (base + "-admin", base + "s"):
        assert not middleware._should_exclude_path(path)
        assert is_csrf_exempt(path, "POST") == matches_path_prefix(
            path, ORIGIN_ONLY_PREFIXES
        )


@pytest.mark.parametrize(
    ("path", "origin", "expected"),
    [
        ("/browser/token", None, 200),
        ("/browser/token-admin", None, 403),
        ("/admin/api/generate-setup-qr", "https://admin.example", 200),
        ("/admin/api/generate-setup-qr-initial", "https://admin.example", 200),
        ("/admin/api/generate-setup-qr-admin", "https://admin.example", 403),
        ("/admin/api/generate-setup-qr", "https://attacker.example", 403),
    ],
)
def test_csrf_enforces_token_or_origin_for_the_correct_route(
    monkeypatch, path, origin, expected
):
    monkeypatch.setattr(
        CSRFProtectionMiddleware,
        "_load_allowed_origins",
        lambda self: {"https://admin.example"},
    )
    app = FastAPI()

    @app.post(path)
    async def endpoint():
        return {"ok": True}

    app.add_middleware(CSRFProtectionMiddleware)
    headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin"} if origin else {}
    assert TestClient(app).post(path, headers=headers).status_code == expected


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_cors_accepts_security_headers_for_allowed_origins(monkeypatch, method):
    from api.startup import middleware_config

    monkeypatch.setattr(
        middleware_config,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(CORS_ORIGINS=["https://admin.example"])
        ),
    )
    app = FastAPI()
    _configure_cors(app)
    client = TestClient(app)
    headers = {
        "Origin": "https://admin.example",
        "Access-Control-Request-Method": method,
        "Access-Control-Request-Headers": (
            "authorization,content-type,x-csrf-token,"
            "x-request-nonce,x-request-timestamp"
        ),
    }
    response = client.options("/admin/api/devices", headers=headers)
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == headers["Origin"]
    headers["Origin"] = "https://attacker.example"
    response = client.options("/admin/api/devices", headers=headers)
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_origin_gate_fails_closed_without_allowed_origins(monkeypatch):
    from starlette.requests import Request

    middleware = CSRFProtectionMiddleware(FastAPI())
    monkeypatch.setattr(middleware, "_load_allowed_origins", lambda: set())
    request = Request(
        {
            "type": "http",
            "headers": [
                (b"origin", b"https://attacker.example"),
                (b"sec-fetch-site", b"same-site"),
            ],
        }
    )
    assert not middleware._validate_origin_only(request)


@pytest.mark.parametrize("reachable", [True, False])
def test_readiness_obeys_database_result(monkeypatch, reachable):
    from api.core import database
    from api.monitoring.health_check import health_router

    monkeypatch.setattr(
        database, "db", SimpleNamespace(ping=AsyncMock(return_value=reachable))
    )
    app = FastAPI()
    app.include_router(health_router)
    response = TestClient(app).get("/readyz")
    assert response.status_code == (200 if reachable else 503)
    assert response.json()["status"] == ("ready" if reachable else "not_ready")
