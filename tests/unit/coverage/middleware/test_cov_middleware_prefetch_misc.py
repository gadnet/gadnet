from __future__ import annotations

import pytest
from _cov_middleware_helpers import FakeDb
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from api.infrastructure.middleware import correlation as corr
from api.infrastructure.middleware import integrity_prefetch as ip
from api.infrastructure.middleware.csrf.exempt import is_csrf_exempt
from api.infrastructure.middleware.rate_limiting.types import parse_rate_limit

NONCE = "abcdef0123456789abcd"


class _PartlyBrokenDb(FakeDb):
    async def get(self, key, default=None):
        if key.startswith("request_nonce:"):
            raise ConnectionError("down")
        return await super().get(key, default)


def _prefetch_client(db, monkeypatch):
    monkeypatch.setattr("api.core.database.db", db)
    app = FastAPI()

    @app.api_route("/{p:path}", methods=["GET", "POST"])
    async def echo(p: str, request: Request):
        return {"prefetch": getattr(request.state, "integrity_prefetch", None)}

    app.add_middleware(ip.IntegrityPrefetchMiddleware)
    return TestClient(app)


def test_prefetch_collects_csrf_and_nonce(monkeypatch):
    db = FakeDb()
    db.store["csrf_token:tok"] = {"created_at": 1}
    client = _prefetch_client(db, monkeypatch)
    resp = client.post(
        "/admin/api/x", headers={"X-CSRFToken": "tok", "X-Request-Nonce": NONCE}
    )
    assert resp.json()["prefetch"] == {
        "csrf_token:tok": {"created_at": 1},
        f"request_nonce:{NONCE}": None,
    }


def test_prefetch_skips_failed_key_and_bad_nonce(monkeypatch):
    db = _PartlyBrokenDb()
    db.store["csrf_token:tok"] = "v"
    client = _prefetch_client(db, monkeypatch)
    resp = client.post(
        "/admin/api/x", headers={"Csrf-Token": "tok", "X-Request-Nonce": NONCE}
    )
    assert resp.json()["prefetch"] == {"csrf_token:tok": "v"}
    resp = client.post("/admin/api/x", headers={"X-Request-Nonce": "short"})
    assert resp.json()["prefetch"] == {}
    resp = client.post("/admin/api/x", headers={"X-Request-Nonce": "z" * 20})
    assert resp.json()["prefetch"] == {}


def test_prefetch_exempt_and_get_paths(monkeypatch):
    client = _prefetch_client(FakeDb(), monkeypatch)
    assert client.post("/health", headers={"X-CSRF-Token": "t"}).json() == {
        "prefetch": {}
    }
    assert client.get("/admin/api/x").json() == {"prefetch": {}}


def test_prefetch_error_proceeds_empty(monkeypatch):
    def _boom():
        raise RuntimeError("cannot build")

    monkeypatch.setattr(ip, "_build_exempt_paths", _boom)
    client = _prefetch_client(FakeDb(), monkeypatch)
    resp = client.post("/admin/api/x", headers={"X-CSRF-Token": "t"})
    assert resp.status_code == 200
    assert resp.json() == {"prefetch": {}}


def _corr_client():
    app = FastAPI()

    @app.get("/x")
    async def x(request: Request):
        return {"id": corr.get_correlation_id(request)}

    app.add_middleware(corr.CorrelationIdMiddleware)
    return TestClient(app)


def test_valid_inbound_correlation_id_is_kept():
    resp = _corr_client().get("/x", headers={"X-Correlation-ID": "ABCDEF-0123"})
    assert resp.json() == {"id": "ABCDEF-0123"}
    assert resp.headers["X-Correlation-ID"] == "ABCDEF-0123"
    assert resp.headers["X-Request-ID"]


def test_invalid_inbound_correlation_id_is_replaced():
    resp = _corr_client().get("/x", headers={"X-Correlation-ID": "bad id\twith tab"})
    assert resp.json()["id"] != "bad id\twith tab"
    assert len(resp.json()["id"]) == 8


def test_get_correlation_id_default():
    req = Request({"type": "http", "headers": [], "method": "GET", "path": "/"})
    assert corr.get_correlation_id(req) == "UNKNOWN"


@pytest.mark.parametrize(
    ("path", "method", "expected"),
    [
        ("/admin/api/users", "GET", True),
        ("/admin/api/users", "post", False),
        ("/auth/login", "POST", True),
        ("/browser/pair/approve", "POST", True),
        ("/registration/certificate/verify-pin", "POST", True),
        ("/admin/emergency-recovery", "POST", True),
    ],
)
def test_is_csrf_exempt(path, method, expected):
    assert is_csrf_exempt(path, method) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("5/minute", (5, 60)),
        ("20/300", (20, 300)),
        ("bad", (5, 60)),
        ("x/minute", (5, 60)),
        ("3/fortnight", (3, 60)),
        ("2/hour", (2, 3600)),
    ],
)
def test_parse_rate_limit(value, expected):
    assert parse_rate_limit(value) == expected


def test_package_lazy_exports():
    import api.infrastructure.middleware as pkg
    from api.infrastructure.middleware.csrf import CSRFTokenManager
    from api.infrastructure.middleware.rate_limiting import UnifiedRateLimiter

    assert pkg.CSRFTokenManager is CSRFTokenManager
    assert pkg.UnifiedRateLimiter is UnifiedRateLimiter
    assert pkg.require_csrf.require_token is True
    with pytest.raises(AttributeError):
        pkg.__getattr__("does_not_exist")
