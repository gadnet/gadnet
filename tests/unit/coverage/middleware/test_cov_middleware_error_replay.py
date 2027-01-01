from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from redis.exceptions import RedisError
from starlette.requests import ClientDisconnect

from api.core import exceptions as api_errors
from api.infrastructure.error_handling.error_handler import (
    ErrorCategory,
    ErrorSeverity,
)
from api.infrastructure.middleware import error as err_mod
from api.infrastructure.middleware import replay_protection as rp

def _error_app(mw: err_mod.ErrorHandlingMiddleware, exc: Exception) -> FastAPI:
    app = FastAPI()

    @app.get("/boom")
    async def boom():
        raise exc

    @app.get("/ok")
    async def ok():
        return {"ok": True}

    app.middleware("http")(mw)
    return app


def _mw_with_handler(error_id="err-1"):
    mw = err_mod.ErrorHandlingMiddleware()
    mw.error_handler = MagicMock()
    mw.error_handler.handle_error = AsyncMock(
        return_value=SimpleNamespace(error_id=error_id, timestamp="T")
    )
    return mw


@pytest.mark.parametrize(
    ("exception_type", "message", "category", "status", "text"),
    [
        (
            api_errors.AuthenticationError,
            "fixture",
            ErrorCategory.AUTHENTICATION,
            401,
            "Authentication failed",
        ),
        (
            api_errors.AuthorizationError,
            "fixture",
            ErrorCategory.AUTHORIZATION,
            403,
            "Access denied",
        ),
        (
            api_errors.ValidationError,
            "fixture",
            ErrorCategory.VALIDATION,
            400,
            "Invalid request",
        ),
        (RedisError, "fixture", ErrorCategory.DATABASE, 500, "Internal server error"),
        (
            api_errors.StorageError,
            "fixture",
            ErrorCategory.DATABASE,
            500,
            "Internal server error",
        ),
        (
            api_errors.SecurityError,
            "fixture",
            ErrorCategory.SECURITY,
            500,
            "Internal server error",
        ),
        (
            RuntimeError,
            "authentication service unavailable",
            ErrorCategory.SYSTEM,
            500,
            "Internal server error",
        ),
        (
            RuntimeError,
            "authorization service unavailable",
            ErrorCategory.SYSTEM,
            500,
            "Internal server error",
        ),
        (
            ValueError,
            "configuration validation failed",
            ErrorCategory.SYSTEM,
            500,
            "Internal server error",
        ),
    ],
)
def test_error_categories_map_to_status(
    exception_type, message, category, status, text
):
    mw = _mw_with_handler()
    with patch.object(
        err_mod, "get_config", return_value=SimpleNamespace(debug_mode=False)
    ):
        resp = TestClient(
            _error_app(mw, exception_type(message)), raise_server_exceptions=False
        ).get("/boom", headers={"Authorization": "Bearer secret"})
    assert resp.status_code == status
    body = resp.json()
    assert body == {"error": text, "error_id": "err-1", "timestamp": "T"}
    assert resp.headers["X-Error-ID"] == "err-1"
    assert mw.error_handler.handle_error.await_args.args[1] is category
    context = mw.error_handler.handle_error.await_args.kwargs["context"]
    assert context["headers"]["authorization"] == "[REDACTED]"


def test_debug_mode_adds_debug_info():
    mw = _mw_with_handler()
    with patch.object(
        err_mod, "get_config", return_value=SimpleNamespace(debug_mode=True)
    ):
        resp = TestClient(
            _error_app(mw, api_errors.ValidationError("fixture")),
            raise_server_exceptions=False,
        ).get("/boom")
    assert resp.json()["debug_info"] == {
        "endpoint": "/boom",
        "method": "GET",
        "category": "validation",
        "severity": "low",
    }


def test_critical_severity_and_no_handler_paths():
    mw = err_mod.ErrorHandlingMiddleware()
    assert mw._get_error_response(
        ErrorCategory.AUTHENTICATION, ErrorSeverity.CRITICAL
    ) == (
        500,
        "Critical system error occurred",
    )
    mw.error_handler = None
    mw.ErrorCategory = None
    mw.ErrorSeverity = None
    assert mw._categorize_error(RuntimeError("authentication")) == ("SYSTEM", "MEDIUM")
    assert mw._get_error_response("SYSTEM", "MEDIUM") == (500, "Internal server error")
    with patch.object(
        err_mod, "get_config", return_value=SimpleNamespace(debug_mode=True)
    ):
        resp = TestClient(
            _error_app(mw, RuntimeError("x")), raise_server_exceptions=False
        ).get("/boom")
    assert resp.status_code == 500
    assert resp.json()["error_id"] == "unknown"
    assert resp.json()["debug_info"]["category"] == "SYSTEM"


def test_handler_failure_returns_fallback():
    mw = err_mod.ErrorHandlingMiddleware()
    mw.error_handler = MagicMock()
    mw.error_handler.handle_error = AsyncMock(side_effect=RuntimeError("nested"))
    resp = TestClient(
        _error_app(mw, RuntimeError("x")), raise_server_exceptions=False
    ).get("/boom")
    assert resp.status_code == 500
    assert resp.json()["error_id"] == "system_error"


def test_success_passes_through():
    mw = _mw_with_handler()
    resp = TestClient(_error_app(mw, RuntimeError("x"))).get("/ok")
    assert resp.json() == {"ok": True}
    mw.error_handler.handle_error.assert_not_awaited()


async def test_client_disconnect_is_499():
    mw = err_mod.ErrorHandlingMiddleware()
    for exc in (RuntimeError("No response returned."), ClientDisconnect()):
        resp = await mw(MagicMock(), AsyncMock(side_effect=exc))
        assert resp.status_code == 499
    assert mw._is_client_disconnect(RuntimeError("other")) is False


def test_sanitize_headers_limits_diagnostics_to_known_metadata():
    mw = err_mod.ErrorHandlingMiddleware()
    out = mw._sanitize_headers(
        {
            "Cookie": "a=b",
            "DPoP": "demo-proof",
            "X-Gadnet-Grant": "demo-grant",
            "Referer": "https://example.test/?token=demo",
            "X-Unknown": "private",
            "User-Agent": "y" * 150,
            "Content-Type": "application/json",
        }
    )
    assert out == {
        "cookie": "[REDACTED]",
        "dpop": "[REDACTED]",
        "x-gadnet-grant": "[REDACTED]",
        "user-agent": "y" * 100 + "...",
        "content-type": "application/json",
    }


def test_init_without_error_handling_package():
    with patch.dict("sys.modules", {"api.infrastructure.error_handling": None}):
        mw = err_mod.ErrorHandlingMiddleware()
    assert mw.error_handler is None and mw.ErrorCategory is None


class _NonceDb:
    def __init__(self):
        self.store = {}

    async def get(self, key):
        return self.store.get(key)

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = (value, expire)
        return True


@pytest.fixture
def nonce_db(monkeypatch):
    db = _NonceDb()
    monkeypatch.setattr(rp, "_get_db", lambda: db)
    return db


@pytest.fixture
def replay_client(nonce_db):
    app = FastAPI()

    @app.post("/api/thing")
    async def thing():
        return {"done": True}

    @app.get("/api/thing")
    async def thing_get():
        return {"read": True}

    @app.post("/health")
    async def health():
        return {"h": True}

    app.add_middleware(rp.ReplayProtectionMiddleware, max_age_seconds=60)
    return TestClient(app)


def test_exempt_path_and_method(replay_client):
    assert replay_client.post("/health").json() == {"h": True}
    assert replay_client.get("/api/thing").json() == {"read": True}


def test_replay_exemptions_respect_path_segments():
    mw = rp.ReplayProtectionMiddleware(MagicMock())
    for path in ("/health", "/health/", "/favicon.ico", "/static/app.css"):
        assert mw._is_exempt_path(path)
    for path in ("/health-report", "/auth/login-history", "/static-catalog"):
        assert not mw._is_exempt_path(path)


def test_post_without_headers_is_allowed(replay_client):
    assert replay_client.post("/api/thing").json() == {"done": True}


@pytest.mark.parametrize(
    ("timestamp", "fragment"),
    [
        ("not-a-date", "Invalid timestamp format"),
        ("2026-12-12T10:00:00", "Invalid timestamp format"),
        ("9" * 24, "Invalid timestamp format"),
        (str(int((datetime.now(UTC) - timedelta(hours=1)).timestamp())), "too old"),
        ((datetime.now(UTC) + timedelta(hours=1)).isoformat(), "in the future"),
    ],
    ids=["malformed", "no-timezone", "out-of-range", "expired", "future"],
)
def test_bad_timestamps_rejected(replay_client, timestamp, fragment, caplog):
    resp = replay_client.post("/api/thing", headers={"X-Request-Timestamp": timestamp})
    assert resp.status_code == 403
    assert fragment in resp.text
    assert timestamp not in resp.text
    assert timestamp not in caplog.text


def test_fresh_iso_timestamp_and_nonce_then_replay(replay_client, nonce_db, caplog):
    audit = MagicMock()
    audit.log_security_event = AsyncMock()
    nonce = "a1" * 10
    headers = {
        "X-Request-Timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "X-Request-Nonce": nonce,
    }
    assert replay_client.post("/api/thing", headers=headers).status_code == 200
    stored, expire = nonce_db.store[f"request_nonce:{nonce}"]
    assert set(stored) == {"used_at", "client_ip"}
    assert expire == 120

    with patch("api.infrastructure.logging.audit_logger.audit_logger", audit):
        resp = replay_client.post("/api/thing", headers=headers)
    assert resp.status_code == 403
    assert "replay attack blocked" in resp.text
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "replay_attack_blocked"
    )
    assert audit.log_security_event.await_args.kwargs["details"] == {"method": "POST"}
    assert nonce[:16] not in caplog.text


@pytest.mark.parametrize(
    ("nonce", "fragment"),
    [("abc", "Nonce too short"), ("z" * 20, "Nonce must be hexadecimal")],
)
def test_bad_nonce_format(replay_client, nonce, fragment):
    resp = replay_client.post("/api/thing", headers={"X-Request-Nonce": nonce})
    assert resp.status_code == 403
    assert fragment in resp.text


async def test_prefetched_nonce_is_used(nonce_db):
    mw = rp.ReplayProtectionMiddleware(MagicMock())
    nonce = "b" * 16
    request = MagicMock()
    request.headers = {"X-Request-Nonce": nonce}
    request.state.integrity_prefetch = {f"request_nonce:{nonce}": None}
    request.url.path = "/p"
    with patch.object(rp, "get_client_ip", return_value="1.1.1.1"):
        assert await mw._validate_nonce(request) == (True, None)
    assert f"request_nonce:{nonce}" in nonce_db.store


async def test_nonce_store_failure_fails_closed(monkeypatch, caplog, replay_client):
    broken = MagicMock()
    broken.set_nx = AsyncMock(side_effect=RuntimeError("db gone"))
    monkeypatch.setattr(rp, "_get_db", lambda: broken)
    response = replay_client.post("/api/thing", headers={"X-Request-Nonce": "c" * 16})
    assert response.status_code == 403
    assert response.json() == {"detail": "Nonce validation error"}
    assert "db gone" not in caplog.text


async def test_timestamp_and_dispatch_errors():
    mw = rp.ReplayProtectionMiddleware(MagicMock())
    request = MagicMock()
    request.headers.get = MagicMock(side_effect=RuntimeError("hdr"))
    ok, msg = await mw._validate_timestamp(request)
    assert ok is False and msg.startswith("Timestamp validation error")

    request.url.path = "/api/x"
    request.method = "POST"
    with patch.object(mw, "_validate_timestamp", side_effect=RuntimeError("x")):
        resp = await mw.dispatch(request, AsyncMock())
    assert resp.status_code == 500
    assert json.loads(resp.body)["detail"].startswith("Request validation")
