from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.requests import ClientDisconnect

from api.infrastructure.middleware import security as sec

MW = "api.infrastructure.middleware.security"


class FakeMonitor:
    def __init__(self, blocked=False, threats=None):
        self.blocked = blocked
        self.threats = threats or []
        self.recorded: list[dict] = []
        self.analyzed: list[tuple] = []

    def is_ip_blocked(self, ip):
        return self.blocked

    async def analyze_request(self, ip, path, method, headers, result):
        self.analyzed.append((ip, path, method))
        return self.threats

    async def record_threat(self, **kwargs):
        self.recorded.append(kwargs)


class FakeValidator:
    def __init__(self, threats=None, valid=True, sanitized=None):
        self.threats = threats or []
        self.valid = valid
        self.sanitized = sanitized
        self.csrf_flags: list[bool] = []
        self.logged = 0

    async def validate_user_input_sanitization(self, data):
        return {"threats": self.threats, "sanitization_applied": self.sanitized}

    async def validate_api_request(self, request, require_csrf):
        self.csrf_flags.append(require_csrf)
        return {"valid": self.valid, "threats": ["bad header"]}

    async def log_validation_result(self, request, result):
        self.logged += 1


@pytest.fixture
def cfg(monkeypatch):
    conf = SimpleNamespace(
        debug_mode=False,
        security=SimpleNamespace(
            STRICT_VALIDATION_ENABLED=True, FAIL_SECURE_ON_ERROR=True
        ),
    )
    monkeypatch.setattr(f"{MW}.get_config", lambda: conf)
    monkeypatch.setattr(f"{MW}.get_client_ip", lambda request: "10.0.0.3")
    monkeypatch.setattr(
        "api.infrastructure.middleware.body_size.check_body_size",
        AsyncMock(return_value=(True, None)),
    )
    return conf


def _client(monitor=None, validator=None, cert=False):
    mw = sec.SecurityMiddleware.__new__(sec.SecurityMiddleware)
    mw.security_monitor = monitor
    mw.request_validator = validator
    mw._is_secure_mode = True
    app = FastAPI()

    @app.api_route("/{p:path}", methods=["GET", "POST"])
    async def echo(p: str, request: Request):
        return {"p": p, "validated": getattr(request.state, "request_validated", False)}

    app.middleware("http")(mw)
    if cert:

        @app.middleware("http")
        async def mark(request, call_next):
            request.state.cert_verified = True
            return await call_next(request)

    return TestClient(app)


def test_skipped_paths_reach_the_route(cfg):
    monitor = FakeMonitor(blocked=True)
    client = _client(monitor)
    for path in (
        "/health",
        "/static/a.css",
        "/registration/admin/x",
        "/captive-portal/p",
    ):
        assert client.get(path).status_code == 200
    assert monitor.analyzed == []


def test_blocked_ip_is_403(cfg):
    resp = _client(FakeMonitor(blocked=True)).get("/api/x")
    assert resp.status_code == 403
    assert resp.json()["error_code"] == "SECURITY_IP_BLOCKED"


def test_blocked_ip_with_certificate_passes(cfg):
    resp = _client(FakeMonitor(blocked=True), cert=True).get("/api/x")
    assert resp.status_code == 200


def test_clean_request_gets_score_and_threat_count(cfg):
    monitor = FakeMonitor(threats=["scan"])
    validator = FakeValidator()
    resp = _client(monitor, validator).get("/api/x")
    assert resp.status_code == 200
    assert resp.json()["validated"] is True
    assert resp.headers["X-Security-Score"] == "100"
    assert resp.headers["X-Threats-Detected"] == "1"
    assert monitor.analyzed == [("10.0.0.3", "/api/x", "GET")]
    assert validator.csrf_flags == [False] and validator.logged == 1


def test_invalid_api_request_in_strict_mode_is_400(cfg):
    resp = _client(None, FakeValidator(valid=False)).get("/api/x")
    assert resp.status_code == 400
    assert resp.headers["X-Validation-Errors"] == "1"


def test_api_validation_error_is_swallowed(cfg):
    validator = FakeValidator()
    validator.validate_api_request = AsyncMock(side_effect=RuntimeError("x"))
    assert _client(None, validator).get("/api/x").status_code == 200


def test_post_csrf_flag_is_required_for_admin_api(cfg):
    validator = FakeValidator()
    resp = _client(None, validator).post("/admin/api/users", json={"a": 1})
    assert resp.status_code == 200
    assert validator.csrf_flags == [True]


def test_severe_input_threat_is_blocked_and_recorded(cfg):
    monitor = FakeMonitor()
    validator = FakeValidator(threats=["SQL injection pattern"])
    resp = _client(monitor, validator).post("/api/x", json={"q": "x"})
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "SECURITY_MALICIOUS_INPUT"
    assert monitor.recorded[0]["threat_type"] == "malicious_input"
    assert monitor.recorded[0]["details"] == {"threats": ["SQL injection pattern"]}


def test_mild_threat_and_sanitization_pass(cfg):
    validator = FakeValidator(threats=["long value"], sanitized=["trimmed"])
    resp = _client(None, validator).post("/api/x", json={"q": "x"})
    assert resp.status_code == 200


def test_severe_threat_non_strict_passes(cfg):
    cfg.security.STRICT_VALIDATION_ENABLED = False
    validator = FakeValidator(threats=["script tag"])
    assert _client(None, validator).post("/api/x", json={"q": 1}).status_code == 200


@pytest.mark.parametrize(
    ("content", "content_type"),
    [
        (b"{oops", "application/json"),
        (b"{oops", "Application/Problem+JSON; charset=utf-8"),
        (b'{"name":"\xff"}', "application/json"),
    ],
)
def test_invalid_json_strict_vs_lenient(cfg, content, content_type):
    client = _client(None, FakeValidator())
    bad = {"content": content, "headers": {"content-type": content_type}}
    resp = client.post("/api/x", **bad)
    assert resp.status_code == 400
    assert resp.json()["error_code"] == "SECURITY_INVALID_JSON"
    cfg.security.STRICT_VALIDATION_ENABLED = False
    assert client.post("/api/x", **bad).status_code == 200


def test_vendor_json_reaches_body_validator(cfg):
    validator = FakeValidator()
    validator.validate_user_input_sanitization = AsyncMock(return_value={})
    response = _client(None, validator).post(
        "/api/x",
        content=b'{"name": "Router"}',
        headers={"content-type": "application/vnd.gadnet+json"},
    )
    assert response.status_code == 200
    validator.validate_user_input_sanitization.assert_awaited_once_with(
        {"name": "Router"}
    )


def test_body_too_large_is_413(cfg, monkeypatch):
    monkeypatch.setattr(
        "api.infrastructure.middleware.body_size.check_body_size",
        AsyncMock(return_value=(False, "too big")),
    )
    resp = _client(None, FakeValidator()).post("/api/x", json={"a": 1})
    assert resp.status_code == 413
    assert resp.headers["X-Security-Block"] == "body_size_exceeded"


def test_sanitizer_failure_is_503(cfg):
    validator = FakeValidator()
    validator.validate_user_input_sanitization = AsyncMock(
        side_effect=RuntimeError("down")
    )
    resp = _client(None, validator).post("/api/x", json={"a": 1})
    assert resp.status_code == 503
    assert resp.json()["error_code"] == "SECURITY_VALIDATION_SERVICE_ERROR"


async def test_client_disconnect_is_benign(cfg):
    mw = sec.SecurityMiddleware.__new__(sec.SecurityMiddleware)
    mw.request_validator = FakeValidator()
    request = MagicMock()
    request.headers = {"content-type": "application/json"}
    request.body = AsyncMock(side_effect=ClientDisconnect())
    assert await mw._validate_request_body(request, "1.1.1.1") is None


def test_monitor_error_fails_secure(cfg):
    monitor = FakeMonitor()
    monitor.is_ip_blocked = MagicMock(side_effect=RuntimeError("x"))
    resp = _client(monitor).get("/api/x")
    assert resp.status_code == 503
    assert resp.headers["X-Security-Error"] == "middleware_failure"


def test_monitor_error_in_debug_mode_passes(cfg):
    cfg.debug_mode = True
    cfg.security.FAIL_SECURE_ON_ERROR = False
    monitor = FakeMonitor()
    monitor.is_ip_blocked = MagicMock(side_effect=RuntimeError("x"))
    assert _client(monitor).get("/api/x").status_code == 200


@pytest.mark.parametrize("path", ["/api/x", "/health"])
async def test_downstream_error_propagates_after_one_dispatch(cfg, path):
    cfg.debug_mode = True
    cfg.security.FAIL_SECURE_ON_ERROR = False
    mw = sec.SecurityMiddleware.__new__(sec.SecurityMiddleware)
    mw.security_monitor = None
    mw.request_validator = None
    request = MagicMock(method="GET")
    request.url.path = path
    downstream = AsyncMock(side_effect=RuntimeError("endpoint failed"))

    with pytest.raises(RuntimeError, match="endpoint failed"):
        await mw(request, downstream)
    downstream.assert_awaited_once_with(request)


def test_constructor_wires_real_monitor_and_validator():
    mw = sec.SecurityMiddleware()
    assert mw._is_secure_mode is True
    assert mw.security_monitor is not None and mw.request_validator is not None


def test_constructor_import_failure_degrades(cfg, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def _imp(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "api.security.monitor":
            raise ImportError("missing")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _imp)
    mw = sec.SecurityMiddleware()
    assert mw._is_secure_mode is False
    assert mw.security_monitor is None
