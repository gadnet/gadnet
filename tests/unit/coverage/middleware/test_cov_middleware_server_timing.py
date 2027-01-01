from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from api.infrastructure.middleware import server_timing as st


def _cfg(enabled=True, slowlog=True, slow_ms=-1.0, gap=0.0):
    return SimpleNamespace(
        monitoring=SimpleNamespace(
            ADMIN_SERVER_TIMING_ENABLED=enabled,
            REDIS_OP_SLOWLOG_MS=30,
            ADMIN_SLOWLOG_AUDIT_ENABLED=slowlog,
            ADMIN_SLOWLOG_MS=slow_ms,
            ADMIN_SLOWLOG_MIN_GAP_SECONDS=gap,
        )
    )


@pytest.fixture
def audit():
    fake = MagicMock()
    fake.enqueue_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        yield fake


@pytest.fixture
def env(monkeypatch):
    ns = SimpleNamespace(cfg=_cfg(), sched=None)
    monkeypatch.setattr(st, "_get_config_or_none", lambda: ns.cfg)
    monkeypatch.setattr(st, "current_collision", lambda: ns.sched)
    monkeypatch.setattr(st, "install_redis_tracing", lambda: False)
    monkeypatch.setattr(st, "_slowlog_last_emit", {})
    return ns


def _client():
    app = FastAPI()

    @app.get("/admin/api/devices/{device_id}")
    async def dev(device_id: str, request: Request):
        request.state.correlation_id = "corr-1"
        request.state.user = {"sub": "admin"}
        return {"id": device_id}

    @app.get("/public")
    async def public():
        return {"ok": True}

    app.middleware("http")(st.ServerTimingMiddleware())
    return TestClient(app)


def test_non_admin_and_disabled_paths_have_no_header(env, audit):
    client = _client()
    assert "Server-Timing" not in client.get("/public").headers
    env.cfg = _cfg(enabled=False)
    assert "Server-Timing" not in client.get("/admin/api/devices/1").headers


def test_admin_request_gets_header_and_slowlog(env, audit):
    env.sched = {"job_id": 'sweep"@x', "phase": "run", "elapsed_ms": 4.25}
    resp = _client().get("/admin/api/devices/abc", headers={"user-agent": "UA"})
    header = resp.headers["Server-Timing"]
    for seg in ("mw_before;dur=", "handler;dur=", "redis;dur=", "total;dur="):
        assert seg in header
    assert 'sched;dur=4.2;desc="sweep@x@run"' in header
    kwargs = audit.enqueue_security_event.await_args.kwargs
    assert kwargs["event_type"] == "perf:admin_slowlog"
    assert kwargs["username"] == "admin"
    assert kwargs["user_agent"] == "UA"
    details = kwargs["details"]
    assert details["path"] == "/admin/api/devices/{device_id}"
    assert details["raw_path"] == "/admin/api/devices/abc"
    assert details["correlation_id"] == "corr-1"
    assert details["status_code"] == 200


def test_slowlog_gate_rate_limits_per_route(env, audit):
    env.cfg = _cfg(gap=3600.0)
    client = _client()
    client.get("/admin/api/devices/a")
    client.get("/admin/api/devices/b")
    assert audit.enqueue_security_event.await_count == 1


def test_without_config_defaults_apply(env, audit):
    env.cfg = None
    resp = _client().get("/admin/api/devices/a")
    assert "total;dur=" in resp.headers["Server-Timing"]
    audit.enqueue_security_event.assert_not_awaited()


def test_metric_failures_are_swallowed(env, audit, monkeypatch):
    env.sched = {"job_id": "j"}
    bad = SimpleNamespace(labels=MagicMock(side_effect=RuntimeError("x")))
    monkeypatch.setattr("api.monitoring.metrics.middleware_total_seconds", bad)
    monkeypatch.setattr("api.monitoring.metrics.scheduler_collision_total", bad)
    resp = _client().get("/admin/api/devices/a")
    assert resp.status_code == 200 and "sched;dur=0.0" in resp.headers["Server-Timing"]


async def test_emit_slowlog_failure_is_swallowed(audit):
    audit.enqueue_security_event.side_effect = RuntimeError("down")
    request = SimpleNamespace(
        scope={},
        url=SimpleNamespace(path="/admin/x"),
        method="GET",
        headers={},
        state=SimpleNamespace(),
        client=None,
    )
    result = await st._emit_slowlog(
        request=request,
        status_code=500,
        mw_before_ms=1,
        handler_ms=2,
        redis_ms=0,
        redis_count=0,
        redis_top=[],
        total_ms=3,
        sched=None,
    )
    assert result is None
    assert audit.enqueue_security_event.await_args.kwargs["ip_address"] is None


def test_slowlog_gate_zero_gap_always_open(monkeypatch):
    monkeypatch.setattr(st, "_slowlog_last_emit", {})
    assert st._slowlog_gate_open("/r", 0) is True
    assert st._slowlog_gate_open("/r", 0) is True
    assert st._slowlog_last_emit == {}


def test_get_config_or_none(monkeypatch):
    def _boom():
        raise RuntimeError("not ready")

    monkeypatch.setattr("api.core.config.get_config", _boom)
    assert st._get_config_or_none() is None
    monkeypatch.setattr("api.core.config.get_config", lambda: "cfg")
    assert st._get_config_or_none() == "cfg"


def test_constructor_logs_install_result(monkeypatch):
    calls = []
    monkeypatch.setattr(st, "install_redis_tracing", lambda: calls.append(1) or True)
    st.ServerTimingMiddleware()
    assert calls == [1]
