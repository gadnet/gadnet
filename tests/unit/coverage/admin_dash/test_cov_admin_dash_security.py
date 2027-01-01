from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import (
    FakeDb,
    audit_mock,
    event_types,
    install_fake_cache,
    make_user,
)

from api.admin.dashboards import security
from api.auth import refusal_counters
from api.core.exceptions import HTTPInternalError, HTTPValidationError
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)


@pytest.fixture
def env(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(security, "db", db)
    cache = install_fake_cache(monkeypatch)
    refused = {
        refusal_counters.THREAT: 0,
        refusal_counters.NETWORK_DENIED: 0,
        refusal_counters.RATE_LIMITED: 0,
    }
    counter = AsyncMock(return_value=refused)
    monkeypatch.setattr(refusal_counters, "count_refusals", counter)
    return db, cache, refused


def _seed_api_logs(db: FakeDb, now: int) -> None:
    rows = [
        {"client_ip": "10.0.0.1", "status_code": 200},
        {"client_ip": "10.0.0.2", "status_code": 401},
        {"client_ip": "10.0.0.2", "status_code": 429},
        {"client_ip": "10.0.0.3", "status_code": 200, "threats_count": 2},
    ]
    for i, row in enumerate(rows):
        key = f"api_log:{now - i}"
        db.store[key] = row
        db.zsets.setdefault("index:api_log", {})[key] = now - i


def _seed_auth_attempts(db: FakeDb, results: list[bool]) -> None:
    now_ns = time.time_ns()
    for i, ok in enumerate(results):
        key = f"auth_attempt:{i}"
        db.store[key] = {"success": ok}
        db.zsets.setdefault(AUDIT_INDEX_AUTH, {})[key] = now_ns - i * 1_000_000_000


async def test_calculate_security_metrics_counts_logs_and_refusals(env):
    db, _cache, refused = env
    now = datetime.now(UTC)
    _seed_api_logs(db, int(now.timestamp()))
    refused[refusal_counters.THREAT] = 3
    refused[refusal_counters.RATE_LIMITED] = 2
    _seed_auth_attempts(db, [True, False, False])

    metrics = await security._calculate_security_metrics(
        now - timedelta(hours=1), now + timedelta(seconds=1)
    )

    assert metrics == {
        "total_requests": 4 + 5,
        "blocked_requests": 1 + 3,
        "failed_auth_attempts": 2,
        "rate_limited_requests": 1 + 2,
        "unique_clients": 3,
    }


async def test_calculate_security_metrics_returns_empty_on_redis_error(
    env, monkeypatch
):
    db, _cache, _refused = env
    monkeypatch.setattr(
        db, "zrevrangebyscore", AsyncMock(side_effect=ConnectionError("down"))
    )
    now = datetime.now(UTC)
    assert await security._calculate_security_metrics(now, now) == {}


async def test_get_security_metrics_computes_caches_and_hits(env):
    _db, cache, _refused = env
    user = make_user()
    first = await security.get_security_metrics(timeframe="24h", current_user=user)
    assert first.threat_level == "normal"
    assert first.total_requests == 0
    key = "security_metrics:admin1:24h"
    assert key in cache.store
    assert cache.set_calls[-1][2]["encrypt"] is True

    cache.store[key] = {**cache.store[key], "total_requests": 77}
    second = await security.get_security_metrics(timeframe="24h", current_user=user)
    assert second.total_requests == 77


@pytest.mark.parametrize("timeframe", ["1h", "7d", "bogus"])
async def test_get_security_metrics_timeframes(env, timeframe):
    result = await security.get_security_metrics(
        timeframe=timeframe, current_user=make_user()
    )
    assert result.blocked_requests == 0


async def test_get_security_metrics_wraps_errors(env, monkeypatch):
    monkeypatch.setattr(
        security, "_calculate_security_metrics", AsyncMock(side_effect=RuntimeError)
    )
    with pytest.raises(HTTPInternalError):
        await security.get_security_metrics(timeframe="1h", current_user=make_user())


def _seed_validation(db: FakeDb, idx: int, threats: list[str], ts: datetime):
    key = f"validation_log:{idx}"
    db.store[key] = {
        "threats_count": len(threats),
        "timestamp": ts.isoformat(),
        "client_ip": f"10.1.0.{idx}",
        "validation_result": {"threats": threats},
    }
    db.zsets.setdefault(security.INDEX_VALIDATION_LOG, {})[key] = (
        ts.timestamp() * 1_000_000_000
    )


async def test_threat_alerts_filters_and_limits(env):
    db, _cache, _refused = env
    now = datetime.now(UTC)
    _seed_validation(db, 1, ["SQL injection attempt", "suspicious pattern x"], now)
    _seed_validation(db, 2, ["Script tag found"], now - timedelta(seconds=5))
    _seed_validation(db, 3, [], now - timedelta(seconds=9))
    db.store["validation_log:4"] = None

    alerts = await security._get_threat_alerts(10, None)
    assert [a.threat_type for a in alerts] == [
        "SQL Injection",
        "Malicious Pattern",
        "XSS/Script Injection",
    ]
    assert alerts[0].alert_id == "alert_1"
    assert all(a.blocked for a in alerts)

    critical = await security._get_threat_alerts(10, "critical")
    assert {a.severity for a in critical} == {"critical"}
    assert len(critical) == 2

    limited = await security._get_threat_alerts(1, None)
    assert len(limited) == 1


async def test_threat_alerts_empty_and_error(env, monkeypatch):
    db, _cache, _refused = env
    assert await security._get_threat_alerts(5, None) == []
    monkeypatch.setattr(db, "zrevrangebyscore", AsyncMock(side_effect=OSError))
    assert await security._get_threat_alerts(5, None) == []


async def test_get_threat_alerts_route_and_error(env, monkeypatch):
    assert await security.get_threat_alerts(limit=5, current_user=make_user()) == []
    monkeypatch.setattr(security, "_get_threat_alerts", AsyncMock(side_effect=KeyError))
    with pytest.raises(HTTPInternalError):
        await security.get_threat_alerts(limit=5, current_user=make_user())


async def test_security_events_filters(env):
    db, _cache, _refused = env
    rows = {
        "security_event:a": {
            "event_type": "login",
            "ip_address": "10.0.0.1",
            "username": "bob",
            "timestamp": "t1",
            "details": {"x": 1},
        },
        "security_event:b": {"event_type": "logout", "ip_address": "10.0.0.2"},
        "security_event:c": None,
    }
    for score, (key, row) in enumerate(rows.items()):
        db.store[key] = row
        db.zsets.setdefault(AUDIT_INDEX_SECURITY, {})[key] = 10 - score

    events = await security._get_security_events(None, None, 10)
    assert [e.event_id for e in events] == ["a", "b"]
    assert events[0].details == {"x": 1}

    only_login = await security._get_security_events("login", None, 10)
    assert [e.username for e in only_login] == ["bob"]
    by_ip = await security._get_security_events(None, "10.0.0.2", 10)
    assert [e.event_type for e in by_ip] == ["logout"]
    assert len(await security._get_security_events(None, None, 1)) == 1

    route = await security.get_security_events(
        event_type=None, client_ip=None, limit=10, current_user=make_user()
    )
    assert len(route) == 2


async def test_security_events_empty_and_errors(env, monkeypatch):
    db, _cache, _refused = env
    assert await security._get_security_events(None, None, 5) == []
    monkeypatch.setattr(db, "zrevrange", AsyncMock(side_effect=ValueError))
    assert await security._get_security_events(None, None, 5) == []
    monkeypatch.setattr(
        security, "_get_security_events", AsyncMock(side_effect=RuntimeError)
    )
    with pytest.raises(HTTPInternalError):
        await security.get_security_events(
            event_type=None, client_ip=None, limit=1, current_user=make_user()
        )


async def test_auth_success_rate(env, monkeypatch):
    db, _cache, _refused = env
    now = datetime.now(UTC)
    start = now - timedelta(hours=1)
    assert await security._calculate_auth_success_rate(start, now) == 100.0
    _seed_auth_attempts(db, [True, True, False, True])
    rate = await security._calculate_auth_success_rate(
        start, now + timedelta(seconds=1)
    )
    assert rate == 75.0
    monkeypatch.setattr(db, "zrevrangebyscore", AsyncMock(side_effect=OSError))
    assert await security._calculate_auth_success_rate(start, now) == 0.0
    assert await security._count_failed_sign_ins(start, now) is None


async def test_top_threat_types(env, monkeypatch):
    db, _cache, _refused = env
    now = datetime.now(UTC)
    _seed_validation(db, 1, ["sql injection", "sql injection again"], now)
    _seed_validation(db, 2, ["webauthn bypass", "integrity mismatch"], now)
    db.store["validation_log:3"] = {"timestamp": "not-a-date"}
    db.zsets[security.INDEX_VALIDATION_LOG]["validation_log:3"] = (
        now.timestamp() * 1_000_000_000
    )

    top = await security._get_top_threat_types(
        now - timedelta(hours=1), now + timedelta(seconds=1)
    )
    assert top[0] == {"type": "SQL Injection", "count": 2}
    assert {t["type"] for t in top} == {
        "SQL Injection",
        "Authentication Bypass",
        "Request Tampering",
    }
    assert await security._get_top_threat_types(now, now - timedelta(days=1)) == []
    monkeypatch.setattr(db, "zrevrangebyscore", AsyncMock(side_effect=TypeError))
    assert await security._get_top_threat_types(now, now) == []


@pytest.mark.parametrize(
    ("metrics", "level"),
    [
        ({}, "normal"),
        ({"total_requests": 100, "blocked_requests": 11}, "critical"),
        ({"total_requests": 100, "failed_auth_attempts": 21}, "critical"),
        ({"total_requests": 100, "blocked_requests": 6}, "high"),
        ({"total_requests": 100, "failed_auth_attempts": 6}, "medium"),
        ({"total_requests": 100, "blocked_requests": 1}, "normal"),
    ],
)
def test_threat_level(metrics, level):
    assert security._calculate_threat_level(metrics) == level


@pytest.mark.parametrize(
    ("metrics", "active", "level"),
    [
        ({}, 6, "critical"),
        ({}, 3, "elevated"),
        ({}, 1, "guarded"),
        ({}, 0, "normal"),
        ({"total_requests": 100, "blocked_requests": 6}, 0, "elevated"),
    ],
)
def test_security_level(metrics, active, level):
    assert security._determine_security_level(metrics, active) == level


@pytest.mark.parametrize(
    ("text", "severity", "category"),
    [
        ("Command injection", "critical", "Command Injection"),
        ("potential issue", "high", "Unknown Threat"),
        ("Pattern match", "medium", "Unknown Threat"),
        ("something", "low", "Unknown Threat"),
    ],
)
def test_threat_severity_and_category(text, severity, category):
    assert security._determine_threat_severity(text) == severity
    assert security._categorize_threat(text) == category


async def test_security_summary_computes_and_hits_cache(env):
    db, cache, _refused = env
    now = datetime.now(UTC)
    _seed_validation(db, 1, ["sql injection"], now)
    user = make_user()

    summary = await security.get_security_summary(current_user=user)
    assert summary.active_threats == 1
    assert summary.security_level == "guarded"
    assert summary.system_status == "elevated"
    assert summary.recent_alerts[0].threat_type == "SQL Injection"

    key = "security_summary:admin1"
    assert key in cache.store
    cache.store[key] = {**cache.store[key], "active_threats": 9}
    again = await security.get_security_summary(current_user=user)
    assert again.active_threats == 9
    assert again.recent_alerts[0].client_ip == "10.1.0.1"


async def test_security_summary_error(env, monkeypatch):
    monkeypatch.setattr(
        security, "_calculate_security_metrics", AsyncMock(side_effect=RuntimeError)
    )
    with pytest.raises(HTTPInternalError):
        await security.get_security_summary(current_user=make_user())


async def test_block_and_unblock_ip(env, monkeypatch):
    db, _cache, _refused = env
    audit = audit_mock(monkeypatch)
    user = make_user()

    result = await security.block_ip_address(
        ip_address="10.9.9.9", duration_hours=2, reason="abuse", current_user=user
    )
    assert result["success"] is True
    assert db.store["blocked_ip:10.9.9.9"]["blocked_by"] == "admin1"
    assert db.expires["blocked_ip:10.9.9.9"] == 7200

    removed = await security.unblock_ip_address(
        ip_address="10.9.9.9", current_user=user
    )
    assert removed["success"] is True
    assert "blocked_ip:10.9.9.9" not in db.store
    assert event_types(audit) == ["ip_blocked", "IP_UNBLOCKED"]


async def test_block_ip_rejects_bad_address_and_wraps_errors(env, monkeypatch):
    db, _cache, _refused = env
    with pytest.raises(HTTPValidationError):
        await security.block_ip_address(
            ip_address="not-an-ip",
            duration_hours=1,
            reason="x",
            current_user=make_user(),
        )
    monkeypatch.setattr(db, "set", AsyncMock(side_effect=RuntimeError("boom")))
    with pytest.raises(HTTPInternalError):
        await security.block_ip_address(
            ip_address="10.0.0.9",
            duration_hours=1,
            reason="x",
            current_user=make_user(),
        )
    monkeypatch.setattr(db, "delete", AsyncMock(side_effect=RuntimeError("boom")))
    with pytest.raises(HTTPInternalError):
        await security.unblock_ip_address(
            ip_address="10.0.0.9", current_user=make_user()
        )


async def test_log_security_event_swallows_audit_errors(monkeypatch):
    from api.infrastructure.logging.audit_logger import audit_logger

    mock = AsyncMock(side_effect=ConnectionError("audit down"))
    monkeypatch.setattr(audit_logger, "log_security_event", mock)
    assert await security._log_security_event("x", "u", "1.2.3.4", {}) is None
    mock.assert_awaited_once()


async def test_security_config_reflects_live_config():
    from api.core.config import get_config

    cfg = await security.get_security_config(current_user=make_user())
    sec = get_config().security
    assert cfg["security_settings"]["max_failed_attempts"] == sec.MAX_FAILED_ATTEMPTS
    assert cfg["rate_limits"]["api_rate_limit"] == sec.RATE_LIMIT_PER_MINUTE
    assert set(cfg) == {
        "feature_flags",
        "security_settings",
        "rate_limits",
        "network_security",
    }


async def test_security_config_error(monkeypatch):
    monkeypatch.setattr(security, "get_config", lambda: (_ for _ in ()).throw(KeyError))
    with pytest.raises(HTTPInternalError):
        await security.get_security_config(current_user=make_user())
