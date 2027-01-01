from __future__ import annotations

import asyncio
import importlib
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_security_helpers import FakeDb

import api.security as security_pkg
from api.infrastructure.notifications import notification_system as notif_mod
from api.security.monitor import (
    SECURITY_MONITOR_HEARTBEAT_KEY,
    RealTimeSecurityMonitor,
    SecurityThreat,
    ThreatLevel,
    ThreatType,
)

mon_mod = importlib.import_module("api.security.monitor")


@pytest.fixture
def env(monkeypatch):
    db = FakeDb()
    audit = MagicMock()
    audit.log_security_event = AsyncMock()
    sec_log = MagicMock()
    monkeypatch.setattr(mon_mod, "db", db)
    monkeypatch.setattr(mon_mod, "audit_logger", audit)
    monkeypatch.setattr(mon_mod, "security_logger", sec_log)
    notify = AsyncMock()
    monkeypatch.setattr(
        notif_mod.notification_manager, "send_security_alert", notify, raising=False
    )
    return RealTimeSecurityMonitor(), db, audit, sec_log, notify


def _threat(**kw) -> SecurityThreat:
    base = SecurityThreat(
        threat_id="t1",
        threat_type=ThreatType.XSS,
        threat_level=ThreatLevel.LOW,
        source_ip="10.0.0.5",
        target_endpoint="/x",
        user_agent="ua",
        timestamp=datetime.now(UTC).isoformat(),
        details={},
        confidence_score=0.5,
    )
    return replace(base, **kw)


@pytest.mark.parametrize(
    ("desc", "expected"),
    [
        ("SQL Injection found", ThreatType.SQL_INJECTION),
        ("<script> tag", ThreatType.XSS),
        ("path traversal ../", ThreatType.PATH_TRAVERSAL),
        ("rate limit hit", ThreatType.RATE_LIMIT_ABUSE),
        ("odd user agent", ThreatType.SUSPICIOUS_USER_AGENT),
        ("bot traffic", ThreatType.AUTOMATED_BEHAVIOR),
        ("csrf token missing", ThreatType.CSRF_ATTACK),
        ("brute force login", ThreatType.BRUTE_FORCE),
        ("something else", ThreatType.DATA_EXFILTRATION),
    ],
)
def test_classify_threat_type(desc, expected):
    assert RealTimeSecurityMonitor()._classify_threat_type(desc) is expected


@pytest.mark.parametrize(
    ("desc", "score", "expected"),
    [
        ("command injection", 100, ThreatLevel.CRITICAL),
        ("xss payload", 100, ThreatLevel.HIGH),
        ("plain", 10, ThreatLevel.HIGH),
        ("brute force", 100, ThreatLevel.MEDIUM),
        ("plain", 50, ThreatLevel.MEDIUM),
        ("plain", 90, ThreatLevel.LOW),
    ],
)
def test_determine_threat_level(desc, score, expected):
    m = RealTimeSecurityMonitor()
    assert m._determine_threat_level(desc, {"security_score": score}) is expected


def test_confidence_score_bounds():
    m = RealTimeSecurityMonitor()
    assert m._calculate_confidence_score("plain", {}) == pytest.approx(0.5)
    assert m._calculate_confidence_score(
        "xss", {"security_score": 0, "advanced_threats": ["a"]}
    ) == pytest.approx(1.0)
    assert m._calculate_confidence_score("plain", {"security_score": 40}) == (
        pytest.approx(0.8)
    )


async def test_analyze_request_processes_validation_threats(env):
    m, db, audit, sec_log, notify = env
    threats = await m.analyze_request(
        "10.0.0.5",
        "/login",
        "POST",
        {
            "User-Agent": "curl\tfixture",
            "Authorization": "Bearer demo",
            "Cookie": "session=demo",
            "DPoP": "demo-proof",
            "X-Gadnet-Grant": "demo-grant",
            "X-Unknown": "private",
        },
        {"threats": ["SQL injection attempt"], "security_score": 20},
        user_id=None,
    )
    assert len(threats) == 1
    t = threats[0]
    assert t.threat_type is ThreatType.SQL_INJECTION
    assert t.threat_level is ThreatLevel.CRITICAL
    assert t.auto_blocked is True
    assert m.is_ip_blocked("10.0.0.5")
    assert db.store["blocked_ip:10.0.0.5"]["threat_id"] == t.threat_id
    expected_headers = {
        "user-agent": "curl_fixture",
        "authorization": "[REDACTED]",
        "cookie": "[REDACTED]",
        "dpop": "[REDACTED]",
        "x-gadnet-grant": "[REDACTED]",
    }
    assert t.details["headers"] == expected_headers
    assert db.store[f"security_threat:{t.threat_id}"]["details"]["headers"] == (
        expected_headers
    )
    sec_log.log_security_threat.assert_called_once_with(
        "sql_injection", "10.0.0.5", "critical", t.details
    )
    kwargs = audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "security_threat_detected"
    assert kwargs["severity"] == "critical"
    assert any(k.startswith("security_alert:") for k in db.store)
    notify.assert_awaited_once()
    assert notify.await_args.kwargs["severity"] == "critical"


async def test_analyze_request_error_returns_empty(env, monkeypatch):
    m, *_ = env
    monkeypatch.setattr(
        m, "_analyze_behavioral_patterns", AsyncMock(side_effect=RuntimeError("x"))
    )
    assert await m.analyze_request("1.2.3.4", "/", "GET", {}, {}) == []


async def test_process_threat_audit_failure_still_blocks(env):
    m, db, audit, _, _ = env
    audit.log_security_event.side_effect = RuntimeError("audit down")
    t = _threat(threat_level=ThreatLevel.HIGH, confidence_score=0.9)
    await m._process_threat(t)
    assert m.is_ip_blocked("10.0.0.5")
    assert m.active_threats["t1"] is t


async def test_process_threat_low_confidence_not_blocked(env):
    m, *_ = env
    await m._process_threat(
        _threat(threat_level=ThreatLevel.HIGH, confidence_score=0.6)
    )
    assert not m.is_ip_blocked("10.0.0.5")


async def test_process_threat_db_error_swallowed(env):
    m, db, *_ = env
    db.fail.add("set")
    await m._process_threat(_threat())
    assert m.active_threats == {}


async def test_auto_block_idempotent_and_error(env):
    m, db, *_ = env
    t = _threat()
    await m._auto_block_ip("10.0.0.9", t)
    first = db.store["blocked_ip:10.0.0.9"]
    await m._auto_block_ip("10.0.0.9", t)
    assert db.store["blocked_ip:10.0.0.9"] is first
    db.fail.add("set")
    t2 = _threat()
    await m._auto_block_ip("10.0.0.10", t2)
    assert t2.auto_blocked is False


async def test_alert_threshold_counts(env):
    m, db, _, _, notify = env
    for _ in range(4):
        await m._check_alert_thresholds(ThreatLevel.MEDIUM)
    notify.assert_not_awaited()
    await m._check_alert_thresholds(ThreatLevel.MEDIUM)
    notify.assert_awaited_once()
    hour = int(time.time() // 3600)
    assert db.store[f"threat_count:{hour}:medium"] == 5


async def test_alert_threshold_db_error(env):
    m, db, _, _, notify = env
    db.fail.add("get")
    await m._check_alert_thresholds(ThreatLevel.CRITICAL)
    notify.assert_not_awaited()


async def test_send_alert_notify_failure_and_db_failure(env):
    m, db, _, _, notify = env
    notify.side_effect = RuntimeError("push down")
    await m._send_security_alert(ThreatLevel.HIGH, 3)
    alerts = [v for k, v in db.store.items() if k.startswith("security_alert:")]
    assert alerts[0]["threat_count"] == 3
    db.fail.add("set")
    notify.reset_mock()
    await m._send_security_alert(ThreatLevel.HIGH, 4)
    notify.assert_not_awaited()


async def test_request_frequency_threshold(env):
    m, db, *_ = env
    assert await m._check_request_frequency("1.1.1.1", "/") is None
    assert db.expires["request_history_z:1.1.1.1"] == 3600
    db.zsets["request_history_z:1.1.1.1"] = {str(i): time.time() for i in range(2001)}
    threat = await m._check_request_frequency("1.1.1.1", "/api")
    assert threat.threat_type is ThreatType.RATE_LIMIT_ABUSE
    assert threat.details["request_count"] == 2002
    db.fail.add("zcard")
    assert await m._check_request_frequency("1.1.1.1", "/") is None


async def test_session_anomalies(env):
    m, db, *_ = env
    assert await m._check_session_anomalies("bob", "10.0.0.1") is None
    assert db.store["session_history:bob"]["last_ip"] == "10.0.0.1"
    threat = await m._check_session_anomalies("bob", "10.0.0.2")
    assert threat.threat_type is ThreatType.SESSION_HIJACK
    assert threat.details["previous_ip"] == "10.0.0.1"
    db.store["session_history:bob"]["last_ip_change"] = 0
    assert await m._check_session_anomalies("bob", "10.0.0.3") is None
    assert db.store["session_history:bob"]["last_ip"] == "10.0.0.3"
    db.fail.add("get")
    assert await m._check_session_anomalies("bob", "10.0.0.4") is None


async def test_geographic_anomalies(env):
    m, db, *_ = env
    threat = await m._check_geographic_anomalies("185.220.1.1", None)
    assert threat.threat_level is ThreatLevel.MEDIUM
    assert threat.details["suspicious_range"] == "185.220.0.0/16"

    db.store["user_location:bob"] = {"ip": "10.1.0.1", "timestamp": time.time()}
    threat = await m._check_geographic_anomalies("20.2.0.1", "bob")
    assert threat.threat_level is ThreatLevel.HIGH
    assert threat.details["previous_ip"] == "10.1.0.1"

    db.store["user_location:bob"] = {"ip": "30.3.0.1", "timestamp": 0}
    assert await m._check_geographic_anomalies("40.4.0.1", "bob") is None
    assert db.store["user_location:bob"]["ip"] == "40.4.0.1"

    assert await m._check_geographic_anomalies("fe80::1", "bob") is None


async def test_geographic_first_sighting_records_location(env):
    m, db, *_ = env
    assert await m._check_geographic_anomalies("10.1.0.1", "bob") is None
    assert db.store["user_location:bob"]["ip"] == "10.1.0.1"


async def test_behavioral_patterns_combines(env):
    m, db, *_ = env
    db.store["session_history:bob"] = {
        "last_ip": "185.220.0.2",
        "last_ip_change": time.time(),
    }
    threats = await m._analyze_behavioral_patterns("185.220.0.1", "/", {}, "bob")
    types = {t.threat_type for t in threats}
    assert types == {ThreatType.SESSION_HIJACK, ThreatType.SUSPICIOUS_LOCATION}


async def test_behavioral_patterns_error(env, monkeypatch):
    m, *_ = env
    monkeypatch.setattr(
        m, "_check_request_frequency", AsyncMock(side_effect=RuntimeError("x"))
    )
    assert await m._analyze_behavioral_patterns("1.1.1.1", "/", {}, None) == []


async def test_cleanup_old_threats(env):
    m, *_ = env
    old = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    m.active_threats = {
        "old": _threat(threat_id="old", timestamp=old),
        "new": _threat(threat_id="new"),
    }
    await m._cleanup_old_threats()
    assert list(m.active_threats) == ["new"]
    m.active_threats = {"bad": _threat(timestamp="garbage")}
    await m._cleanup_old_threats()
    assert "bad" in m.active_threats


async def test_update_metrics(env):
    m, db, *_ = env
    hour = int(time.time() // 3600)
    db.store[f"threat_count:{hour}:high"] = 2
    db.store[f"request_count:{hour}"] = 50
    db.store[f"blocked_count:{hour}"] = 3
    m.active_threats = {
        "a": _threat(confidence_score=0.4),
        "b": _threat(threat_id="b", confidence_score=0.8),
    }
    m.blocked_ips = {"9.9.9.9"}
    await m._update_security_metrics()
    metrics = db.store["security_metrics:current"]
    assert metrics["total_requests"] == 50
    assert metrics["blocked_requests"] == 3
    assert metrics["threat_count_by_level"] == {
        "low": 0,
        "medium": 0,
        "high": 2,
        "critical": 0,
    }
    assert metrics["suspicious_ips"] == ["9.9.9.9"]
    assert metrics["average_threat_score"] == pytest.approx(0.6)
    assert len(metrics["top_threat_types"]) == 3


async def test_metric_helpers_on_db_error(env):
    m, db, *_ = env
    db.fail.add("get")
    assert await m._get_total_requests() == 0
    assert await m._get_blocked_requests() == 0
    assert await m._calculate_average_threat_score() == 0.0
    await m._update_security_metrics()
    assert "security_metrics:current" not in db.store


async def test_cleanup_expired_blocks(env):
    m, db, *_ = env
    now = datetime.now(UTC)
    m.blocked_ips = {"1.1.1.1", "2.2.2.2", "3.3.3.3"}
    db.store["blocked_ip:1.1.1.1"] = {
        "expires_at": (now - timedelta(minutes=1)).isoformat()
    }
    db.store["blocked_ip:2.2.2.2"] = {
        "expires_at": (now + timedelta(hours=1)).isoformat()
    }
    await m._cleanup_expired_blocks()
    assert m.blocked_ips == {"2.2.2.2"}
    assert "blocked_ip:1.1.1.1" not in db.store
    db.fail.add("get")
    await m._cleanup_expired_blocks()
    assert m.blocked_ips == {"2.2.2.2"}


async def test_load_blocked_ips(env):
    m, db, *_ = env
    db.store["blocked_ip:5.5.5.5"] = {}
    db.store["other"] = 1
    await m._load_blocked_ips()
    assert m.blocked_ips == {"5.5.5.5"}
    db.fail.add("keys")
    await m._load_blocked_ips()
    assert m.blocked_ips == {"5.5.5.5"}


async def test_start_and_stop_monitoring(env, monkeypatch):
    m, db, *_ = env
    db.store["blocked_ip:7.7.7.7"] = {}
    await m.start_monitoring()
    assert m.monitoring_active is True
    beat = db.store[SECURITY_MONITOR_HEARTBEAT_KEY]
    assert beat["blocked_ips"] == 0
    assert m.blocked_ips == {"7.7.7.7"}
    task = m.monitoring_task
    await m.start_monitoring()
    assert m.monitoring_task is task

    await m.stop_monitoring()
    assert m.monitoring_active is False
    assert task.done()
    assert SECURITY_MONITOR_HEARTBEAT_KEY not in db.store


async def test_stop_monitoring_errors_tolerated(env):
    m, db, *_ = env
    db.fail.add("delete")

    async def boom():
        raise RuntimeError("loop died")

    m.monitoring_task = asyncio.ensure_future(boom())
    await asyncio.sleep(0)
    await m.stop_monitoring()
    assert m.monitoring_active is False


async def test_monitoring_loop_runs_one_tick(env, monkeypatch):
    m, db, *_ = env
    m.monitoring_active = True
    ticks = []

    async def fake_sleep(_):
        ticks.append(1)
        if len(ticks) > 1:
            m.monitoring_active = False

    monkeypatch.setattr(mon_mod.asyncio, "sleep", fake_sleep)
    await m._monitoring_loop()
    assert "security_metrics:current" in db.store
    assert db.store[SECURITY_MONITOR_HEARTBEAT_KEY]["pid"] > 0


async def test_monitoring_loop_error_and_cancel(env, monkeypatch):
    m, *_ = env
    m.monitoring_active = True
    monkeypatch.setattr(
        mon_mod.asyncio, "sleep", AsyncMock(side_effect=RuntimeError("x"))
    )
    await m._monitoring_loop()
    monkeypatch.setattr(
        mon_mod.asyncio, "sleep", AsyncMock(side_effect=asyncio.CancelledError())
    )
    await m._monitoring_loop()
    assert m.monitoring_active is True


async def test_security_status_and_heartbeat(env):
    m, db, *_ = env
    db.store["security_metrics:current"] = {"x": 1}
    status = await m.get_security_status()
    assert status["metrics"] == {"x": 1}
    assert status["active_threats"] == 0

    assert await m.get_heartbeat() is None
    await m._write_heartbeat()
    beat = await m.get_heartbeat()
    assert beat["age_sec"] >= 0.0
    db.store[SECURITY_MONITOR_HEARTBEAT_KEY] = {"last_beat": "bad"}
    assert await m.get_heartbeat() is None
    db.store[SECURITY_MONITOR_HEARTBEAT_KEY] = "string"
    assert await m.get_heartbeat() is None

    db.fail.update({"get", "set"})
    await m._write_heartbeat()
    assert await m.get_heartbeat() is None
    status = await m.get_security_status()
    assert "error" in status


async def test_record_threat(env):
    m, db, audit, *_ = env
    tid = await m.record_threat(
        "brute force", "10.0.0.8", "HIGH", {"endpoint": "/login", "user_agent": "x"}
    )
    threat = m.active_threats[tid]
    assert threat.threat_type is ThreatType.BRUTE_FORCE
    assert threat.threat_level is ThreatLevel.HIGH
    assert threat.target_endpoint == "/login"
    assert m.is_ip_blocked("10.0.0.8")

    tid2 = await m.record_threat("x", "10.0.0.9", "weird")
    assert m.active_threats[tid2].threat_level is ThreatLevel.MEDIUM
    assert m.active_threats[tid2].target_endpoint == "/unknown"


async def test_record_threat_error(env, monkeypatch):
    m, *_ = env
    assert await m.record_threat("x", "1.1.1.1", None) == ""


def test_get_security_manager_is_cached(monkeypatch):
    created = []

    class FakeManager:
        def __init__(self):
            created.append(self)

    monkeypatch.setattr(security_pkg, "_security_manager_instance", None)
    monkeypatch.setattr(security_pkg, "SecurityManager", FakeManager)
    first = security_pkg.get_security_manager()
    assert security_pkg.get_security_manager() is first
    assert created == [first]
