from __future__ import annotations

import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_admin_dash_helpers import (
    FakeDb,
    audit_mock,
    event_types,
    install_fake_cache,
    make_user,
)

import api.core.config as core_config
import api.core.database as core_database
import api.detection as detection_pkg
from api.admin.dashboards import anomaly
from api.core.config import get_config
from api.core.exceptions import (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

detector_mod = importlib.import_module("api.detection.anomaly_detector")

USER = make_user("opsadmin")


@pytest.fixture
def detector(monkeypatch):
    fake = SimpleNamespace(
        get_active_alerts=AsyncMock(return_value=[]),
        resolve_alert=AsyncMock(return_value=True),
        record_anomaly_feedback=AsyncMock(return_value=True),
        get_detection_stats=AsyncMock(return_value={}),
        analyze_current_state=AsyncMock(return_value={}),
        retrain_model=AsyncMock(return_value=True),
        persist_model=AsyncMock(return_value=True),
        _publish_anomaly_control=AsyncMock(),
        _process_alert=AsyncMock(),
        _running=True,
        tier2=None,
        tier1=None,
    )
    monkeypatch.setattr(anomaly, "anomaly_detector", fake)
    monkeypatch.setattr(detection_pkg, "anomaly_detector", fake)
    monkeypatch.setattr(detector_mod, "anomaly_detector", fake)
    return fake


def _alert(i, severity=AnomalySeverity.HIGH, resolved_at=None):
    return AnomalyAlert(
        id=f"a{i}",
        type=AnomalyType.TRAFFIC_SPIKE,
        severity=severity,
        confidence=0.9,
        description="spike",
        detected_at=datetime(2026, 10, 13, 10, i, tzinfo=UTC),
        source="tier1",
        metadata={"i": i},
        resolved=resolved_at is not None,
        resolved_at=resolved_at,
    )


async def test_get_alerts_filters_and_limits(detector):
    done = datetime(2026, 10, 13, 11, 0, tzinfo=UTC)
    detector.get_active_alerts.return_value = [
        _alert(1),
        _alert(2, resolved_at=done),
        _alert(3),
    ]
    out = await anomaly.get_anomaly_alerts(severity="HIGH", limit=2, current_user=USER)
    detector.get_active_alerts.assert_awaited_with(AnomalySeverity.HIGH)
    assert [a.id for a in out] == ["a1", "a2"]
    assert out[0].type == "traffic_spike"
    assert out[1].resolved_at == done.isoformat()
    assert out[0].resolved_at is None

    await anomaly.get_anomaly_alerts(severity=None, limit=5, current_user=USER)
    detector.get_active_alerts.assert_awaited_with(None)

    with pytest.raises(HTTPValidationError):
        await anomaly.get_anomaly_alerts(severity="bogus", limit=5, current_user=USER)

    detector.get_active_alerts.side_effect = RuntimeError("redis")
    with pytest.raises(HTTPInternalError):
        await anomaly.get_anomaly_alerts(severity=None, limit=5, current_user=USER)


async def test_resolve_alert(detector, monkeypatch):
    audit_mock(monkeypatch)
    out = await anomaly.resolve_anomaly_alert("a1", current_user=USER)
    assert out["success"] is True and out["resolved_by"] == "opsadmin"
    detector.resolve_alert.assert_awaited_with("a1")

    detector.resolve_alert.return_value = False
    with pytest.raises(HTTPNotFoundError):
        await anomaly.resolve_anomaly_alert("a2", current_user=USER)
    detector.resolve_alert.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await anomaly.resolve_anomaly_alert("a3", current_user=USER)


async def test_feedback(detector, monkeypatch):
    audit_mock(monkeypatch)
    body = anomaly.AnomalyFeedbackRequest(classification=" False_Positive ")
    out = await anomaly.submit_anomaly_feedback("a1", body, current_user=USER)
    assert out == {
        "success": True,
        "alert_id": "a1",
        "classification": "false_positive",
    }
    detector.record_anomaly_feedback.assert_awaited_with("a1", false_positive=True)

    bad = anomaly.AnomalyFeedbackRequest(classification="maybe")
    with pytest.raises(HTTPValidationError):
        await anomaly.submit_anomaly_feedback("a1", bad, current_user=USER)

    tp = anomaly.AnomalyFeedbackRequest(classification="true_positive")
    detector.record_anomaly_feedback.return_value = False
    with pytest.raises(HTTPNotFoundError):
        await anomaly.submit_anomaly_feedback("a1", tp, current_user=USER)
    detector.record_anomaly_feedback.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await anomaly.submit_anomaly_feedback("a1", tp, current_user=USER)


async def test_statistics_cached_per_user(detector, monkeypatch):
    cache = install_fake_cache(monkeypatch)
    detector.get_detection_stats.return_value = {
        "total_alerts": 5,
        "active_alerts": 2,
        "ml_enabled": True,
        "model_score_samples": 40,
        "feedback_rate": 0.25,
        "model_cohorts_total": 3,
        "model_cohorts_trained": 2,
        "model_cohorts_warming": 1,
        "tier2_unassessed": 7,
        "model_cohorts": {"metric:connections": {"normal_buffer_size": 200}},
    }
    stats = await anomaly.get_anomaly_statistics(current_user=USER)
    assert stats.total_alerts == 5 and stats.model_score_samples == 40
    assert stats.system_status == "unknown"
    assert stats.model_cohorts_trained == 2 and stats.model_cohorts_warming == 1
    assert stats.tier2_unassessed == 7
    assert stats.model_cohorts["metric:connections"]["normal_buffer_size"] == 200
    key, _value, kwargs = cache.set_calls[-1]
    assert key == "anomaly_stats:opsadmin"
    assert kwargs["encrypt"] is True and kwargs["ttl"] == 60

    detector.get_detection_stats.reset_mock()
    again = await anomaly.get_anomaly_statistics(current_user=USER)
    assert again.feedback_rate == 0.25
    detector.get_detection_stats.assert_not_awaited()

    cache.store.clear()
    detector.get_detection_stats.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await anomaly.get_anomaly_statistics(current_user=USER)


async def test_current_metrics(detector):
    detector.analyze_current_state.return_value = {
        "cpu_anomaly_score": 0.4,
        "security_anomaly_score": 0.9,
    }
    out = await anomaly.get_current_anomaly_metrics(current_user=USER)
    assert out["cpu_usage_anomaly"] == 0.4
    assert out["security_events_anomaly"] == 0.9
    assert out["memory_usage_anomaly"] == 0.0

    detector.analyze_current_state.side_effect = RuntimeError("no psutil")
    out = await anomaly.get_current_anomaly_metrics(current_user=USER)
    assert out["cpu_usage_anomaly"] == 0.0 and "timestamp" in out


async def test_trends_self_heals_index(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(core_database, "db", db)
    monkeypatch.setattr(db, "zrevrangebyscore", AsyncMock(wraps=db.zrevrangebyscore))
    now = datetime.now(UTC)
    recent = (now - timedelta(minutes=30)).isoformat()
    db.store["anomaly_alert:1"] = {
        "detected_at": recent,
        "confidence": 0.8,
        "severity": "high",
        "type": "traffic_spike",
    }
    db.store["anomaly_alert:2"] = {
        "detected_at": (now - timedelta(minutes=10)).isoformat(),
        "confidence": 0.4,
    }
    db.store["anomaly_alert:3"] = {"detected_at": "garbage"}
    db.store["anomaly_alert:4"] = {"detected_at": (now - timedelta(days=9)).isoformat()}

    out = await anomaly.get_anomaly_trends(hours=2, current_user=USER)
    assert out["total_alerts"] == 2
    assert out["confidence_average"] == pytest.approx(0.6)
    assert out["severity_trends"] == {"high": 1, "unknown": 1}
    assert out["type_trends"] == {"traffic_spike": 1, "unknown": 1}
    assert len(out["alerts_by_hour"]) == 2
    assert [call.kwargs["count"] for call in db.zrevrangebyscore.await_args_list] == [
        100,
        100,
    ]
    assert set(db.zsets[detector_mod.INDEX_ANOMALY_ALERT]) == {
        "anomaly_alert:1",
        "anomaly_alert:2",
        "anomaly_alert:4",
    }

    monkeypatch.setattr(db, "zrevrangebyscore", AsyncMock(side_effect=OSError))
    with pytest.raises(HTTPInternalError):
        await anomaly.get_anomaly_trends(hours=1, current_user=USER)


async def test_baseline_retrain_in_process(detector, monkeypatch):
    from api.core import worker_mode

    audit = audit_mock(monkeypatch)
    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: False)
    detector.tier2 = SimpleNamespace(
        get_model_info=lambda: {
            "samples_seen": 500,
            "last_update": "t",
            "drift_psi": 0.02,
            "drift_detected": False,
            "model_version": 3,
        }
    )
    out = await anomaly.update_detection_baseline(current_user=USER)
    assert out["success"] is True and out["persisted"] is True
    assert out["samples_seen"] == 500 and out["ml_enabled"] is True
    assert "ml_baseline_retrain_triggered" in event_types(audit)

    detector.retrain_model.return_value = False
    detector.tier2 = SimpleNamespace(
        get_model_info=MagicMock(side_effect=RuntimeError("no model"))
    )
    audit.side_effect = RuntimeError("audit down")
    out = await anomaly.update_detection_baseline(current_user=USER)
    assert out["retrained"] is False and out["persisted"] is False
    detector.persist_model.assert_awaited_once()

    detector.retrain_model.side_effect = RuntimeError("sklearn")
    with pytest.raises(HTTPInternalError):
        await anomaly.update_detection_baseline(current_user=USER)


async def test_baseline_retrain_dispatched_to_worker(detector, monkeypatch):
    from api.core import worker_mode

    audit_mock(monkeypatch)
    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: True)
    detector._running = False
    detector.get_detection_stats.return_value = {
        "ml_enabled": True,
        "model_samples_seen": 77,
        "model_drift_psi": 0.1,
    }
    out = await anomaly.update_detection_baseline(current_user=USER)
    detector._publish_anomaly_control.assert_awaited_with("retrain")
    assert out["dispatched_to_worker"] is True
    assert out["retrained"] is None and out["samples_seen"] == 77
    detector.retrain_model.assert_not_awaited()


async def test_detection_config_from_config_and_live_filter(detector, monkeypatch):
    from api.core import worker_mode
    from api.detection import tier1

    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: False)
    mon = get_config().monitoring
    out = await anomaly.get_anomaly_detection_config(current_user=USER)
    assert out["detection_enabled"] is True
    assert out["ml"]["enabled"] is False
    assert out["ml"]["contamination"] == mon.ML_ANOMALY_CONTAMINATION
    assert out["tier1_thresholds"]["connections"] == tier1.TIER1_CONNECTIONS_THRESHOLD
    assert out["security_patterns"]["port_scan_threshold"] == (
        mon.ML_TIER1_UNIQUE_PORTS_THRESHOLD
    )

    detector.tier1 = SimpleNamespace(
        thresholds={"failed_logins": 3, "connections": 9},
        critical_multiplier=4.0,
        zscore_threshold=2.5,
    )
    out = await anomaly.get_anomaly_detection_config(current_user=USER)
    assert out["tier1_thresholds"]["connections"] == 9
    assert out["tier1_thresholds"]["critical_multiplier"] == 4.0
    assert out["security_patterns"]["brute_force_threshold"] == 3
    assert out["security_patterns"]["zscore_threshold"] == 2.5


async def test_detection_config_error(detector, monkeypatch):
    from api.core import worker_mode

    def _boom():
        raise RuntimeError("cfg")

    detector._running = False
    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", _boom)
    with pytest.raises(HTTPInternalError):
        await anomaly.get_anomaly_detection_config(current_user=USER)


async def test_generate_test_anomaly(detector, monkeypatch):
    cfg_cls = type(get_config())
    monkeypatch.setattr(cfg_cls, "debug_mode", property(lambda self: False))
    with pytest.raises(HTTPAuthorizationError):
        await anomaly.generate_test_anomaly("traffic_spike", current_user=USER)

    monkeypatch.setattr(cfg_cls, "debug_mode", property(lambda self: True))
    with pytest.raises(HTTPValidationError):
        await anomaly.generate_test_anomaly("bogus", current_user=USER)

    out = await anomaly.generate_test_anomaly("traffic_spike", current_user=USER)
    assert out["success"] is True and out["alert_id"].startswith("test_traffic_spike_")
    alert = detector._process_alert.await_args.args[0]
    assert alert.metadata["generated_by"] == "opsadmin"
    assert alert.severity is AnomalySeverity.MEDIUM

    detector._process_alert.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await anomaly.generate_test_anomaly("traffic_spike", current_user=USER)


def test_normalize_portscan_sources():
    assert anomaly._normalize_portscan_sources(" 10.0.0.1, 10.0.0.1 fe80::1 ") == (
        "10.0.0.1,fe80::1"
    )
    with pytest.raises(HTTPValidationError):
        anomaly._normalize_portscan_sources("10.0.0.0/24")
    many = ",".join(f"10.0.{i // 250}.{i % 250 + 1}" for i in range(65))
    with pytest.raises(HTTPValidationError):
        anomaly._normalize_portscan_sources(many)


@pytest.fixture
def ips_env(detector, monkeypatch):
    sec = get_config().security
    mon = get_config().monitoring
    for key in (
        "IPS_ENFORCEMENT_ZONES",
        "IPS_ENFORCEMENT_MODE",
        "IPS_AUTO_TYPES",
        "IPS_AUTO_CRITICAL",
        "IPS_AUTO_EXPIRE_HOURS",
        "IPS_REQUIRE_TIER_AGREEMENT",
    ):
        monkeypatch.setattr(sec, key, getattr(sec, key))
    for key in (
        "PORTSCAN_DETECTION_ENABLED",
        "BRUTE_FORCE_DETECTION_ENABLED",
        "PORTSCAN_ALLOW_SOURCES",
    ):
        monkeypatch.setattr(mon, key, getattr(mon, key))
    monkeypatch.setattr(sec, "IPS_ENFORCEMENT_MODE", "dry_run")
    written: dict[str, str] = {}
    persist = MagicMock(side_effect=written.update)
    monkeypatch.setattr(core_config, "_set_system_values", persist)
    from api.infrastructure.middleware.rate_limiting import redis_limiter
    from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

    limiter = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    monkeypatch.setattr(redis_limiter.redis_rate_limiter, "check_rate_limit", limiter)
    audit = audit_mock(monkeypatch)
    return SimpleNamespace(
        written=written,
        limiter=limiter,
        persist=persist,
        audit=audit,
        detector=detector,
    )


async def test_ips_config_read(ips_env):
    posture = await anomaly.get_ips_config(current_user=USER)
    assert posture["enforcement_mode"] == "dry_run"
    assert "traffic_spike" in posture["known_anomaly_types"]


async def test_ips_config_no_changes(ips_env):
    out = await anomaly.update_ips_config(anomaly.IpsConfigUpdate(), current_user=USER)
    assert out["changed"] == [] and ips_env.written == {}


async def test_ips_config_raise_to_auto(ips_env):
    body = anomaly.IpsConfigUpdate(
        enforcement_mode="AUTO",
        auto_types="traffic_spike, security_threat",
        auto_critical=False,
        auto_expire_hours=12,
        require_tier_agreement=False,
        portscan_detection_enabled=False,
        bruteforce_detection_enabled=True,
        portscan_allow_sources="192.168.1.5",
    )
    out = await anomaly.update_ips_config(body, current_user=USER)
    assert out["changed"] == [
        "IPS_ENFORCEMENT_MODE",
        "IPS_AUTO_TYPES",
        "IPS_AUTO_CRITICAL",
        "IPS_AUTO_EXPIRE_HOURS",
        "IPS_REQUIRE_TIER_AGREEMENT",
    ]
    assert ips_env.written == {
        "IPS_ENFORCEMENT_MODE": "auto",
        "IPS_AUTO_TYPES": "traffic_spike,security_threat",
        "IPS_AUTO_CRITICAL": "false",
        "IPS_AUTO_EXPIRE_HOURS": "12",
        "IPS_REQUIRE_TIER_AGREEMENT": "false",
        "PORTSCAN_DETECTION_ENABLED": "false",
        "BRUTE_FORCE_DETECTION_ENABLED": "true",
        "PORTSCAN_ALLOW_SOURCES": "192.168.1.5",
    }
    assert get_config().security.IPS_ENFORCEMENT_MODE == "auto"
    assert out["config"]["auto_expire_hours"] == 12
    assert out["config"]["portscan_allow_sources"] == ["192.168.1.5"]
    ips_env.limiter.assert_awaited_once()
    ips_env.persist.assert_called_once_with(ips_env.written)
    control = ips_env.detector._publish_anomaly_control.await_args
    assert control.args == ("apply_config",)
    assert control.kwargs["values"]["IPS_AUTO_EXPIRE_HOURS"] == 12
    assert event_types(ips_env.audit) == ["ips_config_updated"]
    assert ips_env.audit.await_args.kwargs["severity"] == "critical"


async def test_ips_config_validation(ips_env):
    for body in (
        anomaly.IpsConfigUpdate(enforcement_mode="yolo"),
        anomaly.IpsConfigUpdate(auto_types="traffic_spike,nonsense"),
        anomaly.IpsConfigUpdate(auto_expire_hours=0),
        anomaly.IpsConfigUpdate(portscan_allow_sources="not-an-ip"),
    ):
        with pytest.raises(HTTPValidationError):
            await anomaly.update_ips_config(body, current_user=USER)
    assert ips_env.written == {}


async def test_ips_config_rate_limited_mode_flip(ips_env, monkeypatch):
    import time

    from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

    ips_env.limiter.return_value = (
        RateLimitStatus.BLOCKED,
        {"reset_at": time.time() + 20},
    )
    with pytest.raises(HTTPRateLimitError):
        await anomaly.update_ips_config(
            anomaly.IpsConfigUpdate(enforcement_mode="off"), current_user=USER
        )
    assert ips_env.written == {}


async def test_ips_config_side_effect_failures(ips_env, monkeypatch):
    ips_env.detector._publish_anomaly_control.side_effect = RuntimeError("no worker")
    ips_env.audit.side_effect = RuntimeError("no audit")
    out = await anomaly.update_ips_config(
        anomaly.IpsConfigUpdate(auto_critical=True), current_user=USER
    )
    assert out["changed"] == ["IPS_AUTO_CRITICAL"]
    assert ips_env.written == {"IPS_AUTO_CRITICAL": "true"}

    def _ro(values):
        raise OSError("read-only fs")

    monkeypatch.setattr(core_config, "_set_system_values", _ro)
    before = anomaly._current_ips_posture()
    with pytest.raises(HTTPInternalError):
        await anomaly.update_ips_config(
            anomaly.IpsConfigUpdate(
                auto_expire_hours=2, portscan_detection_enabled=False
            ),
            current_user=USER,
        )
    assert anomaly._current_ips_posture() == before


async def test_ips_config_read_error(monkeypatch):
    def _boom():
        raise RuntimeError

    monkeypatch.setattr(anomaly, "_current_ips_posture", _boom)
    with pytest.raises(HTTPInternalError):
        await anomaly.get_ips_config(current_user=USER)


async def test_list_ips_blocked(monkeypatch):
    from api.devices import identity
    from api.network.firewall import FirewallAction, firewall_manager

    t0 = datetime(2026, 10, 13, 9, 0, tzinfo=UTC)
    rules = [
        SimpleNamespace(
            created_by="ips_enforcer",
            action=FirewallAction.DROP,
            source_mac="AA:BB:CC:DD:EE:01",
            rule_id="r1",
            created_at=t0,
            expires_at=t0 + timedelta(hours=1),
        ),
        SimpleNamespace(
            created_by="ips_enforcer",
            action=FirewallAction.DROP,
            source_mac="bad-mac",
            rule_id="r2",
            created_at=t0 + timedelta(minutes=5),
            expires_at=None,
        ),
        SimpleNamespace(
            created_by="admin",
            action=FirewallAction.DROP,
            source_mac="aa:bb:cc:dd:ee:03",
            rule_id="r3",
            created_at=None,
            expires_at=None,
        ),
    ]
    monkeypatch.setattr(
        firewall_manager, "get_active_rules", AsyncMock(return_value=rules)
    )

    async def _resolve(macs):
        list(macs)
        return {
            "aa:bb:cc:dd:ee:01": SimpleNamespace(
                name="TV", to_public_dict=lambda: {"name": "TV"}
            )
        }

    monkeypatch.setattr(identity, "resolve_identities", _resolve)
    out = await anomaly.list_ips_blocked_devices(current_user=USER)
    assert out["count"] == 2
    assert [b["rule_id"] for b in out["blocked"]] == ["r2", "r1"]
    tv = out["blocked"][1]
    assert tv["device_name"] == "TV" and tv["identity"] == {"name": "TV"}
    assert out["blocked"][0]["device_name"] is None

    async def _broken(macs):
        raise RuntimeError

    monkeypatch.setattr(identity, "resolve_identities", _broken)
    out = await anomaly.list_ips_blocked_devices(current_user=USER)
    assert all(b["device_name"] is None for b in out["blocked"])

    monkeypatch.setattr(
        firewall_manager, "get_active_rules", AsyncMock(side_effect=RuntimeError)
    )
    with pytest.raises(HTTPInternalError):
        await anomaly.list_ips_blocked_devices(current_user=USER)


async def test_release_ips_blocked(monkeypatch):
    from api.detection import enforcement_gate

    release = AsyncMock(
        return_value={
            "released": True,
            "target_zone": "guest",
            "actions": {"drop_removed": True},
        }
    )
    monkeypatch.setattr(enforcement_gate, "release_isolation", release)
    out = await anomaly.release_ips_blocked_device(
        " AA-BB-CC-DD-EE-01 ", target_zone=None, current_user=USER
    )
    assert out == {
        "success": True,
        "mac": "aa:bb:cc:dd:ee:01",
        "target_zone": "guest",
        "actions": {"drop_removed": True},
    }
    assert release.await_args.kwargs == {
        "reason": "admin_release",
        "actor": "opsadmin",
        "target_zone": None,
        "event_type": "ips_device_released",
    }
    with pytest.raises(HTTPValidationError):
        await anomaly.release_ips_blocked_device(
            "  ", target_zone=None, current_user=USER
        )


async def test_ips_zone_selection_validates_persists_and_reaches_worker(
    ips_env, monkeypatch
):
    from api.network.zones import zone_manager

    monkeypatch.setattr(
        zone_manager, "zones", {"iot": SimpleNamespace(zone_name="IoT")}
    )
    result = await anomaly.update_ips_config(
        anomaly.IpsConfigUpdate(enforcement_zones=["iot"]), current_user=USER
    )
    assert result["config"]["enforcement_zones"] == ["iot"]
    assert ips_env.written["IPS_ENFORCEMENT_ZONES"] == "iot"
    assert (
        ips_env.detector._publish_anomaly_control.await_args.kwargs["values"][
            "IPS_ENFORCEMENT_ZONES"
        ]
        == "iot"
    )
    before = dict(ips_env.written)
    with pytest.raises(Exception) as exc:
        await anomaly.update_ips_config(
            anomaly.IpsConfigUpdate(enforcement_zones=["missing"]), current_user=USER
        )
    assert exc.value.status_code == 422
    assert ips_env.written == before


@pytest.mark.parametrize(
    "status", [{"released": False}, {"released": True, "retry_pending": True}, {}]
)
async def test_release_ips_does_not_claim_unconfirmed_success(monkeypatch, status):
    from api.detection import enforcement_gate

    monkeypatch.setattr(
        enforcement_gate,
        "release_isolation",
        AsyncMock(return_value={"target_zone": "guest", "actions": {}, **status}),
    )
    out = await anomaly.release_ips_blocked_device(
        "aa:bb:cc:dd:ee:ff", target_zone=None, current_user=USER
    )
    assert out["success"] is False
