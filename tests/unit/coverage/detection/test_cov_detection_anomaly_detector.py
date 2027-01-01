from __future__ import annotations

import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from _cov_detection_helpers import FakeAudit, FakeZDB

import api.detection.anomaly_detector  # noqa: F401
from api.cache import invalidation as inv_mod
from api.core import worker_mode
from api.detection import enforcement_gate
from api.detection.tier1 import Tier1Evidence
from api.detection.tier2 import MLAnomalyResult
from api.infrastructure.logging import audit_logger as audit_mod

ad = sys.modules["api.detection.anomaly_detector"]


class FakeTier2:
    def __init__(self, results=None, info=None, drift=None, retrain=True):
        self.score_threshold = 0.0
        self.results = results or []
        self.learned: list = []
        self.info = info or {}
        self.drift = drift or {}
        self.retrain = retrain
        self.feedback: list[bool] = []
        self.saved: list[str] = []
        self.loaded: list[str] = []
        self.raise_on_score = False

    def learn_normal(self, events):
        self.learned.extend(events)

    async def score(self, events):
        if self.raise_on_score:
            raise RuntimeError("model broken")
        return self.results[: len(events)]

    def maybe_retrain(self):
        return self.retrain

    def get_drift_status(self):
        return self.drift

    def get_model_info(self):
        return self.info

    def record_feedback(self, *, false_positive):
        self.feedback.append(false_positive)

    def save(self, path):
        self.saved.append(path)
        return True

    def load(self, path):
        self.loaded.append(path)
        raise OSError("corrupt")


def _mode(monkeypatch, separate: bool):
    def fake_get(key, default=None, value_type=str):
        if key == "GADNET_WORKER_MODE":
            return "separate_process" if separate else "in_process"
        return default

    monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)


@pytest.fixture
def det(monkeypatch, tmp_path):
    db = FakeZDB()
    monkeypatch.setattr(ad, "db", db)
    audit = FakeAudit()
    monkeypatch.setattr(audit_mod, "audit_logger", audit)
    _mode(monkeypatch, separate=False)
    invalidations: list = []

    async def _inv(event, data):
        invalidations.append((event, data))

    monkeypatch.setattr(inv_mod.cache_invalidation_manager, "invalidate_on_event", _inv)

    async def _gate(alert):
        return {"action": "dry_run"}

    monkeypatch.setattr(enforcement_gate, "process", _gate)
    d = ad.EnhancedAnomalyDetector()
    d.tier2 = FakeTier2()
    d._behavioral_path = str(tmp_path / "beh.json")
    d._model_path = str(tmp_path / "model.joblib")
    d.db = db
    d.audit = audit
    d.invalidations = invalidations
    return d


def _ml(is_anomaly=True, score=-0.05, drivers=("connections",), evidence=None):
    return MLAnomalyResult(
        is_anomaly=is_anomaly,
        confidence=0.4,
        anomaly_score=score,
        features_used=10,
        model_version="v3.0",
        feature_drivers=list(drivers) if drivers is not None else None,
        feature_evidence=evidence,
        score_threshold=0.0,
    )


async def test_three_tier_routes_events_and_builds_alerts(det, monkeypatch):
    from api.core import config as cfg

    monkeypatch.setattr(cfg, "_get_system_value", lambda k, d=None, *a, **kw: d)
    verdicts = {
        "crit": (
            "critical",
            Tier1Evidence(rule="brute_force", summary="12 fails from 10.0.0.9"),
        ),
        "sus1": ("suspicious", None),
        "sus2": ("suspicious", Tier1Evidence(rule="zscore_outlier", summary="z=4")),
        "sus3": ("suspicious", None),
        "sus4": ("suspicious", None),
        "norm": ("normal", None),
    }
    monkeypatch.setattr(det.tier1, "classify", lambda e: verdicts[e["k"]])
    det.tier2.results = [
        _ml(score=-0.5),
        _ml(score=-0.05),
        _ml(drivers=("hour", "zone")),
        _ml(is_anomaly=False),
    ]
    events = [
        {"k": "crit", "source_ip": "10.0.0.9", "event_type": "failed_login"},
        {"k": "sus1", "source_ip": "10.0.0.9", "event_type": "failed_login"},
        {"k": "sus2", "source_ip": "10.0.0.7", "event_type": "metric"},
        {"k": "sus3"},
        {"k": "sus4"},
        {"k": "norm"},
    ]
    alerts = await det._process_with_3tier(events)
    assert [a.source for a in alerts] == ["tier1_critical", "tier2_ml", "tier2_ml"]
    crit, high, med = alerts
    assert crit.severity is ad.AnomalySeverity.CRITICAL
    assert crit.type is ad.AnomalyType.SECURITY_THREAT
    assert crit.metadata["technique_id"] == "T1110"
    assert crit.description == "Brute force: 12 fails from 10.0.0.9"
    assert high.severity is ad.AnomalySeverity.HIGH
    assert high.metadata["tier1_confirmation"] is True
    assert med.severity is ad.AnomalySeverity.MEDIUM
    assert med.metadata["tier1_confirmation"] is False
    assert med.metadata["tier1"]["rule"] == "zscore_outlier"
    assert det.stats["tier1_critical"] == 1
    assert det.stats["tier1_suspicious"] == 4
    assert det.stats["tier1_normal"] == 1
    assert det.stats["tier2_context_only_suppressed"] == 1
    assert det.stats["tier2_normal"] == 1
    assert det.tier2.learned == [events[-1], events[-2]]
    assert crit.id != high.id


async def test_three_tier_ml_failure_degrades(det, monkeypatch):
    monkeypatch.setattr(det.tier1, "classify", lambda e: ("suspicious", None))
    det.tier2.raise_on_score = True
    assert await det._process_with_3tier([{"x": 1}]) == []

    def _boom(e):
        raise RuntimeError("tier1")

    monkeypatch.setattr(det.tier1, "classify", _boom)
    assert await det._process_with_3tier([{"x": 1}]) == []


async def test_unassessed_events_are_not_counted_or_learned_as_normal(det, monkeypatch):
    monkeypatch.setattr(det.tier1, "classify", lambda e: ("suspicious", None))
    det.tier2.results = [_ml(is_anomaly=False) for _ in range(3)]
    for result, status in zip(det.tier2.results, ("warming_up", "error", "invalid")):
        result.assessment_status = status
    assert await det._process_with_3tier([{"k": i} for i in range(3)]) == []
    assert det.stats["tier2_normal"] == 0
    assert det.stats["tier2_warming_up"] == 1
    assert det.stats["tier2_error"] == 1
    assert det.tier2.learned == []


def test_alert_subject_and_descriptions(det):
    router = det._build_alert_subject({"zone": "management"})
    assert router == {"kind": "router", "label": "router", "zone": "management"}
    dev = det._build_alert_subject(
        {"ip_address": "10.0.0.2", "mac_address": "aa", "device_type": "camera"}
    )
    assert dev["label"] == "aa" and dev["ip"] == "10.0.0.2"
    assert dev["device_type"] == "camera"

    a = det._create_alert_from_event(
        {"metric_name": "cpu_usage", "zone": "management"},
        ad.AnomalySeverity.LOW,
        0.1,
        "tier1_critical",
    )
    assert a.description == "TIER1_CRITICAL: cpu_usage anomaly detected on the router"
    assert "technique_id" not in a.metadata

    md = {
        "subject": {"kind": "device", "label": "cam"},
        "feature_evidence": [
            {
                "feature": "connections",
                "observed": 9,
                "baseline_mean": 2,
                "baseline_std": 1,
                "sigma": 7,
            },
            {"feature": "broken"},
        ],
        "anomaly_score": -0.2,
        "score_threshold": 0.0,
    }
    text = det._build_alert_description("tier2_ml", "metric", md)
    assert text.startswith(
        "ML outlier (score -0.20, alerts below 0.00): Active connections 9 vs usual 2"
    )
    assert text.endswith(" on cam")
    md2 = {
        "feature_evidence": [{"feature": "x"}],
        "feature_drivers": ["bandwidth"],
        "anomaly_score": 0.3,
    }
    assert det._build_alert_description("tier2_ml", "metric", md2) == (
        "ML anomaly in metric: unusual bandwidth (score 0.30)"
    )
    assert (
        det._describe_tier2(
            {
                "feature_evidence": [
                    {
                        "feature": "f",
                        "observed": 1,
                        "baseline_mean": 1,
                        "baseline_std": 0,
                        "sigma": 0,
                    }
                ]
            }
        )
        == "ML outlier: f 1 vs usual 1 (deviation 0.0)"
    )
    assert det._describe_tier1({"rule": "custom"}) == "custom"


async def test_process_alert_stores_indexes_and_rate_limits_logs(det, monkeypatch):
    def mk(sev):
        return det._create_alert_from_event(
            {"source_ip": "10.0.0.3", "metric_name": "m"}, sev, 0.5, "tier2_ml"
        )

    for sev in (
        ad.AnomalySeverity.MEDIUM,
        ad.AnomalySeverity.MEDIUM,
        ad.AnomalySeverity.HIGH,
        ad.AnomalySeverity.LOW,
        ad.AnomalySeverity.CRITICAL,
    ):
        await det._process_alert(mk(sev))
    assert len(det.active_alerts) == 5
    rec = next(iter(det.db.data.values()))
    assert rec["metadata"]["enforcement"] == {"action": "dry_run"}
    assert det.db.ttls and set(det.db.ttls.values()) == {86400 * 7}
    assert len(det.db.zsets[ad.INDEX_ANOMALY_ALERT]) == 5
    assert det._log_suppressed_count["network_anomaly:medium"] == 1
    assert det.invalidations[0][0] == "anomaly_detected"

    async def _gate_boom(alert):
        raise RuntimeError("gate")

    monkeypatch.setattr(enforcement_gate, "process", _gate_boom)
    det.db.fail_on.add("set")
    a = mk(ad.AnomalySeverity.LOW)
    await det._process_alert(a)
    assert a.id in det.active_alerts
    assert "enforcement" not in a.metadata


async def test_process_alert_skips_index_when_storage_rejects_write(det, monkeypatch):
    async def reject_write(*args, **kwargs):
        return False

    monkeypatch.setattr(det.db, "set", reject_write)
    alert = det._create_alert_from_event(
        {"source_ip": "10.0.0.3", "metric_name": "m"},
        ad.AnomalySeverity.LOW,
        0.5,
        "tier2_ml",
    )
    await det._process_alert(alert)

    assert alert.id in det.active_alerts
    assert ad.INDEX_ANOMALY_ALERT not in det.db.zsets
    assert det.invalidations[0][0] == "anomaly_detected"


async def test_cleanup_prunes_old_and_caps(det):
    now = datetime.now(UTC)

    def mk(i, detected, resolved=False, resolved_at=None):
        return ad.AnomalyAlert(
            id=f"a{i}",
            type=ad.AnomalyType.NETWORK_ANOMALY,
            severity=ad.AnomalySeverity.LOW,
            confidence=0.1,
            description="",
            detected_at=detected,
            source="s",
            metadata={},
            resolved=resolved,
            resolved_at=resolved_at,
        )

    det.active_alerts = {
        "a0": mk(0, now - timedelta(days=8)),
        "a1": mk(1, now, True, now - timedelta(hours=25)),
        "a2": mk(2, now, True, now),
    }
    for i in range(3, 1005):
        det.active_alerts[f"a{i}"] = mk(i, now - timedelta(seconds=i))
    det.alert_history = [mk(0, now)] * 1200
    det.db.zsets[ad.INDEX_ANOMALY_ALERT] = {"old": 1.0, "new": now.timestamp()}
    await det._cleanup_old_alerts()
    assert "a0" not in det.active_alerts and "a1" not in det.active_alerts
    assert len(det.active_alerts) == 1000
    assert "a2" in det.active_alerts
    assert len(det.alert_history) == 1000
    assert det.db.zsets[ad.INDEX_ANOMALY_ALERT] == {"new": now.timestamp()}


async def test_collect_metrics_security_events_and_volumetric(det, monkeypatch):
    from api.cache import advanced_cache as ac_mod

    now = datetime.now(UTC)
    status = {
        "last_updated": now.isoformat(),
        "system_stats": {"cpu_usage": 50, "memory_percent": 25},
        "network_stats": {
            "total_bandwidth_in": 2 * 1024 * 1024,
            "active_connections": 7,
            "interfaces": [{"errors": 2}, {"errors": 3}],
        },
    }

    async def _get(key):
        return status if key == "network:router_status:current" else None

    monkeypatch.setattr(ad.advanced_cache, "get", _get)
    assert "router_rx_mibps" not in await det._collect_network_metrics()
    status["last_updated"] = (now + timedelta(seconds=1)).isoformat()
    status["network_stats"]["total_bandwidth_in"] = 4 * 1024 * 1024
    det.db.data["e1"] = {
        "timestamp": now.isoformat(),
        "event_type": "failed_login",
        "source_ip": "10.0.0.4",
    }
    det.db.data["e2"] = {"timestamp": (now - timedelta(hours=1)).isoformat()}
    det.db.data["e3"] = {"no": "ts"}
    from api.infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

    det.db.zsets[AUDIT_INDEX_SECURITY] = {"e1": 9e30, "e2": 9e30, "e3": 9e30}

    from api.detection import volumetric

    monkeypatch.setattr(
        volumetric,
        "drain_volumetric_events",
        lambda: [{"event_type": "volumetric_flood", "source_ip": "10.0.0.200"}],
    )
    from api.network.traffic_accounting import classify

    monkeypatch.setattr(classify, "own_addresses", lambda: frozenset({"10.0.0.200"}))

    async def _ident(ip, keys):
        return (
            {"mac": "aa:bb", "device_type": "camera", "zone": "iot", "hostname": "cam"}
            if ip == "10.0.0.4"
            else None
        )

    monkeypatch.setattr(det, "_identity_for_ip", _ident)
    events = await det._collect_all_events()
    metrics = {e["metric_name"]: e for e in events if e.get("event_type") == "metric"}
    assert metrics["connections"]["value"] == 7
    assert metrics["connections"]["connections"] == 7
    assert metrics["router_rx_mibps"]["bandwidth"] == pytest.approx(2.0)
    assert metrics["interface_errors"]["packet_loss"] == 5
    assert metrics["cpu_usage"]["value"] == pytest.approx(0.5)
    sec = [e for e in events if e.get("event_type") == "failed_login"]
    assert len(sec) == 1
    assert sec[0]["device_type"] == "camera" and sec[0]["source_mac"] == "aa:bb"
    assert sec[0]["zone"] == "iot"
    assert not any(e.get("source_ip") == "10.0.0.200" for e in events)
    assert not any(
        e.get("metric_name") == "router_rx_mibps"
        for e in await det._collect_all_events()
    )
    status["last_updated"] = (now + timedelta(seconds=2)).isoformat()
    status["network_stats"]["total_bandwidth_in"] = 1
    assert "router_rx_mibps" not in await det._collect_network_metrics()


async def test_collectors_fail_soft(det, monkeypatch):
    async def _boom(key):
        raise RuntimeError("cache")

    monkeypatch.setattr(ad.advanced_cache, "get", _boom)
    assert await det._collect_network_metrics() is None
    det.db.fail_on.add("zrevrangebyscore")
    assert await det._collect_security_events() == []
    det.db.fail_on.clear()
    assert await det._collect_security_events() == []

    from api.network.traffic_accounting import classify

    def _own():
        raise OSError("no ifaces")

    monkeypatch.setattr(classify, "own_addresses", _own)
    ev = [{"source_ip": "1.2.3.4"}]
    assert det._drop_router_own_events(ev) == ev
    monkeypatch.setattr(classify, "own_addresses", lambda: frozenset())
    assert det._drop_router_own_events(ev) == ev


async def test_identity_for_ip_mapping(det, monkeypatch):
    from api.devices import identity as id_mod

    async def _res(ip):
        if ip == "none":
            return None
        if ip == "boom":
            raise RuntimeError("x")
        if ip == "anon":
            return SimpleNamespace(
                mac=None,
                device_type="unknown",
                name_source="unnamed",
                name=ip,
                zone=None,
                os=None,
            )
        return SimpleNamespace(
            mac="aa",
            device_type="phone",
            name_source="custom",
            name="Phone",
            zone="trusted",
            os="android",
        )

    monkeypatch.setattr(id_mod, "resolve_identity_by_ip", _res)
    assert await det._identity_for_ip("none", None) is None
    assert await det._identity_for_ip("boom", None) is None
    assert await det._identity_for_ip("anon", None) is None
    assert await det._identity_for_ip("10.0.0.5", None) == {
        "mac": "aa",
        "device_type": "phone",
        "hostname": "Phone",
        "zone": "trusted",
        "os": "android",
    }


async def test_enrichment_copies_ip_and_skips_unknown(det, monkeypatch):
    calls = []

    async def _ident(ip, keys):
        calls.append(ip)

    monkeypatch.setattr(det, "_identity_for_ip", _ident)
    events = [
        {"ip_address": "10.0.0.8"},
        {"ip_address": "10.0.0.8"},
        {"source_ip": "127.0.0.1"},
        {},
    ]
    await det._enrich_events_with_device_identity(events)
    assert events[0]["source_ip"] == "10.0.0.8"
    assert calls == ["10.0.0.8"]


async def test_detection_cycle_end_to_end(det, monkeypatch):
    processed = []

    async def _events():
        return [{"metric_name": "m"}]

    async def _three(events):
        return [
            det._create_alert_from_event(events[0], ad.AnomalySeverity.LOW, 0.1, "t")
        ]

    async def _proc(alert):
        processed.append(alert)

    monkeypatch.setattr(det, "_collect_all_events", _events)
    monkeypatch.setattr(det, "_process_with_3tier", _three)
    monkeypatch.setattr(det, "_process_alert", _proc)
    await det._run_detection_cycle()
    assert len(processed) == 1

    async def _fail():
        raise RuntimeError("boom")

    monkeypatch.setattr(det, "_collect_all_events", _fail)
    await det._run_detection_cycle()


async def test_detection_loop_runs_cycles_and_periodic_save(det, monkeypatch):
    cycles = []
    saves = []
    real_sleep = asyncio.sleep

    async def _sleep(_s):
        await real_sleep(0)

    async def _cycle():
        cycles.append(1)
        if len(cycles) == 2:
            raise RuntimeError("one bad cycle")
        if len(cycles) >= 4:
            det._running = False

    async def _save(path):
        saves.append(path)
        raise OSError("disk")

    monkeypatch.setattr(ad.asyncio, "sleep", _sleep)
    monkeypatch.setattr(det, "_run_detection_cycle", _cycle)
    monkeypatch.setattr(det.behavioral_analyzer, "save", _save)
    det._behavioral_save_interval_cycles = 1
    det._running = True
    await det._detection_loop()
    assert len(cycles) == 4
    assert len(saves) == 3


async def test_start_and_stop_lifecycle(det, monkeypatch):
    started = asyncio.Event()

    async def _loop():
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(det, "_detection_loop", _loop)
    await det.behavioral_analyzer.save(det._behavioral_path)
    await det.start()
    await started.wait()
    assert det._running is True
    assert det.tier2.loaded == [det._model_path]
    await det.stop()
    assert det._running is False
    assert det._detection_task.cancelled()
    assert det.tier2.saved == [det._model_path]


async def test_start_stop_tolerate_behavioral_errors(det, monkeypatch):
    async def _boom(path):
        raise RuntimeError("x")

    async def _loop():
        return None

    monkeypatch.setattr(det.behavioral_analyzer, "load", _boom)
    monkeypatch.setattr(det.behavioral_analyzer, "save", _boom)
    monkeypatch.setattr(det, "_detection_loop", _loop)
    await det.start()
    await det.stop()
    assert det._running is False


async def test_retrain_drift_and_staleness(det):
    det._staleness_hours = 24
    det.tier2.drift = {"drift_detected": True, "drift_psi": 0.4, "threshold": 0.2}
    det.tier2.info = {"model_age_hours": 30, "samples_seen": 5}
    assert await det.retrain_model() is True
    assert [a.source for a in det.active_alerts.values()] == ["tier2_stale"]
    assert det.stats["model_drift_alerts"] == 1
    assert {"ml_model_drift", "ml_model_stale"} <= set(det.audit.events())
    assert all(f"anomaly_alert:{i}" in det.db.data for i in det.active_alerts)

    det.tier2.drift = {}
    det.tier2.info = {"model_age_hours": 40}
    await det.retrain_model()
    assert sum(a.source == "tier2_stale" for a in det.active_alerts.values()) == 1
    det.tier2.info = {"model_age_hours": 60}
    await det.retrain_model()
    assert sum(a.source == "tier2_stale" for a in det.active_alerts.values()) == 2
    det.tier2.info = {"model_age_hours": 1}
    await det.retrain_model()
    assert det._last_staleness_alert_age is None
    assert await det.get_active_alerts() == []
    det.tier2.info = {"model_age_hours": "n/a"}
    await det._check_model_staleness()


async def test_retrain_contains_signal_errors(det, monkeypatch):
    def _boom():
        raise RuntimeError("x")

    det.tier2.get_drift_status = _boom
    det.tier2.get_model_info = _boom
    assert await det.retrain_model() is True
    det.tier2 = None
    assert await det.retrain_model() is False
    assert await det.persist_model() is False
    await det._check_model_staleness()


async def test_persist_model_error_returns_false(det):
    def _boom(path):
        raise OSError("ro")

    det.tier2.save = _boom
    assert await det.persist_model() is False


async def test_feedback_in_process(det):
    assert await det.record_anomaly_feedback("nope", false_positive=True) is False
    a = det._create_alert_from_event(
        {"metric_name": "m"}, ad.AnomalySeverity.LOW, 0.1, "tier2_ml"
    )
    det.alert_history.append(a)
    assert await det.record_anomaly_feedback(a.id, false_positive=True) is True
    assert det.tier2.feedback == [True]
    assert "ml_alert_feedback" in det.audit.events()
    det.tier2 = None
    assert await det.record_anomaly_feedback(a.id, false_positive=False) is False


async def test_resolve_alert_in_process(det):
    assert await det.resolve_alert("missing") is False
    a = det._create_alert_from_event(
        {"metric_name": "m"}, ad.AnomalySeverity.LOW, 0.1, "s"
    )
    det.active_alerts[a.id] = a
    assert await det.resolve_alert(a.id) is True
    stored = det.db.data[f"anomaly_alert:{a.id}"]
    assert stored["resolved"] is True and stored["resolved_at"]
    b = det._create_alert_from_event(
        {"metric_name": "m"}, ad.AnomalySeverity.LOW, 0.1, "s"
    )
    det.active_alerts[b.id] = b
    det.db.fail_on.add("set")
    assert await det.resolve_alert(b.id) is True
    assert b.resolved


async def test_active_alerts_and_stats_in_process(det):
    for sev in (ad.AnomalySeverity.LOW, ad.AnomalySeverity.HIGH):
        a = det._create_alert_from_event({"metric_name": "m"}, sev, 0.1, "s")
        det.active_alerts[a.id] = a
        det.alert_history.append(a)
    list(det.active_alerts.values())[0].resolved = True
    high = await det.get_active_alerts(ad.AnomalySeverity.HIGH)
    assert [a.severity for a in high] == [ad.AnomalySeverity.HIGH]
    assert len(await det.get_active_alerts()) == 1
    det.tier2.info = {
        "trained_on_real": True,
        "samples_seen": 50,
        "model_age_hours": 100,
        "score_distribution": {"mean": -0.1, "count": 5, "p50": 0, "p95": 1},
        "score_latency_distribution": {"p50_ms": 1, "p95_ms": 2},
        "feedback_false_positives": 1,
        "feedback_true_positives": 3,
    }
    s = await det.get_detection_stats()
    assert s["active_alerts"] == 1 and s["resolved_alerts"] == 1
    assert s["active_severity_distribution"] == {"high": 1}
    assert s["model_trained"] is True and s["model_stale"] is True
    assert s["feedback_rate"] == 0.25
    assert s["model_score_samples"] == 5
    assert s["system_status"] == "stopped"
    det.tier2.info = None
    assert await det.get_detection_stats() == {}


async def test_analyze_current_state_in_process(det, monkeypatch):
    async def _none():
        return None

    monkeypatch.setattr(det, "_collect_network_metrics", _none)
    assert (await det.analyze_current_state())["cpu_anomaly_score"] == 0.0

    async def _m():
        return {
            "cpu_usage": 100.0,
            "memory_usage": 0.5,
            "router_rx_mibps": 1,
            "connection_count": 2,
        }

    monkeypatch.setattr(det, "_collect_network_metrics", _m)
    for v in range(1, 11):
        det.statistical_analyzer.add_data_point("cpu_usage", float(v))
    for i in range(12):
        det.active_alerts[f"x{i}"] = det._create_alert_from_event(
            {"event_type": "failed_login"},
            ad.AnomalySeverity.CRITICAL,
            1,
            "tier1_critical",
        )
    st = await det.analyze_current_state()
    assert st["cpu_anomaly_score"] == 1.0
    assert st["security_anomaly_score"] == 1.0
    assert st["memory_anomaly_score"] == 0.0

    async def _boom():
        raise RuntimeError("x")

    monkeypatch.setattr(det, "_collect_network_metrics", _boom)
    assert (await det.analyze_current_state())["network_anomaly_score"] == 0.0


async def test_web_side_reads_snapshots_and_redis(det, monkeypatch):
    _mode(monkeypatch, separate=True)
    det._running = False
    empty = await det.analyze_current_state()
    assert empty["cpu_anomaly_score"] == 0.0
    det.db.data[ad.ANOMALY_STATE_SNAPSHOT_KEY] = {"cpu_anomaly_score": 0.7}
    assert (await det.analyze_current_state())["cpu_anomaly_score"] == 0.7

    now = datetime.now(UTC)
    det.db.data["anomaly_alert:a"] = {
        "id": "a",
        "type": "network_anomaly",
        "severity": "high",
        "detected_at": now.isoformat(),
        "resolved_at": now.isoformat(),
        "resolved": True,
    }
    det.db.data["anomaly_alert:b"] = {
        "id": "b",
        "type": "network_anomaly",
        "severity": "low",
        "detected_at": (now - timedelta(minutes=1)).isoformat(),
    }
    det.db.data["anomaly_alert:bad"] = {"id": "bad", "type": "nope"}
    det.db.zsets[ad.INDEX_ANOMALY_ALERT] = {
        "anomaly_alert:a": 3,
        "anomaly_alert:b": 2,
        "anomaly_alert:bad": 1,
        "anomaly_alert:gone": 0.5,
    }
    alerts = await det.get_active_alerts()
    assert [a.id for a in alerts] == ["b"]
    stored = await det._load_alerts_from_redis(None, 10)
    assert [a.id for a in stored] == ["a", "b"]
    assert stored[0].resolved_at is not None
    assert [a.id for a in await det.get_active_alerts(ad.AnomalySeverity.LOW)] == ["b"]
    det.db.fail_on.add("mget")
    assert await det.get_active_alerts() == []
    det.db.fail_on.clear()
    det.db.zsets.clear()
    assert await det.get_active_alerts() == []


async def test_web_side_resolve_and_feedback_forward_to_worker(det, monkeypatch):
    _mode(monkeypatch, separate=True)
    det._running = False
    assert await det.resolve_alert("x") is False
    assert await det.record_anomaly_feedback("x", false_positive=True) is False
    det.db.data["anomaly_alert:x"] = {
        "id": "x",
        "detected_at": datetime.now(UTC).isoformat(),
    }
    assert await det.resolve_alert("x") is True
    assert det.db.data["anomaly_alert:x"]["resolved"] is True
    assert await det.record_anomaly_feedback("x", false_positive=True) is True
    msgs = [json.loads(p) for _c, p in det.db.published]
    assert [m["action"] for m in msgs] == ["resolve", "feedback"]
    assert msgs[1]["false_positive"] is True
    det.db.fail_on.add("set")
    det.db.data["anomaly_alert:y"] = {
        "id": "y",
        "detected_at": datetime.now(UTC).isoformat(),
    }
    assert await det.resolve_alert("y") is True
    assert len(det.db.published) == 3


async def test_control_publish_without_client_is_noop(det, monkeypatch):
    monkeypatch.setattr(ad, "db", SimpleNamespace())
    assert det._control_client() is None
    await det._publish_anomaly_control("resolve", "x")

    class _Bad:
        async def publish(self, *a):
            raise RuntimeError("down")

    monkeypatch.setattr(
        ad, "db", SimpleNamespace(redis_backend=SimpleNamespace(client=_Bad()))
    )
    await det._publish_anomaly_control("resolve", "x")


async def test_worker_side_publishes_snapshots(det, monkeypatch):
    _mode(monkeypatch, separate=True)
    det._running = True
    s = await det.get_detection_stats()
    assert s["system_status"] == "running"
    assert det.db.data[ad.ANOMALY_STATS_SNAPSHOT_KEY] == s
    assert ad.ANOMALY_STATE_SNAPSHOT_KEY in det.db.data
    det._running = False
    assert await det.get_detection_stats() == s


async def test_apply_config_in_worker(monkeypatch):
    from api.core.config import get_config
    from api.detection import auth_failures, portscan_tail

    cfg = get_config()
    monkeypatch.setattr(
        cfg.security, "IPS_ENFORCEMENT_MODE", cfg.security.IPS_ENFORCEMENT_MODE
    )
    monkeypatch.setattr(
        cfg.monitoring,
        "PORTSCAN_DETECTION_ENABLED",
        cfg.monitoring.PORTSCAN_DETECTION_ENABLED,
    )
    monkeypatch.setattr(
        cfg.monitoring,
        "BRUTE_FORCE_DETECTION_ENABLED",
        cfg.monitoring.BRUTE_FORCE_DETECTION_ENABLED,
    )
    reconf = []

    async def _rp():
        reconf.append("portscan")

    async def _rb():
        reconf.append("brute")

    monkeypatch.setattr(portscan_tail.portscan_producer, "reconfigure", _rp)
    monkeypatch.setattr(auth_failures.brute_force_producer, "reconfigure", _rb)
    applied = await ad._apply_config_in_worker(
        {
            "IPS_ENFORCEMENT_MODE": "enforce",
            "PORTSCAN_DETECTION_ENABLED": False,
            "BRUTE_FORCE_DETECTION_ENABLED": False,
            "JWT_SECRET_KEY": "pwned",
        }
    )
    assert applied == [
        "IPS_ENFORCEMENT_MODE",
        "PORTSCAN_DETECTION_ENABLED",
        "BRUTE_FORCE_DETECTION_ENABLED",
    ]
    assert cfg.security.IPS_ENFORCEMENT_MODE == "enforce"
    assert reconf == ["portscan", "brute"]
    assert await ad._apply_config_in_worker({}) == []


async def test_control_subscriber_dispatches_and_reconnects(monkeypatch):
    actions = []

    class _Det:
        async def retrain_model(self):
            actions.append("retrain")
            return True

        async def persist_model(self):
            actions.append("persist")

        async def resolve_alert(self, aid):
            actions.append(("resolve", aid))

        async def record_anomaly_feedback(self, aid, *, false_positive):
            actions.append(("fb", aid, false_positive))

    async def _apply(values):
        actions.append(("cfg", values))

    monkeypatch.setattr(ad, "anomaly_detector", _Det())
    monkeypatch.setattr(ad, "_apply_config_in_worker", _apply)

    msgs = [
        {"data": json.dumps({"action": "apply_config", "values": {"A": 1}}).encode()},
        {"data": json.dumps({"action": "retrain"})},
        {"data": json.dumps({"action": "resolve"})},
        {"data": json.dumps({"action": "resolve", "id": "a1"})},
        {"data": json.dumps({"action": "feedback", "id": "a2", "false_positive": 1})},
        {"data": "not json"},
    ]

    class _PubSub:
        def __init__(self, n):
            self.n = n
            self.closed = False

        async def subscribe(self, ch):
            if self.n == 0:
                raise ConnectionError("first connect fails")

        async def aclose(self):
            raise RuntimeError("aclose unsupported")

        async def close(self):
            self.closed = True

    pubsubs = []
    clients = iter([None, "ok", "ok"])

    class _Client:
        def pubsub(self):
            ps = _PubSub(len(pubsubs))
            pubsubs.append(ps)
            return ps

    def _cc():
        c = next(clients)
        return None if c is None else _Client()

    monkeypatch.setattr(
        ad.EnhancedAnomalyDetector, "_control_client", staticmethod(_cc)
    )

    async def _iter(pubsub):
        for m in msgs:
            yield m
        raise asyncio.CancelledError

    from api.core import pubsub_utils

    monkeypatch.setattr(pubsub_utils, "iter_pubsub_messages", _iter)
    sleeps = []
    real_sleep = asyncio.sleep

    async def _sleep(s):
        sleeps.append(s)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", _sleep)
    with pytest.raises(asyncio.CancelledError):
        await ad.anomaly_control_subscriber()
    assert sleeps == [1.0, 2.0]
    assert actions == [
        ("cfg", {"A": 1}),
        "retrain",
        "persist",
        ("resolve", "a1"),
        ("fb", "a2", True),
    ]
    assert all(p.closed for p in pubsubs)
