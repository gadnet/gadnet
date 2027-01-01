from __future__ import annotations

from unittest.mock import AsyncMock, patch

import numpy as np
import pytest

from api.detection.anomaly_detector import EnhancedAnomalyDetector
from api.detection.tier1 import (
    TIER1_FAILED_LOGINS_THRESHOLD,
    TIER1_UNIQUE_PORTS_THRESHOLD,
    FastPreFilter,
)

def _brute_force_event(ip: str = "192.168.1.50") -> dict:
    return {
        "event_type": "failed_login",
        "source_ip": ip,
        "metric_name": "failed_logins",
        "value": 1,
    }


def test_brute_force_evidence_carries_count_threshold_and_window():
    flt = FastPreFilter()
    verdict, evidence = "normal", None
    for _ in range(TIER1_FAILED_LOGINS_THRESHOLD + 1):
        verdict, evidence = flt.classify(_brute_force_event())

    assert verdict == "critical"
    assert evidence is not None
    assert evidence.rule == "brute_force"
    assert evidence.observed >= TIER1_FAILED_LOGINS_THRESHOLD
    assert evidence.threshold == float(TIER1_FAILED_LOGINS_THRESHOLD)
    assert evidence.window_seconds == 60
    assert evidence.detail["source"] == "192.168.1.50"
    assert "failed logins" in evidence.summary
    assert "192.168.1.50" in evidence.summary


def test_port_scan_evidence_carries_port_count_and_threshold():
    flt = FastPreFilter()
    verdict, evidence = flt.classify(
        {
            "event_type": "port_scan_attempt",
            "source_ip": "192.168.1.77",
            "unique_ports": 37,
        }
    )
    assert verdict == "critical"
    assert evidence.rule == "port_scan"
    assert evidence.observed == 37.0
    assert evidence.threshold == float(TIER1_UNIQUE_PORTS_THRESHOLD)
    assert "37" in evidence.summary


def test_threshold_breach_evidence_names_metric_and_both_thresholds():
    flt = FastPreFilter()
    verdict, evidence = flt.classify({"metric_name": "connections", "value": 5200})
    assert verdict == "critical"
    assert evidence.rule == "threshold_breach"
    assert evidence.metric == "connections"
    assert evidence.observed == 5200
    assert evidence.threshold == pytest.approx(5000)
    assert evidence.detail["base_threshold"] == pytest.approx(500)
    assert evidence.detail["multiplier"] == 10


def test_exfiltration_shape_evidence_carries_both_sides_of_the_correlation():
    flt = FastPreFilter()
    verdict, evidence = flt.classify(
        {
            "metric_name": "metric",
            "value": 1,
            "bandwidth_utilization": 0.94,
            "connection_count": 2,
            "source_ip": "192.168.1.30",
        }
    )
    assert verdict == "advisory"
    assert evidence.rule == "exfiltration_shape"
    assert evidence.observed == pytest.approx(0.94)
    assert evidence.threshold == pytest.approx(0.8)
    assert evidence.detail["connections"] == 2
    assert evidence.detail["connections_ceiling"] == 5


def test_zscore_evidence_reaches_tier2_with_baseline_numbers():
    flt = FastPreFilter()
    for _ in range(15):
        flt.classify({"metric_name": "latency", "value": 10.0})
        flt.classify({"metric_name": "latency", "value": 11.0})

    verdict, evidence = flt.classify({"metric_name": "latency", "value": 900.0})
    assert verdict == "suspicious"
    assert evidence is not None
    assert evidence.rule == "zscore_outlier"
    assert evidence.detail["z_score"] > 3.0
    assert "baseline_mean" in evidence.detail
    assert "baseline_stdev" in evidence.detail
    assert evidence.detail["sample_count"] >= 10


def test_normal_events_carry_no_evidence():
    flt = FastPreFilter()
    verdict, evidence = flt.classify({"metric_name": "cpu_usage", "value": 0.1})
    assert verdict == "normal"
    assert evidence is None


def test_quick_filter_verdicts_are_unchanged():
    flt = FastPreFilter()
    assert flt.quick_filter({"metric_name": "cpu_usage", "value": 9.8}) == "critical"
    assert flt.quick_filter({"metric_name": "cpu_usage", "value": 0.1}) == "normal"


def test_subject_prefers_hostname_then_mac_then_ip():
    build = EnhancedAnomalyDetector._build_alert_subject
    assert build({"source_ip": "10.0.0.5"})["label"] == "10.0.0.5"
    assert build({"source_ip": "10.0.0.5", "source_mac": "aa:bb"})["label"] == "aa:bb"
    assert (
        build({"source_ip": "10.0.0.5", "source_mac": "aa:bb", "hostname": "nas"})[
            "label"
        ]
        == "nas"
    )


def test_subject_of_a_device_event_carries_the_pivot_fields():
    subject = EnhancedAnomalyDetector._build_alert_subject(
        {
            "source_ip": "192.168.1.30",
            "source_mac": "aa:bb:cc:dd:ee:ff",
            "hostname": "nas",
            "device_zone": "trusted",
            "device_type": "storage",
        }
    )
    assert subject["kind"] == "device"
    assert subject["ip"] == "192.168.1.30"
    assert subject["mac"] == "aa:bb:cc:dd:ee:ff"
    assert subject["zone"] == "trusted"
    assert subject["device_type"] == "storage"


def test_router_wide_metric_is_labelled_router_not_left_blank():
    subject = EnhancedAnomalyDetector._build_alert_subject(
        {"metric_name": "cpu_usage", "value": 9.8, "zone": "management"}
    )
    assert subject["kind"] == "router"
    assert subject["label"] == "router"


def test_tier1_description_names_the_rule_the_numbers_and_the_device():
    flt = FastPreFilter()
    event = _brute_force_event()
    evidence = None
    for _ in range(TIER1_FAILED_LOGINS_THRESHOLD + 1):
        _, evidence = flt.classify(event)

    metadata = {
        "tier1": evidence.as_dict(),
        "subject": EnhancedAnomalyDetector._build_alert_subject(
            {**event, "hostname": "kids-laptop"}
        ),
    }
    desc = EnhancedAnomalyDetector._build_alert_description(
        "tier1_critical", "failed_login", metadata
    )

    assert "Brute force" in desc
    assert "threshold 10" in desc
    assert "kids-laptop" in desc
    assert "anomaly detected" not in desc


def test_tier1_descriptions_differ_between_rules():
    flt = FastPreFilter()
    _, scan = flt.classify(
        {
            "event_type": "port_scan_attempt",
            "source_ip": "192.168.1.77",
            "unique_ports": 37,
        }
    )
    _, breach = flt.classify({"metric_name": "cpu_usage", "value": 9.8})

    describe = EnhancedAnomalyDetector._build_alert_description
    scan_desc = describe(
        "tier1_critical", "port_scan_attempt", {"tier1": scan.as_dict()}
    )
    breach_desc = describe("tier1_critical", "metric", {"tier1": breach.as_dict()})

    assert scan_desc != breach_desc
    assert "Port scan" in scan_desc
    assert "Critical threshold breach" in breach_desc


def test_tier2_description_carries_magnitudes_and_the_score_cut():
    metadata = {
        "anomaly_score": -0.42,
        "score_threshold": 0.0,
        "feature_evidence": [
            {
                "feature": "connections",
                "observed": 412.0,
                "baseline_mean": 6.2,
                "baseline_std": 3.1,
                "sigma": 130.9,
            }
        ],
        "subject": {"kind": "device", "label": "nas"},
    }
    desc = EnhancedAnomalyDetector._build_alert_description(
        "tier2_ml", "metric", metadata
    )

    assert "connections" in desc
    assert "412" in desc
    assert "6.2" in desc
    assert "deviation 130.9" in desc
    assert "-0.42" in desc
    assert "alerts below 0.00" in desc
    assert "nas" in desc


def test_tier2_finding_outranks_the_tier1_selection_reason():
    metadata = {
        "tier1": {
            "rule": "zscore_outlier",
            "summary": "latency is 900.0, 8.1 sigma from the rolling mean",
        },
        "anomaly_score": -0.42,
        "score_threshold": 0.0,
        "feature_evidence": [
            {
                "feature": "connections",
                "observed": 412.0,
                "baseline_mean": 6.2,
                "baseline_std": 3.1,
                "sigma": 130.9,
            }
        ],
    }
    desc = EnhancedAnomalyDetector._build_alert_description(
        "tier2_ml", "metric", metadata
    )
    assert desc.startswith("ML outlier")
    assert "Statistical outlier" not in desc


def test_router_wide_alert_says_so_in_the_sentence():
    flt = FastPreFilter()
    event = {"metric_name": "cpu_usage", "value": 9.8, "zone": "management"}
    _, evidence = flt.classify(event)
    metadata = {
        "tier1": evidence.as_dict(),
        "subject": EnhancedAnomalyDetector._build_alert_subject(event),
    }
    desc = EnhancedAnomalyDetector._build_alert_description(
        "tier1_critical", "metric", metadata
    )
    assert desc.endswith("on the router")


def test_legacy_metadata_still_describes_something():
    describe = EnhancedAnomalyDetector._build_alert_description
    assert describe("tier1_critical", "metric", {}) == (
        "TIER1_CRITICAL: metric anomaly detected"
    )
    legacy_ml = describe(
        "tier2_ml",
        "metric",
        {"feature_drivers": ["connections"], "anomaly_score": -0.3},
    )
    assert "unusual connections" in legacy_ml
    assert "-0.30" in legacy_ml


def _detector_with_baseline():
    from api.detection.tier2 import IncrementalMLDetector

    det = object.__new__(IncrementalMLDetector)
    det.feature_names = ["hour", "connections", "bandwidth"]
    det._baseline_mean = np.array([12.0, 6.2, 2.4])
    det._baseline_std = np.array([6.0, 3.1, 1.9])
    return det


def test_feature_evidence_reports_observed_baseline_and_sigma():
    det = _detector_with_baseline()
    row = np.array([12.0, 412.0, 88.0])

    evidence = det._feature_evidence(row)
    assert evidence is not None
    top = evidence[0]
    assert top["feature"] == "connections"
    assert top["observed"] == pytest.approx(412.0)
    assert top["baseline_mean"] == pytest.approx(6.2)
    assert top["baseline_std"] == pytest.approx(3.1)
    assert top["sigma"] > 100
    assert [e["feature"] for e in evidence][:2] == ["connections", "bandwidth"]


def test_feature_drivers_stay_consistent_with_the_evidence():
    det = _detector_with_baseline()
    row = np.array([12.0, 412.0, 88.0])

    drivers = det._feature_drivers(row)
    evidence = det._feature_evidence(row)
    assert drivers == [e["feature"] for e in evidence]


def test_feature_evidence_is_none_before_a_baseline_exists():
    from api.detection.tier2 import IncrementalMLDetector

    det = object.__new__(IncrementalMLDetector)
    det.feature_names = ["hour"]
    det._baseline_mean = None
    det._baseline_std = None
    assert det._feature_evidence(np.array([1.0])) is None
    assert det._feature_drivers(np.array([1.0])) is None


@pytest.mark.parametrize("metric", ["cpu_usage", "memory_usage"])
def test_fraction_metric_can_actually_fire(metric):
    flt = FastPreFilter()
    verdict, evidence = flt.classify({"metric_name": metric, "value": 0.99})
    assert verdict == "critical"
    assert evidence.rule == "threshold_breach"
    assert evidence.metric == metric
    assert evidence.detail["multiplier"] == 1
    assert evidence.threshold == pytest.approx(0.98)


@pytest.mark.parametrize("metric", ["cpu_usage", "memory_usage"])
def test_fraction_metric_stays_quiet_below_the_threshold(metric):
    flt = FastPreFilter()
    verdict, _ = flt.classify({"metric_name": metric, "value": 0.80})
    assert verdict != "critical"


def test_fraction_critical_level_is_inside_the_metric_domain():
    flt = FastPreFilter()
    for metric in ("cpu_usage", "memory_usage", "packet_loss_rate"):
        critical, multiplier = flt._critical_level(metric, flt.thresholds[metric])
        assert multiplier == 1
        assert critical <= 1.0, f"{metric} critical {critical} is unreachable"


def test_unreachable_guard_sees_the_operator_value_not_the_default():
    import logging

    with patch.object(FastPreFilter, "_warn_unreachable_thresholds") as guard:
        FastPreFilter(base_thresholds={"cpu_usage": 95.0})
        guard.assert_called_once()

    flt = FastPreFilter(base_thresholds={"cpu_usage": 95.0})
    assert flt.thresholds["cpu_usage"] == 95.0
    critical, multiplier = flt._critical_level("cpu_usage", flt.thresholds["cpu_usage"])
    assert multiplier == 1
    assert critical > 1.0, "this is the unreachable case the guard must warn on"

    logger = logging.getLogger("api.detection.tier1")
    with patch.object(logger, "warning") as warn:
        flt._warn_unreachable_thresholds()
    assert warn.called


def test_count_metric_keeps_the_multiplier():
    flt = FastPreFilter()
    critical, multiplier = flt._critical_level("connections", 500)
    assert multiplier == 10
    assert critical == pytest.approx(5000)


def test_brute_force_honours_a_threshold_override():
    flt = FastPreFilter(zone_thresholds={"guest": {"failed_logins": 3}})
    event = {"event_type": "failed_login", "source_ip": "192.168.1.9", "zone": "guest"}

    verdict, evidence = "normal", None
    for _ in range(3):
        verdict, evidence = flt.classify(event)

    assert verdict == "critical"
    assert evidence.rule == "brute_force"
    assert evidence.threshold == pytest.approx(3)
    assert "threshold 3" in evidence.summary


def test_brute_force_default_is_unchanged_without_an_override():
    flt = FastPreFilter()
    event = {"event_type": "failed_login", "source_ip": "192.168.1.10"}
    for _ in range(TIER1_FAILED_LOGINS_THRESHOLD - 1):
        verdict, _ = flt.classify(event)
        assert verdict != "critical"
    verdict, evidence = flt.classify(event)
    assert verdict == "critical"
    assert evidence.threshold == pytest.approx(TIER1_FAILED_LOGINS_THRESHOLD)


def test_port_scan_threshold_is_configurable():
    flt = FastPreFilter(unique_ports_threshold=5)
    verdict, evidence = flt.classify(
        {"event_type": "port_scan_attempt", "source_ip": "10.0.0.9", "unique_ports": 6}
    )
    assert verdict == "critical"
    assert evidence.threshold == pytest.approx(5)


def test_zscore_gate_is_configurable():
    strict = FastPreFilter(zscore_threshold=50.0)
    for _ in range(15):
        strict.classify({"metric_name": "latency", "value": 10.0})
        strict.classify({"metric_name": "latency", "value": 11.0})
    verdict, _ = strict.classify({"metric_name": "latency", "value": 15.0})
    assert verdict == "normal", "a 50-sigma gate must not flag a ~9-sigma jump"


def test_brute_force_window_is_configurable():
    flt = FastPreFilter(brute_force_window_seconds=1)
    assert flt.brute_force_window_seconds == 1
    event = {"event_type": "failed_login", "source_ip": "10.0.0.11"}
    verdict, evidence = "normal", None
    for _ in range(TIER1_FAILED_LOGINS_THRESHOLD + 1):
        verdict, evidence = flt.classify(event)
    assert verdict == "critical"
    assert evidence.window_seconds == 1


def _detector_with_model_age(age_hours):
    from unittest.mock import MagicMock

    det = object.__new__(EnhancedAnomalyDetector)
    det.tier2 = MagicMock()
    det.tier2.get_model_info = MagicMock(
        return_value={
            "model_age_hours": age_hours,
            "samples_seen": 1234,
            "normal_buffer_size": 0,
        }
    )
    det._staleness_hours = 48
    det._last_staleness_alert_age = None
    det.active_alerts = {}
    det.alert_history = []
    det.stats = {}
    det._store_alert = AsyncMock()
    det.resolve_alert = AsyncMock()
    return det


@pytest.mark.asyncio
async def test_stale_model_raises_an_alert():
    det = _detector_with_model_age(72.0)
    with patch("api.infrastructure.logging.audit_logger.audit_logger") as audit:
        audit.log_security_event = AsyncMock()
        await det._check_model_staleness()

    assert len(det.active_alerts) == 1
    alert = next(iter(det.active_alerts.values()))
    assert alert.source == "tier2_stale"
    det._store_alert.assert_awaited_once_with(alert)
    assert alert.metadata["model_age_hours"] == 72.0
    assert alert.metadata["staleness_budget_hours"] == 48
    audit.log_security_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_fresh_model_raises_nothing():
    det = _detector_with_model_age(2.0)
    await det._check_model_staleness()
    assert det.active_alerts == {}


@pytest.mark.asyncio
async def test_stale_model_does_not_realert_every_retrain_tick():
    det = _detector_with_model_age(72.0)
    with patch("api.infrastructure.logging.audit_logger.audit_logger") as audit:
        audit.log_security_event = AsyncMock()
        await det._check_model_staleness()
        det.tier2.get_model_info.return_value["model_age_hours"] = 72.5
        await det._check_model_staleness()

    assert len(det.active_alerts) == 1


@pytest.mark.asyncio
async def test_staleness_realerts_after_a_full_window():
    det = _detector_with_model_age(72.0)
    with patch("api.infrastructure.logging.audit_logger.audit_logger") as audit:
        audit.log_security_event = AsyncMock()
        await det._check_model_staleness()
        det.tier2.get_model_info.return_value["model_age_hours"] = 121.0
        await det._check_model_staleness()

    assert len(det.active_alerts) == 2


@pytest.mark.asyncio
async def test_recovery_rearms_the_staleness_alert():
    det = _detector_with_model_age(72.0)
    with patch("api.infrastructure.logging.audit_logger.audit_logger") as audit:
        audit.log_security_event = AsyncMock()
        await det._check_model_staleness()
        det.tier2.get_model_info.return_value["model_age_hours"] = 0.5
        await det._check_model_staleness()
        assert det._last_staleness_alert_age is None
        det.resolve_alert.assert_awaited_once()
        det.tier2.get_model_info.return_value["model_age_hours"] = 60.0
        await det._check_model_staleness()

    assert len(det.active_alerts) == 2
