import subprocess
import sys
from datetime import UTC, datetime, timedelta

import numpy as np
import pytest

from api.detection.cohort_ml import BehaviorFeatures, CohortMLDetector
from api.detection.settings import DetectionSettings
from api.detection.tier1 import FastPreFilter
from api.detection.tier2 import IncrementalMLDetector


def metric(name, value):
    return {"event_type": "metric", "metric_name": name, "value": value}


def device(mac, *, connections=30, interval=15, bandwidth=2.0, upload=0.5):
    return {
        "event_type": "device_traffic",
        "source_mac": mac,
        "new_connections": connections,
        "connections": connections,
        "metric_name": "connections",
        "value": connections,
        "interval_seconds": interval,
        "bandwidth": bandwidth,
        "upload_rate": upload,
    }


def train(detector, name="connections"):
    detector.learn_normal([metric(name, v) for v in np.linspace(50, 100, 60)])
    assert detector.maybe_retrain()


def test_each_metric_and_device_has_an_independent_training_buffer():
    d = CohortMLDetector(min_training_samples=50)
    events = [
        metric("cpu_usage", 0.2),
        metric("connections", 200),
        device("aa"),
        device("bb"),
    ]
    d.learn_normal(events)
    assert len(d.models) == 4
    assert d.models[("metric", "cpu_usage")].normal_buffer[0].tolist() == pytest.approx(
        [0.2]
    )
    assert d.models[("metric", "connections")].normal_buffer[0].tolist() == [200]
    for mac in ("aa", "bb"):
        model = d.models[("device", mac)]
        assert model.feature_names == [
            "connections_per_second",
            "download_rate_mibps",
            "upload_rate_mibps",
        ]
        assert model.normal_buffer[0].tolist() == [2, 1.5, 0.5]


def test_device_rates_do_not_depend_on_poll_interval_or_ip_hash():
    extractor = BehaviorFeatures("device")
    a = device("aa", connections=30, interval=15)
    b = device("bb", connections=60, interval=30)
    a["source_ip"] = "10.0.0.1"
    b["source_ip"] = "10.0.0.99"
    np.testing.assert_array_equal(
        extractor.extract_batch_features([a]), extractor.extract_batch_features([b])
    )


async def test_scoped_device_baseline_warms_without_discarding_router_models(tmp_path):
    path = str(tmp_path / "model.joblib")
    legacy = CohortMLDetector(min_training_samples=50)
    legacy.MODEL_VERSION = legacy.LEGACY_MODEL_VERSION
    train(legacy)
    legacy.learn_normal([device("aa")])
    assert legacy.save(path)

    detector = CohortMLDetector(min_training_samples=50)
    assert detector.load(path)
    event = device("aa")
    event["traffic_by_destination"] = {
        "internet": {
            "bytes": 2 * 1024 * 1024,
            "bytes_out": 1024 * 1024,
            "new_conn": 30,
            "destinations": 3,
        }
    }
    result = await detector.score([metric("connections", 60), event])
    assert [r.assessment_status for r in result] == ["scored", "warming_up"]
    detector.learn_normal([event])
    assert ("device", "aa") not in detector.models
    assert detector.models[("device-destinations", "aa")].normal_buffer[0].tolist()[
        :5
    ] == [0, 0, 0, 0, 2]
    assert detector.save(path)
    restored = CohortMLDetector(min_training_samples=50)
    assert restored.load(path)
    assert set(restored.models) == set(detector.models)


def test_tier1_sends_upload_spike_to_ml_without_a_connection_spike():
    tier1 = FastPreFilter(zscore_min_samples=10)
    event = device("aa", connections=15, bandwidth=1.0, upload=0.1)
    for uploaded in (1024,) * 12 + (15 * 1024 * 1024,):
        event["traffic_by_destination"] = {
            "internet": {
                "bytes": uploaded + 512,
                "bytes_out": uploaded,
                "new_conn": 15,
                "destinations": 1,
            }
        }
        category, evidence = tier1.classify(event)
    assert category == "suspicious"
    assert evidence.metric == "internet_upload_rate_mibps"


async def test_router_training_cannot_make_new_device_appear_trained():
    d = CohortMLDetector(min_training_samples=50)
    train(d)
    results = await d.score([metric("connections", 60), device("new")])
    assert results[0].assessment_status == "scored"
    assert results[1].assessment_status == "warming_up"
    assert results[1].cohort == "device:new"
    assert d.get_model_info()["assessment_counts"]["warming_up"] == 1


async def test_invalid_sample_does_not_hide_other_samples():
    d = CohortMLDetector(min_training_samples=50)
    train(d)
    results = await d.score(
        [metric("connections", float("nan")), metric("connections", 60), {}]
    )
    assert [r.assessment_status for r in results] == [
        "invalid",
        "scored",
        "unsupported",
    ]
    before = len(d.models[("metric", "connections")].normal_buffer)
    d.learn_normal([metric("connections", float("inf")), metric("connections", 70)])
    assert len(d.models[("metric", "connections")].normal_buffer) == before + 1


async def test_settings_require_real_retraining_for_new_contamination():
    d = CohortMLDetector(min_training_samples=50)
    train(d)
    model = d.models[("metric", "connections")]
    d.apply_settings(DetectionSettings(min_training_samples=50, contamination=0.1))
    assert not model._trained_on_real
    assert (await d.score([metric("connections", 60)]))[
        0
    ].assessment_status == "warming_up"
    assert d.maybe_retrain()
    assert (await d.score([metric("connections", 60)]))[0].assessment_status == "scored"
    assert model.detector.contamination == 0.1


async def test_persistence_restores_separate_baselines_and_rejects_legacy(tmp_path):
    d = CohortMLDetector(min_training_samples=50)
    train(d)
    d.learn_normal([device("aa")])
    path = str(tmp_path / "model.joblib")
    assert d.save(path)
    assert d.save(path)
    fresh = CohortMLDetector(min_training_samples=50)
    assert fresh.load(path)
    assert set(fresh.models) == set(d.models)
    assert (await fresh.score([metric("connections", 60)]))[
        0
    ].assessment_status == "scored"
    assert fresh.get_model_info()["cohorts_warming"] == 1
    assert not fresh.load(str(tmp_path / "legacy.joblib"))
    with open(d._versioned_path(path), "wb") as f:
        f.write(b"broken")
    assert CohortMLDetector(min_training_samples=50).load(path)


def test_failed_save_keeps_the_primary_model_intact(tmp_path, monkeypatch):
    import os
    from pathlib import Path

    d = CohortMLDetector(min_training_samples=50)
    train(d)
    path = str(tmp_path / "model.joblib")
    assert d.save(path)
    primary = Path(d._versioned_path(path))
    previous_bytes = primary.read_bytes()
    replace = os.replace

    def fail_primary(src, dst):
        if dst == str(primary):
            raise OSError("simulated replacement failure")
        return replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_primary)
    assert not d.save(path)
    assert primary.read_bytes() == previous_bytes
    assert not list(tmp_path.glob(".cohorts-*"))


def test_cohorts_are_bounded_and_idle_devices_expire():
    d = CohortMLDetector(max_cohorts=2)
    d.learn_normal([device("aa"), device("bb"), device("cc")])
    assert len(d.models) == 2 and ("device", "aa") not in d.models
    d.last_seen[("device", "bb")] = datetime.now(UTC) - timedelta(days=8)
    d.learn_normal([device("cc")])
    assert set(d.models) == {("device", "cc")}
    assert d.get_model_info()["cohort_evictions"] == 2


def test_tier1_baseline_excludes_tested_value_and_ignores_small_or_falling_volume():
    f = FastPreFilter()
    for value in [100, 101, 99] * 8:
        f.classify(metric("connections", value))
    category, evidence = f.classify(metric("connections", 300))
    assert category == "suspicious"
    assert evidence.detail["baseline_includes_sample"] is False
    assert evidence.detail["baseline_mean"] == 100
    assert f.classify(metric("connections", 0))[0] == "normal"
    g = FastPreFilter()
    for _ in range(20):
        g.classify(metric("connections", 100))
    assert g.classify(metric("connections", 102))[0] == "normal"
    assert g.classify(metric("connections", 300))[0] == "suspicious"


def test_tier1_state_cardinality_and_nonfinite_values_are_bounded():
    f = FastPreFilter(max_tracked_keys=2)
    for i in range(10):
        f.classify({**device(str(i)), "source_ip": str(i)})
        f.classify({"event_type": "failed_login", "source_ip": str(i)})
    assert len(f.rolling_windows) == len(f.rate_counters) == 2
    f.classify(metric("cpu_usage", float("nan")))
    assert "cpu_usage" not in f.rolling_windows
    f.clear()
    assert not f._window_seen and not f._rate_seen


@pytest.mark.parametrize("value", [float("inf"), float("nan"), "not a number", None])
def test_invalid_resource_samples_cannot_trigger_critical_or_train(value):
    f = FastPreFilter()
    assert f.classify(metric("cpu_usage", value)) == ("invalid", None)
    assert f.get_stats()["invalid_events"] == 1
    assert not f.rolling_windows


def test_tier1_inactive_statistical_identity_expires():
    f = FastPreFilter(state_ttl_seconds=60)
    f.classify(device("old"))
    f._window_seen["connections@old"] -= 61
    f.classify(device("new"))
    assert "connections@old" not in f.rolling_windows
    assert "connections@new" in f.rolling_windows


def test_time_thresholds_follow_event_time_and_configured_timezone():
    f = FastPreFilter(
        timezone_name="Europe/Warsaw", time_thresholds={"22-6": {"connections": 7}}
    )
    event = {"timestamp": datetime(2026, 7, 1, 20, 30, tzinfo=UTC)}
    assert f._thresholds_for(event)["connections"] == 7
    event["timestamp"] = datetime(2026, 7, 1, 12, 30, tzinfo=UTC)
    assert f._thresholds_for(event)["connections"] == 500


def test_constant_baseline_shift_is_not_hidden_by_collapsed_psi_bins():
    old = np.ones((100, 1))
    assert IncrementalMLDetector._compute_psi(old, old) == 0
    assert IncrementalMLDetector._compute_psi(old, old * 2) > 0.4


async def test_failed_fit_keeps_previously_working_model(monkeypatch):
    d = CohortMLDetector(min_training_samples=50)
    train(d)
    model = d.models[("metric", "connections")]
    previous = model.detector
    expected = previous.decision_function(np.array([[60]], dtype=np.float32))
    monkeypatch.setattr(
        type(previous),
        "fit",
        lambda *a, **kw: (_ for _ in ()).throw(ValueError("fit failed")),
    )
    assert not d.maybe_retrain()
    assert model.detector is previous
    np.testing.assert_array_equal(
        previous.decision_function(np.array([[60]], dtype=np.float32)), expected
    )


def test_tier1_and_statistics_remain_available_without_ml_libraries():
    script = """
import sys
sys.modules['numpy'] = None
sys.modules['sklearn'] = None
sys.modules['joblib'] = None
import tests.conftest
from api.detection import FastPreFilter, StatisticalAnalyzer, anomaly_detector
assert anomaly_detector.tier2 is None
assert FastPreFilter().classify({'event_type': 'port_scan_attempt', 'unique_ports': 30})[0] == 'critical'
s = StatisticalAnalyzer()
for v in [1, 2, 3, 4, 100]:
    s.add_data_point('m', v)
assert s.detect_outliers_iqr('m')[0]['value'] == 100
"""
    result = subprocess.run(
        [sys.executable, "-X", "utf8", "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_model_age_excludes_old_untrained_cohorts():
    detector = CohortMLDetector(min_training_samples=50)
    train(detector)
    now = datetime.now(UTC)
    for model in detector.models.values():
        model.last_update = now - timedelta(hours=3)
    cold = detector._model(("device", "cold"), create=True)
    cold.last_update = now - timedelta(days=30)
    info = detector.get_model_info()
    assert info["cohorts_warming"] == 1
    assert 2.99 <= info["model_age_hours"] < 3.1
    for model in detector.models.values():
        if model._trained_on_real:
            model.last_update = now - timedelta(days=10)
    assert detector.get_model_info()["model_age_hours"] >= 240


def test_only_warming_cohorts_do_not_claim_a_stale_trained_model():
    detector = CohortMLDetector(min_training_samples=50)
    model = detector._model(("device", "cold"), create=True)
    model.last_update = datetime.now(UTC) - timedelta(days=30)
    info = detector.get_model_info()
    assert info["model_age_hours"] == 0
    assert info["cohorts_warming"] == 1 and info["cohorts_trained"] == 0
