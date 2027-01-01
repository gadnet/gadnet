from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

np = pytest.importorskip("numpy")
pytest.importorskip("sklearn")

from api.detection import tier2 as t2  # noqa: E402
from api.detection.feature_engineering import (
    FeatureExtractor,
    FeatureNormalizer,
)  # noqa: E402

TS = datetime(2026, 1, 5, 12, 0, tzinfo=UTC)


def _normal(n, conns=5.0):
    rng = np.random.default_rng(7)
    return [
        {
            "timestamp": TS + timedelta(minutes=int(i % 50)),
            "source_ip": f"10.0.0.{i % 5}",
            "event_type": "connection",
            "zone": "trusted",
            "connections": float(conns + rng.normal(0, 1)),
            "bandwidth": float(1.0 + rng.normal(0, 0.1)),
            "latency": float(10 + rng.normal(0, 1)),
            "value": float(rng.normal(1, 0.1)),
        }
        for i in range(n)
    ]


@pytest.fixture
def trained():
    d = t2.IncrementalMLDetector(min_training_samples=50, normal_buffer_size=300)
    d.learn_normal(_normal(120))
    assert d.maybe_retrain() is True
    return d


async def test_warmup_gate_returns_normal_results():
    d = t2.IncrementalMLDetector(min_training_samples=50)
    assert await d.score([]) == []
    res = await d.score(_normal(3))
    assert [r.is_anomaly for r in res] == [False] * 3
    assert d.maybe_retrain() is False
    d.learn_normal([])
    assert d.samples_seen == 0


async def test_scoring_flags_outlier_with_evidence(trained):
    outlier = dict(
        _normal(1)[0], connections=5000.0, bandwidth=900.0, source_ip="10.0.0.1"
    )
    res = await trained.score([_normal(1)[0], outlier])
    assert res[0].is_anomaly is False and res[0].feature_drivers is None
    hit = res[1]
    assert hit.is_anomaly is True
    assert hit.score_threshold == 0.0
    assert hit.feature_drivers[0] in {"connections", "bandwidth"}
    ev = hit.feature_evidence[0]
    assert ev["observed"] in (5000.0, 900.0) and ev["sigma"] > 10
    info = trained.get_model_info()
    assert info["predictions_made"] == 2
    assert info["score_distribution"]["count"] == 2.0
    assert info["score_latency_distribution"]["samples"] == 1.0
    assert info["trained_on_real"] is True


async def test_scoring_and_learning_errors_degrade(trained):
    trained.learn_normal([{"timestamp": "not-a-date"}])
    res = await trained.score([{"timestamp": "not-a-date"}])
    assert res[0].is_anomaly is False and res[0].confidence == 0.0


def test_feature_evidence_none_without_baseline_or_on_error(trained):
    fresh = t2.IncrementalMLDetector()
    assert fresh._feature_drivers(np.zeros(fresh.n_features)) is None
    assert trained._feature_evidence("not-an-array") is None
    assert trained._feature_drivers(np.zeros(trained.n_features)) is not None


def test_psi_basics():
    rng = np.random.default_rng(0)
    a = rng.normal(0, 1, (300, 3))
    assert t2.IncrementalMLDetector._compute_psi(a, a) == pytest.approx(0.0, abs=1e-9)
    assert t2.IncrementalMLDetector._compute_psi(a, a + 5) > 1.0
    const = np.ones((50, 2))
    assert t2.IncrementalMLDetector._compute_psi(const, const) == 0.0


def test_drift_gate_refuses_then_yields(trained):
    trained.max_consecutive_drift_refusals = 2
    trained.drift_psi_threshold = 0.05
    trained.normal_buffer.clear()
    trained.learn_normal(_normal(120, conns=500.0))
    assert trained.maybe_retrain() is False
    assert trained.consecutive_drift_refusals == 1
    assert trained.get_drift_status()["drift_detected"] is True
    assert trained.maybe_retrain() is True
    assert trained.consecutive_drift_refusals == 0


def test_drift_detected_but_adopted_below_gate(trained):
    trained.drift_psi_threshold = 0.05
    trained.pre_serve_drift_multiple = 1e9
    trained.normal_buffer.clear()
    trained.learn_normal(_normal(120, conns=50.0))
    assert trained.maybe_retrain() is True
    assert trained.drift_detected is True and trained.last_drift_psi > 0.05


def test_retrain_error_preserves_current_model(trained, monkeypatch):
    def fail_fit(self, X):
        raise ValueError("fit")

    original = trained.detector
    monkeypatch.setattr(t2.IsolationForest, "fit", fail_fit)
    assert trained.maybe_retrain() is False
    assert trained.detector is original


def test_blend_baseline_edges(trained):
    X = np.ones((10, trained.n_features), dtype=np.float32)
    trained.baseline_blend = 0.0
    assert np.array_equal(trained._blend_baseline(X), trained._baseline_features)
    trained.baseline_blend = 0.001
    assert np.array_equal(trained._blend_baseline(X), trained._baseline_features)
    trained.baseline_blend = 0.5
    trained._baseline_features = np.zeros((0, trained.n_features), dtype=np.float32)
    assert len(trained._blend_baseline(X)) == 5


def test_save_load_round_trip_with_rotation(trained, tmp_path):
    trained.record_feedback(false_positive=True)
    trained.record_feedback(false_positive=False)
    trained.last_update = datetime.now(UTC) - timedelta(hours=5)
    path = str(tmp_path / "ml" / "model.joblib")
    assert trained.save(path) is True
    assert trained.save(path) is True
    versioned = trained._versioned_path(path)
    assert versioned.endswith("model.v3.0.joblib")
    assert os.path.exists(versioned + ".prev")
    assert trained._versioned_path(str(tmp_path / "noext")).endswith(".v3.0.joblib")

    fresh = t2.IncrementalMLDetector(min_training_samples=50)
    assert fresh.load(path) is True
    assert fresh.samples_seen == trained.samples_seen
    assert fresh.feedback_false_positives == 1
    assert fresh.get_model_info()["model_age_hours"] >= 4.9


def test_load_falls_back_to_prev_and_rejects_bad_artifacts(trained, tmp_path):
    path = str(tmp_path / "model.joblib")
    versioned = trained._versioned_path(path)
    fresh = t2.IncrementalMLDetector()
    assert fresh.load(path) is False

    trained.save(path)
    os.replace(versioned, versioned + ".prev")
    with open(versioned, "wb") as fh:
        fh.write(b"corrupt")
    assert fresh.load(path) is True

    t2.joblib.dump({"feature_names": ["other"]}, versioned)
    os.remove(versioned + ".prev")
    assert fresh.load(path) is False
    t2.joblib.dump(
        {
            "feature_names": fresh.feature_names,
            "detector": fresh.detector,
            "last_update": "garbage",
        },
        versioned,
    )
    assert fresh.load(path) is True
    assert (datetime.now(UTC) - fresh.last_update).total_seconds() < 60


def test_save_failure_cleans_temp(trained, tmp_path, monkeypatch):
    def _boom(obj, path):
        open(path, "wb").close()
        raise OSError("disk full")

    monkeypatch.setattr(t2.joblib, "dump", _boom)
    path = str(tmp_path / "m.joblib")
    assert trained.save(path) is False
    assert os.listdir(tmp_path) == []


def test_save_rotation_failure_still_saves(trained, tmp_path, monkeypatch):
    path = str(tmp_path / "m.joblib")
    trained.save(path)
    real_replace = os.replace

    def _replace(src, dst):
        if str(dst).endswith(".prev"):
            raise OSError("locked")
        return real_replace(src, dst)

    monkeypatch.setattr(t2.os, "replace", _replace)
    assert trained.save(path) is True


def test_artifact_safety_on_posix(tmp_path, monkeypatch):
    f = tmp_path / "a.joblib"
    f.write_bytes(b"x")
    modes = {"mode": stat.S_IFREG | 0o600, "uid": 500}
    monkeypatch.setattr(t2, "_resolve_data_dir", lambda: str(tmp_path))
    fake_os = SimpleNamespace(
        name="posix",
        geteuid=lambda: 500,
        stat=lambda p: SimpleNamespace(st_uid=400),
    )

    def _safe():
        info = SimpleNamespace(st_mode=modes["mode"], st_uid=modes["uid"])
        return t2.IncrementalMLDetector._artifact_is_safe(str(f), info)

    monkeypatch.setattr(t2, "os", fake_os)
    for uid, safe in ((500, True), (0, True), (400, True), (600, False)):
        modes["uid"] = uid
        assert _safe() is safe
    modes["uid"] = 500
    modes["mode"] = stat.S_IFREG | 0o666
    assert _safe() is False
    modes["mode"] = stat.S_IFIFO | 0o600
    assert _safe() is False


def test_missing_artifact_is_refused(tmp_path):
    assert t2.IncrementalMLDetector._load_artifact(str(tmp_path / "nope")) is None


@pytest.mark.skipif(os.name != "posix", reason="replacing an open file needs POSIX")
@pytest.mark.parametrize("detector_name", ["single", "cohort"])
def test_a_file_swapped_after_the_check_is_never_unpickled(
    tmp_path, monkeypatch, detector_name
):
    from api.detection.cohort_ml import CohortMLDetector

    path, planted = tmp_path / "m.joblib", tmp_path / "planted"
    marker = tmp_path / "executed"

    class Payload:
        def __reduce__(self):
            return (open, (str(marker), "w"))

    detector = (
        t2.IncrementalMLDetector() if detector_name == "single" else CohortMLDetector()
    )
    target = detector._versioned_path(str(path))
    t2.joblib.dump({"feature_names": ["other"]}, target)
    t2.joblib.dump(Payload(), planted)
    check = t2.IncrementalMLDetector._artifact_is_safe

    def _swap_after_check(name, info):
        result = check(name, info)
        os.replace(planted, target)
        return result

    monkeypatch.setattr(
        t2.IncrementalMLDetector, "_artifact_is_safe", staticmethod(_swap_after_check)
    )
    monkeypatch.setattr(t2, "_resolve_data_dir", lambda: str(tmp_path))
    detector.load(str(path))
    assert not marker.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics")
def test_symlinked_artifact_is_refused(trained, tmp_path):
    path = str(tmp_path / "m.joblib")
    trained.save(path)
    versioned = trained._versioned_path(path)
    os.rename(versioned, tmp_path / "elsewhere")
    os.symlink(tmp_path / "elsewhere", versioned)
    assert t2.IncrementalMLDetector().load(path) is False


def test_load_from_refuses_unsafe_artifact(trained, tmp_path, monkeypatch):
    path = str(tmp_path / "m.joblib")
    trained.save(path)
    monkeypatch.setattr(
        t2.IncrementalMLDetector,
        "_artifact_is_safe",
        staticmethod(lambda p, info: False),
    )
    assert t2.IncrementalMLDetector().load(path) is False


def test_reset_and_monitoring_proxies(trained):
    assert t2.IncrementalMLDetector()._score_distribution() is None
    assert t2.IncrementalMLDetector()._score_latency_distribution() is None
    trained.reset()
    info = trained.get_model_info()
    assert info["trained_on_real"] is False and info["normal_buffer_size"] == 0
    assert info["score_distribution"] is None


def test_constructor_requires_ml(monkeypatch):
    monkeypatch.setattr(t2, "ML_AVAILABLE", False)
    with pytest.raises(RuntimeError):
        t2.IncrementalMLDetector()


async def test_stub_is_inert():
    s = t2.IncrementalMLDetectorStub(contamination=0.1)
    s.learn_normal([{}])
    s.record_feedback(false_positive=True)
    s.reset()
    assert await s.score([{}]) == []
    assert s.maybe_retrain() is False
    assert s.save("x") is False and s.load("x") is False
    assert s.get_drift_status()["drift_detected"] is False
    assert s.get_model_info()["ml_available"] is False


def test_feature_vector_follows_schema():
    fx = FeatureExtractor()
    names = fx.get_feature_names()
    row = fx.extract_all_features(
        {
            "timestamp": "2026-01-03T23:30:00+00:00",
            "event_type": "failed_login",
            "severity": "critical",
            "zone": "iot",
            "connections": 7,
            "duration": 3,
        }
    )
    v = dict(zip(names, row.tolist()))
    assert v["is_weekend"] == 1.0 and v["is_night"] == 1.0
    assert v["is_business_hours"] == 0.0
    assert (v["event_type"], v["severity"], v["zone"]) == (3.0, 4.0, 4.0)
    assert v["connections"] == 7.0 and v["duration"] == 3.0
    a = fx.extract_all_features({"timestamp": TS, "event_type": "zzz", "zone": "zzz"})
    b = fx.extract_all_features({"timestamp": TS, "event_type": "zzz", "zone": "zzz"})
    assert np.array_equal(a, b)
    assert fx.extract_batch_features([]).shape == (0, len(names))
    assert fx.get_stats() == {
        "cache_hits": 0,
        "cache_misses": 0,
        "cache_hit_rate": 0,
        "feature_count": 16,
    }
    fx.cache_hits = 3
    fx.cache_misses = 1
    assert fx.get_stats()["cache_hit_rate"] == 0.75


def test_batch_pads_short_rows(monkeypatch):
    fx = FeatureExtractor()
    monkeypatch.setattr(
        fx, "extract_all_features", lambda e: np.array([1.0, 2.0], dtype=np.float32)
    )
    out = fx.extract_batch_features([{}])
    assert out[0, :2].tolist() == [1.0, 2.0] and not out[0, 2:].any()


def test_feature_normalizer():
    n = FeatureNormalizer()
    X = np.array([[0.0, 5.0], [10.0, 5.0]])
    assert n.transform(X) is X
    out = n.fit_transform(X)
    assert out[:, 0].tolist() == [0.0, 1.0]
    assert out[:, 1].tolist() == [0.0, 0.0]


def test_feature_stubs():
    from api.detection import feature_engineering as fe

    s = fe.FeatureExtractorStub()
    assert s.extract_all_features({}) == [] and s.extract_batch_features([]) == []
    assert s.get_feature_names() == [] and "error" in s.get_stats()
    ns = fe.FeatureNormalizerStub()
    assert (
        ns.fit([1]) is None
        and ns.transform([1]) == [1]
        and ns.fit_transform([2]) == [2]
    )


def test_feature_extractor_requires_numpy(monkeypatch):
    from api.detection import feature_engineering as fe

    monkeypatch.setattr(fe, "NUMPY_AVAILABLE", False)
    with pytest.raises(RuntimeError):
        fe.FeatureExtractor()
