#!/usr/bin/env python3

from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

try:
    from api.detection import (
        ML_TIER2_AVAILABLE,
        AnomalySeverity,
        EnhancedAnomalyDetector,
        FastPreFilter,
    )

    TESTS_AVAILABLE = True
except ImportError as e:
    TESTS_AVAILABLE = False
    pytest.skip(f"ML components not available: {e}", allow_module_level=True)


class TestTier1PreFilter:

    @pytest.fixture
    def filter(self):
        return FastPreFilter()

    def test_normal_event_classification(self, filter):
        event = {
            "metric_name": "cpu_usage",
            "value": 50,
            "timestamp": datetime.now(UTC),
        }

        for i in range(20):
            filter.quick_filter({"metric_name": "cpu_usage", "value": 48 + i % 5})

        result = filter.quick_filter(event)
        assert result in ["normal", "suspicious", "critical"]

    def test_critical_threshold_detection(self, filter):
        event = {
            "metric_name": "connections",
            "value": 5000,
            "timestamp": datetime.now(UTC),
        }

        result = filter.quick_filter(event)
        assert result == "critical"

    def test_brute_force_detection(self, filter):
        for i in range(10):
            event = {
                "event_type": "failed_login",
                "source_ip": "192.168.1.100",
                "timestamp": datetime.now(UTC),
            }
            result = filter.quick_filter(event)

        assert result == "critical"

    def test_zone_threshold_override(self):
        flt = FastPreFilter(zone_thresholds={"iot": {"connections": 250}})

        iot_event = {"metric_name": "connections", "value": 2500, "zone": "iot"}
        assert flt.quick_filter(iot_event) == "critical"

        trusted_event = {
            "metric_name": "connections",
            "value": 2500,
            "zone": "trusted",
        }
        assert flt.quick_filter(trusted_event) != "critical"

    def test_no_zone_override_preserves_global(self):
        flt = FastPreFilter()
        assert (
            flt.quick_filter(
                {"metric_name": "connections", "value": 5000, "zone": "iot"}
            )
            == "critical"
        )

    def test_z_score_anomaly_detection(self, filter):
        for i in range(20):
            filter.quick_filter(
                {"metric_name": "test_metric", "value": 50 + (i % 6) - 3}
            )

        anomaly_event = {"metric_name": "test_metric", "value": 100}
        result = filter.quick_filter(anomaly_event)

        assert result == "suspicious"

    def test_memory_usage_estimation(self, filter):
        for i in range(1000):
            filter.quick_filter(
                {
                    "metric_name": f"metric_{i % 50}",
                    "value": i % 100,
                }
            )

        stats = filter.get_stats()

        assert stats["metrics_tracked"] == 50

        assert stats["memory_estimate_mb"] < 10

    def test_statistics_tracking(self, filter):
        events = [
            {"metric_name": "cpu", "value": 50},
            {"metric_name": "connections", "value": 5000},
            {"metric_name": "mem", "value": 70},
        ]

        for event in events:
            filter.quick_filter(event)

        stats = filter.get_stats()

        assert stats["total_events"] >= 3
        assert stats["critical_events"] >= 1
        assert "normal_rate" in stats
        assert "critical_rate" in stats


@pytest.mark.skipif(not ML_TIER2_AVAILABLE, reason="scikit-learn not available")
class TestTier2MLDetector:

    @pytest_asyncio.fixture
    async def detector(self):
        from api.detection import IncrementalMLDetector

        return IncrementalMLDetector(min_training_samples=50)

    @pytest.mark.asyncio
    async def test_score_returns_one_result_per_event(self, detector):
        events = [
            {
                "event_type": "metric",
                "zone": "management",
                "value": 50 + i,
                "timestamp": datetime.now(UTC),
                "source_ip": f"192.168.1.{i}",
            }
            for i in range(10)
        ]

        results = await detector.score(events)

        assert len(results) == len(events)
        assert all(hasattr(r, "is_anomaly") for r in results)
        assert all(hasattr(r, "confidence") for r in results)
        assert all(not r.is_anomaly for r in results)

    @pytest.mark.asyncio
    async def test_model_info(self, detector):
        info = detector.get_model_info()

        assert "model_version" in info
        assert "n_features" in info
        assert "n_estimators" in info
        assert info["n_features"] == 16
        assert info["ml_available"] is True
        assert info["trained_on_real"] is False

    @pytest.mark.asyncio
    async def test_model_scores_raw_features_no_normalizer(self, detector):
        assert not hasattr(detector, "normalizer")

    @pytest.mark.asyncio
    async def test_learn_and_retrain(self, detector):
        for _ in range(6):
            events = [
                {
                    "event_type": "metric",
                    "zone": "management",
                    "value": 50.0,
                    "bandwidth": 10.0,
                    "connections": 20.0,
                    "timestamp": datetime.now(UTC),
                }
                for _ in range(10)
            ]
            detector.learn_normal(events)

        info = detector.get_model_info()
        assert info["samples_seen"] >= 60

        assert detector.maybe_retrain() is True
        assert detector.get_model_info()["trained_on_real"] is True

    @pytest.mark.asyncio
    async def test_save_load_round_trip(self, detector, tmp_path):
        for _ in range(6):
            detector.learn_normal(
                [
                    {
                        "event_type": "metric",
                        "zone": "management",
                        "value": 50.0 + (i % 5),
                        "bandwidth": 10.0,
                        "connections": 20.0,
                        "timestamp": datetime.now(UTC),
                    }
                    for i in range(10)
                ]
            )
        assert detector.maybe_retrain() is True

        model_path = str(tmp_path / "anomaly_model.joblib")
        assert detector.save(model_path) is True

        from api.detection import IncrementalMLDetector

        fresh = IncrementalMLDetector(min_training_samples=50)
        assert fresh.get_model_info()["trained_on_real"] is False
        assert fresh.load(model_path) is True
        assert fresh.get_model_info()["trained_on_real"] is True
        assert (
            fresh.get_model_info()["samples_seen"]
            == detector.get_model_info()["samples_seen"]
        )

    @pytest.mark.asyncio
    async def test_load_rejects_feature_schema_drift(self, detector, tmp_path):
        import joblib

        model_path = str(tmp_path / "drifted.joblib")
        joblib.dump(
            {
                "detector": detector.detector,
                "samples_seen": 999,
                "model_version": detector.MODEL_VERSION,
                "feature_names": ["only", "three", "features"],
                "trained_on_real": True,
            },
            model_path,
        )
        assert detector.load(model_path) is False

    @pytest.mark.asyncio
    async def test_warmup_gate_opens_and_detects_outlier(self, detector):
        outlier = {
            "event_type": "port_scan",
            "severity": "high",
            "zone": "isolation",
            "value": 99999.0,
            "bandwidth": 99999.0,
            "connections": 99999.0,
            "packet_loss": 1.0,
            "latency": 99999.0,
            "timestamp": datetime.now(UTC),
            "source_ip": "10.0.0.255",
        }

        pre = await detector.score([outlier])
        assert pre[0].is_anomaly is False

        for _ in range(6):
            detector.learn_normal(
                [
                    {
                        "event_type": "connection",
                        "severity": "low",
                        "zone": "trusted",
                        "value": 50.0 + (i % 7) - 3,
                        "bandwidth": 10.0 + (i % 5),
                        "connections": 20.0 + (i % 9),
                        "packet_loss": 0.01 * (i % 3),
                        "latency": 5.0 + (i % 4),
                        "timestamp": datetime.now(UTC),
                        "source_ip": f"192.168.1.{10 + (i % 20)}",
                    }
                    for i in range(10)
                ]
            )
        assert detector.maybe_retrain() is True

        post = await detector.score([outlier])
        assert post[0].is_anomaly is True


class TestEnhancedAnomalyDetectorIntegration:

    @pytest_asyncio.fixture
    async def enhanced_detector(self):
        detector = EnhancedAnomalyDetector()
        yield detector
        if detector._running:
            await detector.stop()

    @pytest.mark.asyncio
    async def test_initialization(self, enhanced_detector):
        assert enhanced_detector.tier1 is not None
        assert hasattr(enhanced_detector, "tier2")
        assert hasattr(enhanced_detector, "stats")

    @pytest.mark.asyncio
    async def test_3tier_processing(self, enhanced_detector):
        events = [
            {
                "metric_name": "cpu_usage",
                "value": 50,
                "timestamp": datetime.now(UTC),
                "source": "test",
            },
            {
                "event_type": "connection",
                "value": 100,
                "timestamp": datetime.now(UTC),
                "source_ip": "192.168.1.1",
            },
        ]

        alerts = await enhanced_detector._process_with_3tier(events)

        assert isinstance(alerts, list)

    @pytest.mark.asyncio
    async def test_statistics_collection(self, enhanced_detector):
        events = [{"metric_name": "cpu", "value": 50} for _ in range(100)]

        await enhanced_detector._process_with_3tier(events)

        stats = enhanced_detector.stats
        assert stats["total_events"] >= 100
        assert "tier1_normal" in stats
        assert "tier1_suspicious" in stats
        assert "tier1_critical" in stats

    @pytest.mark.asyncio
    async def test_graceful_degradation(self):
        with patch("api.detection.anomaly_detector.ML_TIER2_AVAILABLE", False):
            detector = EnhancedAnomalyDetector()

            assert detector.tier1 is not None
            assert detector.tier2 is None

            events = [{"metric_name": "cpu", "value": 50}]
            alerts = await detector._process_with_3tier(events)

            assert isinstance(alerts, list)

    @pytest.mark.asyncio
    async def test_collect_normalizes_connection_count(self, enhanced_detector):
        enhanced_detector._collect_network_metrics = AsyncMock(
            return_value={"connection_count": 5000}
        )
        enhanced_detector._collect_security_events = AsyncMock(return_value=[])

        events = await enhanced_detector._collect_all_events()
        assert any(
            e["metric_name"] == "connections" and e["value"] == 5000 for e in events
        )

        alerts = await enhanced_detector._process_with_3tier(events)
        assert any(a.severity == AnomalySeverity.CRITICAL for a in alerts)

    @pytest.mark.asyncio
    async def test_detection_stats_are_honest(self, enhanced_detector):
        with patch("api.core.worker_mode.is_separate_worker_mode", return_value=False):
            stats = await enhanced_detector.get_detection_stats()
        assert "detection_accuracy" not in stats
        assert "ml_enabled" in stats
        assert "model_trained" in stats
        assert "model_samples_seen" in stats


class TestFeatureEngineering:

    @pytest.fixture
    def extractor(self):
        from api.detection import NUMPY_AVAILABLE, FeatureExtractor

        if not NUMPY_AVAILABLE:
            pytest.skip("NumPy not available")

        return FeatureExtractor()

    def test_temporal_features(self, extractor):
        timestamp = datetime(2025, 10, 3, 14, 30, 0)

        features = extractor.extract_temporal_features(timestamp)

        assert features["hour"] == 14
        assert features["day_of_week"] == 4
        assert features["is_weekend"] == 0
        assert features["is_business_hours"] == 1

    def test_network_features(self, extractor):
        event = {
            "source_ip": "192.168.1.1",
            "dest_ip": "10.0.0.1",
            "bandwidth": 1024,
            "connections": 50,
        }

        features = extractor.extract_network_features(event)

        assert "source_ip_hash" in features
        assert "dest_ip_hash" in features
        assert features["bandwidth"] == 1024
        assert features["connections"] == 50

    def test_batch_extraction(self, extractor):
        events = [
            {
                "timestamp": datetime.now(UTC),
                "source_ip": f"192.168.1.{i}",
                "value": 50 + i,
            }
            for i in range(10)
        ]

        features_matrix = extractor.extract_batch_features(events)

        assert features_matrix.shape[0] == 10
        assert features_matrix.shape[1] > 0

    def test_schema_is_single_source_of_truth(self, extractor):
        names = extractor.get_feature_names()
        assert len(names) == 16
        assert "week_of_year" not in names
        assert "day_of_month" not in names

        event = {
            "timestamp": datetime(2025, 10, 3, 14, 30, 0),
            "source_ip": "192.168.1.7",
            "dest_ip": "10.0.0.9",
            "event_type": "connection",
            "zone": "trusted",
            "value": 42.0,
        }
        vector = extractor.extract_all_features(event)
        assert vector.shape[0] == len(names)

        merged = {
            **extractor.extract_temporal_features(event["timestamp"]),
            **extractor.extract_network_features(event),
            **extractor.extract_event_features(event),
        }
        assert set(merged.keys()) == set(names)


@pytest.mark.integration
class TestEndToEndFlow:

    @pytest.mark.asyncio
    async def test_complete_detection_flow(self):
        detector = EnhancedAnomalyDetector()

        normal_events = [{"metric_name": "cpu", "value": 50 + i} for i in range(50)]

        anomaly_event = {
            "metric_name": "connections",
            "value": 5000,
            "timestamp": datetime.now(UTC),
        }

        all_events = normal_events + [anomaly_event]
        alerts = await detector._process_with_3tier(all_events)

        critical_alerts = [a for a in alerts if a.severity.value == "critical"]
        assert len(critical_alerts) >= 1

    @pytest.mark.asyncio
    async def test_performance_under_load(self):
        import time

        detector = EnhancedAnomalyDetector()

        events = [
            {
                "metric_name": f"metric_{i % 10}",
                "value": 50 + (i % 20),
                "timestamp": datetime.now(UTC),
            }
            for i in range(1000)
        ]

        start_time = time.time()
        alerts = await detector._process_with_3tier(events)
        duration = time.time() - start_time

        assert duration < 5.0

        assert detector.stats["total_events"] >= 1000

        print(f"\nProcessed {len(events)} events in {duration:.2f}s")
        print(f"Throughput: {len(events)/duration:.0f} events/sec")
        print(f"Stats: {detector.stats}")


@pytest.mark.skipif(not ML_TIER2_AVAILABLE, reason="scikit-learn not available")
class TestMLMonitoring:

    @staticmethod
    def _train_cluster(detector, base, n_batches=6, batch=10):
        for _b in range(n_batches):
            detector.learn_normal(
                [
                    {
                        "event_type": "connection",
                        "severity": "low",
                        "zone": "trusted",
                        "value": base + (i % 7) - 3,
                        "bandwidth": base / 5 + (i % 5),
                        "connections": base / 2 + (i % 9),
                        "packet_loss": 0.01 * (i % 3),
                        "latency": 5.0 + (i % 4),
                        "timestamp": datetime.now(UTC),
                        "source_ip": f"192.168.1.{10 + (i % 20)}",
                    }
                    for i in range(batch)
                ]
            )

    def _new_detector(self, **kwargs):
        from api.detection import IncrementalMLDetector

        params = {"min_training_samples": 50}
        params.update(kwargs)
        return IncrementalMLDetector(**params)

    @pytest.mark.asyncio
    async def test_anomaly_carries_feature_drivers(self):
        detector = self._new_detector()
        self._train_cluster(detector, base=50.0)
        assert detector.maybe_retrain() is True

        outlier = {
            "event_type": "port_scan",
            "severity": "high",
            "zone": "isolation",
            "value": 99999.0,
            "bandwidth": 99999.0,
            "connections": 99999.0,
            "packet_loss": 1.0,
            "latency": 99999.0,
            "timestamp": datetime.now(UTC),
            "source_ip": "10.0.0.255",
        }
        results = await detector.score([outlier])
        assert results[0].is_anomaly is True
        assert isinstance(results[0].feature_drivers, list)
        assert len(results[0].feature_drivers) >= 1

    @pytest.mark.asyncio
    async def test_score_distribution_tracked(self):
        detector = self._new_detector()
        self._train_cluster(detector, base=50.0)
        assert detector.maybe_retrain() is True

        events = [
            {
                "event_type": "connection",
                "zone": "trusted",
                "value": 50.0 + i,
                "timestamp": datetime.now(UTC),
                "source_ip": f"192.168.1.{i}",
            }
            for i in range(20)
        ]
        await detector.score(events)
        dist = detector.get_model_info()["score_distribution"]
        assert dist is not None
        assert dist["count"] >= 1
        assert "p50" in dist and "p95" in dist

    def test_atomic_save_creates_prev_rotation(self, tmp_path):
        detector = self._new_detector()
        self._train_cluster(detector, base=50.0)
        assert detector.maybe_retrain() is True

        path = str(tmp_path / "anomaly_model.joblib")
        versioned = tmp_path / f"anomaly_model.{detector.MODEL_VERSION}.joblib"
        assert detector.save(path) is True
        assert versioned.exists()
        assert not (
            tmp_path / f"anomaly_model.{detector.MODEL_VERSION}.joblib.prev"
        ).exists()

        assert detector.save(path) is True
        assert (
            tmp_path / f"anomaly_model.{detector.MODEL_VERSION}.joblib.prev"
        ).exists()
        assert not (
            tmp_path / f"anomaly_model.{detector.MODEL_VERSION}.joblib.tmp"
        ).exists()

    def test_load_restores_last_update(self, tmp_path):
        detector = self._new_detector()
        self._train_cluster(detector, base=50.0)
        assert detector.maybe_retrain() is True
        saved_update = detector.last_update.isoformat()

        path = str(tmp_path / "m.joblib")
        assert detector.save(path) is True

        fresh = self._new_detector()
        assert fresh.load(path) is True
        assert fresh.last_update.isoformat() == saved_update

    def test_load_falls_back_to_prev_on_corrupt(self, tmp_path):
        detector = self._new_detector()
        self._train_cluster(detector, base=50.0)
        assert detector.maybe_retrain() is True

        path = str(tmp_path / "m.joblib")
        assert detector.save(path) is True
        assert detector.save(path) is True

        with open(path, "wb") as fh:
            fh.write(b"not a joblib file")

        fresh = self._new_detector()
        assert fresh.load(path) is True
        assert fresh.get_model_info()["trained_on_real"] is True

    def test_drift_detected_and_pre_serve_gate(self):
        detector = self._new_detector(normal_buffer_size=200)
        self._train_cluster(detector, base=50.0, n_batches=20, batch=10)
        assert detector.maybe_retrain() is True
        assert detector.get_drift_status()["drift_detected"] is False

        self._train_cluster(detector, base=9000.0, n_batches=20, batch=10)
        promoted = detector.maybe_retrain()

        status = detector.get_drift_status()
        assert status["drift_detected"] is True
        assert (
            status["drift_psi"] > 2 * detector.drift_psi_threshold
        ), "fixture no longer produces implausible drift; the gate is untested"
        assert promoted is False
        assert detector.get_drift_status()["consecutive_drift_refusals"] == 1

    def test_pre_serve_gate_yields_after_repeated_refusals(self):
        max_refusals = 3
        detector = self._new_detector(
            normal_buffer_size=200, max_consecutive_drift_refusals=max_refusals
        )
        self._train_cluster(detector, base=50.0, n_batches=20, batch=10)
        assert detector.maybe_retrain() is True

        for attempt in range(1, max_refusals):
            self._train_cluster(detector, base=9000.0, n_batches=20, batch=10)
            assert detector.maybe_retrain() is False, f"refusal {attempt}"
            assert detector.get_drift_status()["consecutive_drift_refusals"] == attempt

        self._train_cluster(detector, base=9000.0, n_batches=20, batch=10)
        assert detector.maybe_retrain() is True
        assert detector.get_drift_status()["consecutive_drift_refusals"] == 0

    def test_pre_serve_gate_never_yields_when_disabled(self):
        detector = self._new_detector(
            normal_buffer_size=200, max_consecutive_drift_refusals=0
        )
        self._train_cluster(detector, base=50.0, n_batches=20, batch=10)
        assert detector.maybe_retrain() is True

        for _ in range(5):
            self._train_cluster(detector, base=9000.0, n_batches=20, batch=10)
            assert detector.maybe_retrain() is False
        assert detector.get_drift_status()["consecutive_drift_refusals"] == 5

    @pytest.mark.asyncio
    async def test_feedback_loop_surfaces_fp_rate(self):
        from datetime import UTC, datetime

        from api.detection.anomaly_detector import (
            AnomalyAlert,
            AnomalySeverity,
            AnomalyType,
        )

        detector = EnhancedAnomalyDetector()
        try:
            assert detector.tier2 is not None
            for aid in ("a1", "a2", "a3"):
                detector.alert_history.append(
                    AnomalyAlert(
                        id=aid,
                        type=AnomalyType.NETWORK_ANOMALY,
                        severity=AnomalySeverity.LOW,
                        confidence=0.5,
                        description="seed",
                        detected_at=datetime.now(UTC),
                        source="test",
                        metadata={},
                    )
                )
            with patch(
                "api.core.worker_mode.is_separate_worker_mode", return_value=False
            ):
                assert await detector.record_anomaly_feedback("a1", false_positive=True)
                assert await detector.record_anomaly_feedback("a2", false_positive=True)
                assert await detector.record_anomaly_feedback(
                    "a3", false_positive=False
                )

            with patch(
                "api.core.worker_mode.is_separate_worker_mode", return_value=False
            ):
                stats = await detector.get_detection_stats()
            assert stats["feedback_false_positives"] == 2
            assert stats["feedback_rate"] == pytest.approx(2 / 3, abs=1e-3)
        finally:
            if detector._running:
                await detector.stop()

    @pytest.mark.asyncio
    async def test_stats_expose_monitoring_fields(self):
        detector = EnhancedAnomalyDetector()
        try:
            with patch(
                "api.core.worker_mode.is_separate_worker_mode", return_value=False
            ):
                stats = await detector.get_detection_stats()
            for key in (
                "model_last_update",
                "model_age_hours",
                "model_stale",
                "model_drift_psi",
                "model_drift_detected",
                "feedback_rate",
            ):
                assert key in stats
        finally:
            if detector._running:
                await detector.stop()

    def test_constructor_honours_knob_overrides(self):
        from api.detection import IncrementalMLDetector

        detector = IncrementalMLDetector(
            min_training_samples=50,
            psi_bins=5,
            pre_serve_drift_multiple=3.0,
            score_history_size=50,
        )
        assert detector.psi_bins == 5
        assert detector.pre_serve_drift_multiple == 3.0
        assert detector.recent_scores.maxlen == 50
