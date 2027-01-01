#!/usr/bin/env python3
import pytest_asyncio

from datetime import UTC, datetime
from unittest.mock import patch

import pytest


class TestStatisticalAnalyzer:

    @pytest_asyncio.fixture
    def analyzer(self):
        from api.detection import StatisticalAnalyzer

        return StatisticalAnalyzer(window_size=50)

    def test_z_score_calculation(self, analyzer):

        normal_values = [10, 12, 11, 13, 9, 10, 12, 11, 10, 13]
        for value in normal_values:
            analyzer.add_data_point("test_metric", value)

        normal_z_score = analyzer.calculate_z_score("test_metric", 11)
        assert normal_z_score < 2.0

        anomaly_z_score = analyzer.calculate_z_score("test_metric", 50)
        assert anomaly_z_score > 3.0

    def test_trend_change_detection(self, analyzer):

        for i in range(10):
            analyzer.add_data_point("trend_metric", 5 + i * 0.1)

        for i in range(10):
            analyzer.add_data_point("trend_metric", 15 + i * 0.1)

        trend_change = analyzer.detect_trend_change("trend_metric", threshold=0.5)
        assert trend_change is True

    def test_outlier_detection_iqr(self, analyzer):

        normal_data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        for value in normal_data:
            analyzer.add_data_point("outlier_metric", value)

        analyzer.add_data_point("outlier_metric", 100)
        analyzer.add_data_point("outlier_metric", -50)

        outliers = analyzer.detect_outliers_iqr("outlier_metric")

        assert len(outliers) >= 2
        outlier_values = [o["value"] for o in outliers]
        assert 100 in outlier_values
        assert -50 in outlier_values


class TestBehavioralAnalyzer:

    @pytest_asyncio.fixture
    def analyzer(self):
        from api.detection import BehavioralAnalyzer

        return BehavioralAnalyzer()

    @pytest.mark.asyncio
    async def test_user_behavior_analysis(self, analyzer):

        user_id = "test_user_123"

        normal_activity = {
            "session_duration": 3600,
            "accessed_resources": ["/dashboard", "/devices"],
        }

        normal_score = await analyzer.analyze_user_behavior(user_id, normal_activity)
        assert 0.0 <= normal_score <= 0.5

        anomalous_activity = {
            "session_duration": 36000,
            "accessed_resources": ["/admin/sensitive", "/admin/delete"],
        }

        anomaly_score = await analyzer.analyze_user_behavior(
            user_id, anomalous_activity
        )
        assert anomaly_score > 0.3

    @pytest.mark.asyncio
    async def test_device_behavior_analysis(self, analyzer):

        device_id = "test_device_456"

        normal_metrics = {"bytes_sent": 1024, "bytes_received": 2048, "connections": 5}

        normal_score = await analyzer.analyze_device_behavior(device_id, normal_metrics)
        assert 0.0 <= normal_score <= 0.3

        anomalous_metrics = {
            "bytes_sent": 1024000,
            "bytes_received": 2048000,
            "connections": 100,
        }

        anomaly_score = await analyzer.analyze_device_behavior(
            device_id, anomalous_metrics
        )
        assert anomaly_score > 0.3


class TestTier1CorrelationAndAttacks:

    @pytest_asyncio.fixture
    def tier1(self):
        from api.detection import FastPreFilter

        return FastPreFilter()

    def test_exfiltration_correlation_is_advisory(self, tier1):
        event = {
            "event_type": "metric",
            "metric_name": "bandwidth_utilization",
            "bandwidth_utilization": 0.9,
            "connection_count": 3,
            "value": 0.9,
        }
        assert tier1.quick_filter(event) == "advisory"

    def test_normal_traffic_does_not_correlate(self, tier1):
        event = {
            "event_type": "metric",
            "metric_name": "bandwidth_utilization",
            "bandwidth_utilization": 0.9,
            "connection_count": 250,
            "value": 0.9,
        }
        assert tier1.quick_filter(event) != "critical"

    def test_brute_force_fires_critical_via_tier1(self, tier1):
        source_ip = "192.168.1.100"
        category = "normal"
        for _ in range(11):
            category = tier1.quick_filter(
                {"event_type": "failed_login", "source_ip": source_ip}
            )
        assert category == "critical"

    def test_port_scan_fires_critical_via_tier1(self, tier1):
        result = tier1.quick_filter(
            {
                "event_type": "port_scan_attempt",
                "source_ip": "10.0.0.50",
                "unique_ports": 25,
            }
        )
        assert result == "critical"

    def test_correlation_respects_per_zone_overrides(self, tier1):
        from api.detection import FastPreFilter

        custom = FastPreFilter(
            zone_thresholds={
                "iot": {
                    "correlation_bandwidth_floor": 0.95,
                    "correlation_connections_ceiling": 2,
                }
            }
        )
        event = {
            "event_type": "metric",
            "metric_name": "bandwidth_utilization",
            "bandwidth_utilization": 0.9,
            "connection_count": 3,
            "value": 0.9,
            "zone": "iot",
        }
        assert custom.quick_filter(event) != "critical"

    def test_device_type_override_tightens_camera_profile(self):
        from api.detection import FastPreFilter

        cam = FastPreFilter(
            device_type_thresholds={
                "camera": {"correlation_connections_ceiling": 3},
            }
        )
        camera_event = {
            "event_type": "metric",
            "metric_name": "bandwidth_utilization",
            "bandwidth_utilization": 0.9,
            "connection_count": 2,
            "value": 0.9,
            "device_type": "camera",
        }
        assert cam.quick_filter(camera_event) == "advisory"

    def test_device_type_override_wins_over_zone(self):
        from api.detection import FastPreFilter

        det = FastPreFilter(
            zone_thresholds={"iot": {"connections": 500}},
            device_type_thresholds={"camera": {"connections": 20}},
        )
        merged = det._thresholds_for({"zone": "iot", "device_type": "camera"})
        assert merged["connections"] == 20, (
            "device_type override must win over zone override for the same "
            f"metric; got {merged['connections']}"
        )

    def test_no_device_type_falls_back_to_global(self, tier1):
        assert tier1._thresholds_for({"value": 1}) is tier1.thresholds
        assert (
            tier1._thresholds_for({"device_type": "printer", "value": 1})
            is tier1.thresholds
        ), "unconfigured device_type must not allocate a merged dict"


class TestEnhancedAnomalyDetector:

    @pytest_asyncio.fixture
    async def detector(self):
        from api.detection import EnhancedAnomalyDetector

        detector = EnhancedAnomalyDetector()
        await detector.start()
        yield detector
        await detector.stop()

    @pytest.mark.asyncio
    async def test_alert_processing(self, detector):

        from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

        test_alert = AnomalyAlert(
            id="test_alert_123",
            type=AnomalyType.TRAFFIC_SPIKE,
            severity=AnomalySeverity.HIGH,
            confidence=0.85,
            description="Test traffic spike detected",
            detected_at=datetime.now(UTC),
            source="test_system",
            metadata={"test": True},
        )

        await detector._process_alert(test_alert)

        active_alerts = await detector.get_active_alerts()
        alert_ids = [alert.id for alert in active_alerts]
        assert test_alert.id in alert_ids

    @pytest.mark.asyncio
    async def test_alert_resolution(self, detector):

        from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

        test_alert = AnomalyAlert(
            id="resolve_test_456",
            type=AnomalyType.SECURITY_THREAT,
            severity=AnomalySeverity.MEDIUM,
            confidence=0.75,
            description="Test security threat",
            detected_at=datetime.now(UTC),
            source="test_system",
            metadata={},
        )

        await detector._process_alert(test_alert)

        success = await detector.resolve_alert(test_alert.id)
        assert success is True

        assert detector.active_alerts[test_alert.id].resolved is True

    @pytest.mark.asyncio
    async def test_alert_resolution_survives_db_failure(self, detector):
        from unittest.mock import AsyncMock, patch

        from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

        test_alert = AnomalyAlert(
            id="resolve_db_down_999",
            type=AnomalyType.SECURITY_THREAT,
            severity=AnomalySeverity.MEDIUM,
            confidence=0.75,
            description="Test resilience to db failure",
            detected_at=datetime.now(UTC),
            source="test_system",
            metadata={},
        )
        await detector._process_alert(test_alert)

        broken_db = AsyncMock()
        broken_db.set = AsyncMock(side_effect=RuntimeError("simulated Redis hiccup"))
        with patch("api.detection.anomaly_detector.db", broken_db):
            success = await detector.resolve_alert(test_alert.id)

        assert success is True
        assert detector.active_alerts[test_alert.id].resolved is True
        assert detector.active_alerts[test_alert.id].resolved_at is not None

    @pytest.mark.asyncio
    async def test_resolve_unknown_alert_returns_false(self, detector):
        success = await detector.resolve_alert("nonexistent_alert_id")
        assert success is False

    @pytest.mark.asyncio
    async def test_detection_statistics(self, detector):

        from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

        for i in range(5):
            alert = AnomalyAlert(
                id=f"stats_test_{i}",
                type=AnomalyType.NETWORK_ANOMALY,
                severity=AnomalySeverity.LOW,
                confidence=0.6,
                description=f"Test alert {i}",
                detected_at=datetime.now(UTC),
                source="test_system",
                metadata={},
            )
            await detector._process_alert(alert)

        stats = await detector.get_detection_stats()

        assert stats["total_alerts"] >= 5
        assert stats["active_alerts"] >= 5
        assert "severity_distribution" in stats
        assert "type_distribution" in stats
        assert stats["system_status"] == "running"

    @pytest.mark.skip(
        reason="Integration test - requires functional metrics collection system"
    )
    @pytest.mark.asyncio
    async def test_metric_collection_integration(self, detector):

        with patch("api.detection.anomaly_detector.advanced_cache") as mock_cache:
            mock_cache.get.return_value = {
                "system_stats": {"cpu_usage": 75.0, "memory_percent": 60.0},
                "network_stats": {
                    "active_connections": 150,
                    "total_bandwidth_in": 1048576,
                    "interfaces": [{"errors": 5}, {"errors": 2}],
                },
            }

            metrics = await detector._collect_network_metrics()

            assert metrics is not None
            assert "cpu_usage" in metrics
            assert "connection_count" in metrics
            assert metrics["cpu_usage"] == 0.75
            assert metrics["connection_count"] == 150


class TestAnomalyDetectionAPI:

    @pytest.mark.skip(
        reason="Integration test - requires functional FastAPI app and database"
    )
    @pytest.mark.asyncio
    async def test_get_anomaly_alerts_endpoint(self):

        with patch("api.admin.dashboards.anomaly.anomaly_detector") as mock_detector:
            from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

            test_alert = AnomalyAlert(
                id="api_test_alert",
                type=AnomalyType.TRAFFIC_SPIKE,
                severity=AnomalySeverity.HIGH,
                confidence=0.9,
                description="API test alert",
                detected_at=datetime.now(UTC),
                source="api_test",
                metadata={"test": True},
            )

            mock_detector.get_active_alerts.return_value = [test_alert]

            from api.admin.dashboards.anomaly import get_anomaly_alerts
            from api.auth.models import User

            mock_user = User(username="admin", roles=["admin"], is_active=True)

            alerts = await get_anomaly_alerts(current_user=mock_user)

            assert len(alerts) == 1
            assert alerts[0].id == "api_test_alert"
            assert alerts[0].type == "traffic_spike"
            assert alerts[0].severity == "high"

    @pytest.mark.skip(
        reason="Integration test - requires functional FastAPI app and database"
    )
    @pytest.mark.asyncio
    async def test_resolve_alert_endpoint(self):

        with patch("api.admin.dashboards.anomaly.anomaly_detector") as mock_detector:
            mock_detector.resolve_alert.return_value = True

            from api.admin.dashboards.anomaly import resolve_anomaly_alert
            from api.auth.models import User

            mock_user = User(username="admin", roles=["admin"], is_active=True)

            result = await resolve_anomaly_alert(
                "test_alert_id", current_user=mock_user
            )

            assert result["success"] is True
            assert "resolved_at" in result
            mock_detector.resolve_alert.assert_called_once_with("test_alert_id")

    @pytest.mark.skip(
        reason="Integration test - requires functional FastAPI app and database"
    )
    @pytest.mark.asyncio
    async def test_anomaly_statistics_endpoint(self):

        with patch("api.admin.dashboards.anomaly.anomaly_detector") as mock_detector:
            mock_detector.get_detection_stats.return_value = {
                "total_alerts": 10,
                "active_alerts": 3,
                "resolved_alerts": 7,
                "severity_distribution": {"high": 2, "medium": 5, "low": 3},
                "type_distribution": {"traffic_spike": 4, "security_threat": 6},
                "ml_enabled": True,
                "model_trained": True,
                "model_samples_seen": 1200,
                "tier2_anomalies": 4,
                "tier2_normal": 96,
                "system_status": "running",
            }

            from api.admin.dashboards.anomaly import get_anomaly_statistics
            from api.auth.models import User

            mock_user = User(username="admin", roles=["admin"], is_active=True)

            stats = await get_anomaly_statistics(current_user=mock_user)

            assert stats.total_alerts == 10
            assert stats.active_alerts == 3
            assert stats.model_trained is True
            assert stats.model_samples_seen == 1200
            assert stats.system_status == "running"


class TestAnomalyDetectionPerformance:

    @pytest.mark.asyncio
    async def test_detection_performance_under_load(self):

        from api.detection import EnhancedAnomalyDetector

        detector = EnhancedAnomalyDetector()
        await detector.start()

        try:
            import time

            start_time = time.time()

            async def generate_alerts():
                from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType

                for i in range(100):
                    alert = AnomalyAlert(
                        id=f"perf_test_{i}",
                        type=AnomalyType.NETWORK_ANOMALY,
                        severity=AnomalySeverity.LOW,
                        confidence=0.5,
                        description=f"Performance test alert {i}",
                        detected_at=datetime.now(UTC),
                        source="perf_test",
                        metadata={"test_id": i},
                    )
                    await detector._process_alert(alert)

            await generate_alerts()

            processing_time = time.time() - start_time

            assert processing_time < 5.0

            stats = await detector.get_detection_stats()
            assert stats["total_alerts"] >= 100

        finally:
            await detector.stop()

    @pytest.mark.asyncio
    async def test_statistical_analyzer_memory_usage(self):

        from api.detection import StatisticalAnalyzer

        analyzer = StatisticalAnalyzer(window_size=1000)

        for i in range(5000):
            analyzer.add_data_point("memory_test", i % 100)

        assert len(analyzer.data_windows["memory_test"]) <= 1000

        z_score = analyzer.calculate_z_score("memory_test", 500)
        assert z_score > 0


try:
    from api.detection.tier2 import ML_AVAILABLE
except Exception:  # pragma: no cover
    ML_AVAILABLE = False

requires_ml = pytest.mark.skipif(
    not ML_AVAILABLE, reason="scikit-learn not installed (Tier 2 disabled)"
)


def _normal_events(n: int) -> list[dict]:
    import random

    rng = random.Random(42)
    events = []
    for i in range(n):
        events.append(
            {
                "event_type": "metric",
                "zone": "management",
                "severity": "low",
                "source_ip": f"192.168.1.{i % 20}",
                "timestamp": datetime(2026, 1, 1, 12, tzinfo=UTC).isoformat(),
                "bandwidth": 10.0 + rng.uniform(-2.0, 2.0),
                "connections": 20.0 + rng.uniform(-3.0, 3.0),
                "latency": 15.0 + rng.uniform(-2.0, 2.0),
                "packet_loss": 0.0,
                "value": 1.0,
                "duration": 1.0,
            }
        )
    return events


def _outlier_event() -> dict:
    return {
        "event_type": "metric",
        "zone": "management",
        "severity": "critical",
        "source_ip": "192.168.1.250",
        "timestamp": datetime(2026, 1, 1, 12, tzinfo=UTC).isoformat(),
        "bandwidth": 100000.0,
        "connections": 50000.0,
        "latency": 9000.0,
        "packet_loss": 0.9,
        "value": 9999.0,
        "duration": 9999.0,
    }


class TestTier2MLDetector:

    @requires_ml
    def test_feature_extractor_determinism(self):
        from api.detection import FeatureExtractor

        extractor = FeatureExtractor()
        event = {
            "source_ip": "10.0.0.5",
            "dest_ip": "8.8.8.8",
            "event_type": "metric",
            "timestamp": "2026-05-27T12:00:00+00:00",
        }
        v1 = extractor.extract_all_features(dict(event))
        v2 = extractor.extract_all_features(dict(event))
        assert list(v1) == list(v2)

    @requires_ml
    @pytest.mark.asyncio
    async def test_warmup_gate_suppresses_scoring(self):
        from api.detection.tier2 import IncrementalMLDetector

        detector = IncrementalMLDetector(min_training_samples=50)
        results = await detector.score(_normal_events(5))
        assert len(results) == 5
        assert all(not r.is_anomaly for r in results)

    @requires_ml
    @pytest.mark.asyncio
    async def test_learns_normal_and_flags_outlier(self):
        from api.detection.tier2 import IncrementalMLDetector

        detector = IncrementalMLDetector(min_training_samples=50)
        detector.learn_normal(_normal_events(120))
        assert detector.maybe_retrain() is True
        assert detector._trained_on_real is True

        results = await detector.score([_outlier_event()])
        assert len(results) == 1
        assert results[0].is_anomaly is True

    @requires_ml
    @pytest.mark.asyncio
    async def test_save_load_round_trip(self, tmp_path):
        from api.detection.tier2 import IncrementalMLDetector

        detector = IncrementalMLDetector(min_training_samples=50)
        detector.learn_normal(_normal_events(120))
        detector.maybe_retrain()

        path = str(tmp_path / "anomaly_model.joblib")
        assert detector.save(path) is True

        reloaded = IncrementalMLDetector(min_training_samples=50)
        assert reloaded.load(path) is True
        assert reloaded._trained_on_real is True

        results = await reloaded.score([_outlier_event()])
        assert results[0].is_anomaly is True

    @pytest.mark.asyncio
    async def test_graceful_degrade_stub(self):
        from api.detection.tier2 import IncrementalMLDetectorStub

        stub = IncrementalMLDetectorStub()
        stub.learn_normal([{"event_type": "metric"}])
        assert await stub.score([{"event_type": "metric"}]) == []
        assert stub.maybe_retrain() is False
        assert stub.save("ignored") is False
        assert stub.load("ignored") is False


class TestAlertDescription:

    def test_ml_description_names_drivers_and_score(self):
        from api.detection import EnhancedAnomalyDetector

        desc = EnhancedAnomalyDetector._build_alert_description(
            "tier2_ml",
            "network_anomaly",
            {
                "feature_drivers": ["bandwidth", "connections", "latency"],
                "anomaly_score": -0.42,
            },
        )
        assert "bandwidth" in desc
        assert "connections" in desc
        assert "latency" in desc
        assert "-0.42" in desc
        assert "network_anomaly" in desc

    def test_ml_description_without_score_omits_suffix(self):
        from api.detection import EnhancedAnomalyDetector

        desc = EnhancedAnomalyDetector._build_alert_description(
            "tier2_ml",
            "network_anomaly",
            {"feature_drivers": ["bandwidth"]},
        )
        assert "bandwidth" in desc
        assert "score" not in desc

    def test_non_ml_description_keeps_flat_template(self):
        from api.detection import EnhancedAnomalyDetector

        desc = EnhancedAnomalyDetector._build_alert_description(
            "tier1",
            "failed_login",
            {},
        )
        assert desc == "TIER1: failed_login anomaly detected"


class TestIpsEnforcementEndpoints:

    @pytest.fixture
    def ips_cfg(self):
        from api.core.config import get_config

        sec = get_config().security
        keys = (
            "IPS_ENFORCEMENT_MODE",
            "IPS_AUTO_TYPES",
            "IPS_AUTO_CRITICAL",
            "IPS_AUTO_EXPIRE_HOURS",
            "IPS_REQUIRE_TIER_AGREEMENT",
        )
        saved = {k: getattr(sec, k, None) for k in keys}
        try:
            yield sec
        finally:
            for k, v in saved.items():
                setattr(sec, k, v)

    @staticmethod
    def _user():
        from types import SimpleNamespace

        return SimpleNamespace(username="admin")

    @pytest.mark.asyncio
    async def test_get_ips_config_returns_live_values(self, ips_cfg):
        from api.admin.dashboards.anomaly import get_ips_config

        ips_cfg.IPS_ENFORCEMENT_MODE = "dry_run"
        ips_cfg.IPS_AUTO_TYPES = "security_threat"
        ips_cfg.IPS_AUTO_CRITICAL = True
        ips_cfg.IPS_AUTO_EXPIRE_HOURS = 12
        ips_cfg.IPS_REQUIRE_TIER_AGREEMENT = False

        res = await get_ips_config(current_user=self._user())
        assert res["enforcement_mode"] == "dry_run"
        assert res["auto_types"] == ["security_threat"]
        assert res["auto_critical"] is True
        assert res["auto_expire_hours"] == 12
        assert res["require_tier_agreement"] is False
        assert isinstance(res["known_anomaly_types"], list)
        assert "security_threat" in res["known_anomaly_types"]

    @pytest.mark.asyncio
    async def test_put_ips_config_persists_and_live_applies(self, ips_cfg):
        from unittest.mock import AsyncMock

        from api.admin.dashboards.anomaly import IpsConfigUpdate, update_ips_config

        ips_cfg.IPS_ENFORCEMENT_MODE = "dry_run"
        ips_cfg.IPS_AUTO_EXPIRE_HOURS = 1

        with patch("api.core.config._set_system_values") as mock_set, patch(
            "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced"
        ), patch(
            "api.admin.dashboards.anomaly._rate_limit_ips_mode_change",
            new=AsyncMock(),
        ), patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            new=AsyncMock(),
        ) as mock_audit:
            res = await update_ips_config(
                IpsConfigUpdate(enforcement_mode="auto", auto_expire_hours=24),
                current_user=self._user(),
            )

        assert res["success"] is True
        assert ips_cfg.IPS_ENFORCEMENT_MODE == "auto"
        assert ips_cfg.IPS_AUTO_EXPIRE_HOURS == 24
        mock_set.assert_called_once_with(
            {"IPS_ENFORCEMENT_MODE": "auto", "IPS_AUTO_EXPIRE_HOURS": "24"}
        )
        assert mock_audit.await_count == 1
        assert mock_audit.await_args.kwargs["event_type"] == "ips_config_updated"
        assert mock_audit.await_args.kwargs["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_put_ips_config_rejects_invalid(self, ips_cfg):
        from api.admin.dashboards.anomaly import IpsConfigUpdate, update_ips_config
        from api.core.exceptions import HTTPValidationError

        user = self._user()
        with patch("api.core.config._set_system_values"), patch(
            "api.admin.dashboards.anomaly._", new=lambda s, *a, **k: s
        ):
            with pytest.raises(HTTPValidationError):
                await update_ips_config(
                    IpsConfigUpdate(enforcement_mode="paranoid"), current_user=user
                )
            with pytest.raises(HTTPValidationError):
                await update_ips_config(
                    IpsConfigUpdate(auto_expire_hours=0), current_user=user
                )
            with pytest.raises(HTTPValidationError):
                await update_ips_config(
                    IpsConfigUpdate(auto_types="not_a_real_type"), current_user=user
                )

    @pytest.mark.asyncio
    async def test_should_auto_enforce_observes_put_mode(self, ips_cfg):
        from unittest.mock import AsyncMock

        from api.admin.dashboards.anomaly import IpsConfigUpdate, update_ips_config
        from api.detection import AnomalyAlert, AnomalySeverity, AnomalyType
        from api.detection.enforcement_gate import (
            EnforcementMode,
            should_auto_enforce,
        )

        ips_cfg.IPS_ENFORCEMENT_MODE = "dry_run"
        ips_cfg.IPS_AUTO_CRITICAL = True

        with patch("api.core.config._set_system_values"), patch(
            "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced"
        ), patch(
            "api.admin.dashboards.anomaly._rate_limit_ips_mode_change",
            new=AsyncMock(),
        ), patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            new=AsyncMock(),
        ):
            await update_ips_config(
                IpsConfigUpdate(enforcement_mode="auto"), current_user=self._user()
            )

        alert = AnomalyAlert(
            id="a1",
            type=AnomalyType.SECURITY_THREAT,
            severity=AnomalySeverity.CRITICAL,
            confidence=0.9,
            description="critical test alert",
            detected_at=datetime.now(UTC),
            source="test",
            metadata={"source_mac": "aa:bb:cc:dd:ee:ff"},
        )
        assert should_auto_enforce(alert).mode is EnforcementMode.AUTO

    @pytest.mark.asyncio
    async def test_list_ips_blocked_filters_ips_enforcer(self):
        from unittest.mock import AsyncMock

        from api.admin.dashboards.anomaly import list_ips_blocked_devices
        from api.network.firewall import (
            FirewallAction,
            FirewallChain,
            FirewallRule,
        )

        now = datetime.now(UTC)
        rules = [
            FirewallRule(
                rule_id="r1",
                chain=FirewallChain.FORWARD,
                action=FirewallAction.DROP,
                source_mac="aa:bb:cc:dd:ee:ff",
                created_at=now,
                created_by="ips_enforcer",
            ),
            FirewallRule(
                rule_id="r2",
                chain=FirewallChain.FORWARD,
                action=FirewallAction.DROP,
                source_mac="11:22:33:44:55:66",
                created_at=now,
                created_by="admin",
            ),
            FirewallRule(
                rule_id="r3",
                chain=FirewallChain.FORWARD,
                action=FirewallAction.ACCEPT,
                source_mac="77:88:99:aa:bb:cc",
                created_at=now,
                created_by="ips_enforcer",
            ),
        ]
        with patch(
            "api.network.firewall.firewall_manager.get_active_rules",
            new=AsyncMock(return_value=rules),
        ), patch(
            "api.devices.manager.device_manager.get_device_session_with_fallback",
            new=AsyncMock(return_value=None),
        ):
            res = await list_ips_blocked_devices(current_user=self._user())

        assert res["count"] == 1
        assert res["blocked"][0]["mac"] == "aa:bb:cc:dd:ee:ff"
        assert res["blocked"][0]["rule_id"] == "r1"

    @pytest.mark.asyncio
    async def test_release_device_reports_partial_failure(self):
        from unittest.mock import AsyncMock

        from api.admin.dashboards.anomaly import release_ips_blocked_device

        with patch(
            "api.network.firewall.firewall_manager.remove_device_rule",
            new=AsyncMock(return_value=True),
        ) as mock_rm, patch(
            "api.network.zones.zone_manager.move_device_to_zone",
            new=AsyncMock(side_effect=RuntimeError("zone manager down")),
        ), patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            new=AsyncMock(),
        ) as mock_audit:
            res = await release_ips_blocked_device(
                "AA-BB-CC-DD-EE-FF",
                target_zone="trusted",
                current_user=self._user(),
            )

        assert res["success"] is False
        assert res["mac"] == "aa:bb:cc:dd:ee:ff"
        assert res["target_zone"] == "trusted"
        assert res["actions"]["remove_drop_rule"] == "ok"
        assert res["actions"]["move_to_zone"].startswith("error:")
        mock_rm.assert_awaited_once()
        assert mock_audit.await_args.kwargs["event_type"] == "ips_device_released"
        assert mock_audit.await_args.kwargs["details"]["released"] is False
        assert mock_audit.await_args.kwargs["details"]["retry_pending"] is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
