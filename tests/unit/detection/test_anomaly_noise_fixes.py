from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.detection.anomaly_detector import (
    AnomalySeverity,
    AnomalyType,
    EnhancedAnomalyDetector,
)
from api.detection.settings import DetectionSettings
from api.detection.tier1 import FastPreFilter
from api.detection.tier2 import MLAnomalyResult
from api.detection.volumetric import device_traffic_events


def test_upload_does_not_confuse_new_sessions_with_open_sessions():
    event = device_traffic_events(
        {"192.168.1.2": {"bytes": 90_000_000, "bytes_out": 80_000_000, "new_conn": 2}},
        interval_seconds=15,
    )[0]
    assert event["new_connections"] == 2
    assert "connection_count" not in event
    flt = FastPreFilter()
    assert flt.classify(event)[0] != "critical"
    assert flt._check_correlated_anomalies(event) is None
    event["active_connections"] = 80
    assert flt._check_correlated_anomalies(event) is None
    event["active_connections"] = 2
    verdict, evidence = flt.classify(event)
    assert verdict == "advisory"
    assert evidence.rule == "exfiltration_shape"


def test_cpu_is_operational_and_cannot_be_auto_enforced():
    detector = EnhancedAnomalyDetector()
    alert = detector._create_alert_from_event(
        {"event_type": "metric", "metric_name": "cpu_usage", "value": 0.991},
        AnomalySeverity.CRITICAL,
        confidence=1,
        source="tier1_critical",
    )
    assert alert.type is AnomalyType.PERFORMANCE_DEGRADATION
    assert alert.severity is AnomalySeverity.HIGH
    assert alert.metadata["enforcement_advisory"] is True
    assert alert.metadata["tactic"] == "operational"
    assert "technique_id" not in alert.metadata


@pytest.mark.asyncio
async def test_resource_alert_requires_sustained_load_and_rearms_after_recovery(
    monkeypatch,
):
    from api.core.config import get_config

    monkeypatch.setattr(
        get_config().monitoring, "ML_ALERT_RESOURCE_SUSTAIN_SECONDS", 120
    )
    monkeypatch.setattr(get_config().monitoring, "ML_ALERT_RESOURCES_ENABLED", True)
    detector = EnhancedAnomalyDetector()
    alert = detector._create_alert_from_event(
        {"event_type": "metric", "metric_name": "cpu_usage", "value": 0.99},
        AnomalySeverity.CRITICAL,
        confidence=1,
        source="tier1_critical",
        metadata={"tier1": {"rule": "threshold_breach", "metric": "cpu_usage"}},
    )
    assert not detector._alert_enabled(alert)
    alert.detected_at += timedelta(seconds=119)
    assert not detector._alert_enabled(alert)
    alert.detected_at += timedelta(seconds=1)
    assert detector._alert_enabled(alert)
    with patch.object(
        detector, "_collect_network_metrics", AsyncMock(return_value={"cpu_usage": 0.2})
    ), patch.object(
        detector, "_collect_security_events", AsyncMock(return_value=[])
    ), patch.object(
        detector, "_enrich_events_with_device_identity", AsyncMock()
    ):
        await detector._collect_all_events()
    assert not detector._alert_enabled(alert)


def make_alert(detector, ip="192.168.1.2", severity=AnomalySeverity.MEDIUM):
    return detector._create_alert_from_event(
        {
            "event_type": "device_traffic",
            "source_ip": ip,
            "metric_name": "connections",
            "value": 48,
        },
        severity,
        confidence=0.03,
        source="tier2_ml",
        metadata={"tier1": {"rule": "zscore_outlier", "metric": "connections"}},
    )


@pytest.mark.asyncio
async def test_ml_requires_a_repeated_device_pattern_to_report_traffic():
    detector = EnhancedAnomalyDetector()
    detector.tier2 = MagicMock(score_threshold=0.0)

    async def score(events):
        return [
            MLAnomalyResult(
                is_anomaly=True,
                anomaly_score=-0.2,
                confidence=0.2,
                features_used=8,
                model_version="test",
            )
            for _ in events
        ]

    detector.tier2.score = score

    def traffic(ip, local_connections, local_destinations, download, upload):
        return {
            "source_ip": ip,
            "event_type": "device_traffic",
            "metric_name": "connections",
            "interval_seconds": 15,
            "traffic_by_destination": {
                "local": {
                    "new_conn": local_connections,
                    "destinations": local_destinations,
                },
                "internet": {
                    "new_conn": 20,
                    "destinations": 20,
                    "bytes": download + upload,
                    "bytes_out": upload,
                },
            },
        }

    a, b = "192.168.1.2", "192.168.1.3"
    router = {"event_type": "metric", "metric_name": "router_rx_mibps"}
    for _ in range(30):
        await detector._process_with_3tier(
            [traffic(ip, 0, 0, 1500, 1500) for ip in (a, b)]
            + [{**router, "value": 0.01}]
        )

    assert not await detector._process_with_3tier(
        [traffic(a, 0, 0, 6_000_000, 180_000), {**router, "value": 0.48}]
    )
    assert not await detector._process_with_3tier(
        [traffic(a, 30, 25, 6_000_000, 180_000)]
    )
    assert not await detector._process_with_3tier(
        [traffic(b, 30, 25, 6_000_000, 180_000)]
    )
    (alert,) = await detector._process_with_3tier(
        [traffic(b, 30, 25, 6_000_000, 180_000)]
    )
    assert alert.metadata["confirmed_traffic_patterns"] == ["local_fanout"]
    assert await detector._process_with_3tier([]) == []
    assert not await detector._process_with_3tier(
        [traffic(b, 30, 25, 6_000_000, 180_000)]
    )
    assert not await detector._process_with_3tier(
        [traffic(a, 0, 0, 2_000_000, 100_000_000)]
    )
    (alert,) = await detector._process_with_3tier(
        [traffic(a, 0, 0, 2_000_000, 100_000_000)]
    )
    assert alert.metadata["confirmed_traffic_patterns"] == ["internet_upload"]
    assert detector.stats["tier2_traffic_suppressed"] == 6


@pytest.mark.asyncio
async def test_legacy_traffic_and_operational_alerts_do_not_raise_security_score():
    detector = EnhancedAnomalyDetector()
    detector._running = True
    operational = detector._create_alert_from_event(
        {"event_type": "metric", "metric_name": "router_rx_mibps"},
        AnomalySeverity.HIGH,
        0.2,
        "tier2_ml",
    )
    legacy = make_alert(detector)
    confirmed = make_alert(detector)
    confirmed.metadata["confirmed_traffic_patterns"] = ["local_fanout"]
    resolved = make_alert(detector)
    resolved.resolved = True
    resolved.metadata["confirmed_traffic_patterns"] = ["local_fanout"]
    for alert in (operational, legacy, confirmed, resolved):
        detector.active_alerts[alert.id] = alert

    with patch.object(
        detector,
        "_collect_network_metrics",
        AsyncMock(return_value={"router_rx_mibps": 1}),
    ):
        state = await detector.analyze_current_state()
    assert state["security_anomaly_score"] == 0.1


def test_incidents_group_by_device_and_reopen_after_resolve():
    detector = EnhancedAnomalyDetector()
    first = make_alert(detector)
    assert not detector._coalesce_alert(first)
    detector.active_alerts[first.id] = first
    second = make_alert(detector)
    second.detected_at = first.detected_at + timedelta(seconds=30)
    assert detector._coalesce_alert(second)
    assert second.id == first.id
    assert second.metadata["occurrences"] == 2
    assert not detector._coalesce_alert(make_alert(detector, "192.168.1.5"))
    assert not detector._coalesce_alert(
        make_alert(detector, severity=AnomalySeverity.HIGH)
    )
    first.resolved = True
    assert not detector._coalesce_alert(make_alert(detector))


@pytest.mark.asyncio
async def test_repeated_incident_updates_storage_without_reenforcement():
    detector = EnhancedAnomalyDetector()
    with patch(
        "api.detection.anomaly_detector.db",
        MagicMock(set=AsyncMock(), zadd=AsyncMock()),
    ), patch(
        "api.detection.enforcement_gate.process",
        AsyncMock(return_value={"mode": "dry_run"}),
    ) as enforce, patch(
        "api.cache.cache_invalidation_manager.invalidate_on_event", AsyncMock()
    ):
        await detector._process_alert(make_alert(detector))
        await detector._process_alert(make_alert(detector))
    assert len(detector.active_alerts) == 1
    assert len(detector.alert_history) == 1
    assert detector.alert_history[0].metadata["occurrences"] == 2
    assert enforce.await_count == 1


def test_settings_reject_invalid_training_buffer_and_unrecognised_fields():
    with pytest.raises(ValueError):
        DetectionSettings(min_training_samples=500, normal_buffer_size=200)
    with pytest.raises(ValueError):
        DetectionSettings(unknown_switch=True)
    with pytest.raises(ValueError):
        DetectionSettings(connections_enabled="false")


@pytest.mark.asyncio
async def test_settings_apply_to_live_model_and_scheduler(monkeypatch):
    from api.core.config import get_config

    detector = EnhancedAnomalyDetector()
    scheduler = MagicMock()
    settings = DetectionSettings(
        score_threshold=-0.05,
        contamination=0.01,
        retrain_interval_minutes=60,
        cpu_threshold_percent=95.0,
    )
    with patch(
        "api.detection.anomaly_detector.db", MagicMock(set=AsyncMock())
    ) as database, patch(
        "api.scheduling.scheduler.get_scheduler", return_value=scheduler
    ), patch(
        "api.core.config.get_config",
        return_value=SimpleNamespace(
            monitoring=get_config().monitoring.model_copy(deep=True)
        ),
    ):
        await detector.apply_detection_settings(settings)
    assert detector.tier1.thresholds["cpu_usage"] == 0.95
    assert detector.tier2.score_threshold == -0.05
    assert detector.tier2.contamination == 0.01
    assert detector.tier2.params["contamination"] == 0.01
    scheduler.reschedule_job.assert_called_once()
    assert database.set.await_args.args[1] == settings.model_dump()


@pytest.mark.asyncio
async def test_audit_event_is_not_fed_into_the_pipeline_every_cycle():
    detector = EnhancedAnomalyDetector()
    event = {"timestamp": datetime.now(UTC).isoformat(), "event_type": "failed_login"}
    fake = MagicMock(
        zrevrangebyscore=AsyncMock(return_value=["security_event:once"]),
        mget=AsyncMock(return_value=[event]),
    )
    with patch("api.detection.anomaly_detector.db", fake):
        assert await detector._collect_security_events() == [event]
        assert await detector._collect_security_events() == []


@pytest.mark.asyncio
async def test_settings_persistence_failure_does_not_report_applied():
    from api.admin.dashboards.anomaly import update_detection_settings

    with patch(
        "api.core.config._set_system_values", side_effect=OSError("read only")
    ), patch.object(
        EnhancedAnomalyDetector, "apply_detection_settings", AsyncMock()
    ) as apply:
        with pytest.raises(Exception) as exc:
            await update_detection_settings(
                DetectionSettings(), MagicMock(username="admin")
            )
    assert exc.value.status_code == 500
    apply.assert_not_awaited()


def test_collector_carries_actual_snapshot_count_instead_of_new_connection_count():
    from api.detection.volumetric import drain_volumetric_events
    from api.network.traffic_accounting.collector import _TrafficAccountingCollector

    collector = _TrafficAccountingCollector()
    flows = [
        SimpleNamespace(orig_src="192.168.1.2", orig_dst="203.0.113.1")
        for _ in range(80)
    ]
    with patch(
        "api.network.traffic_accounting.collector.parse_conntrack_extended",
        return_value=flows,
    ), patch.object(collector, "_warn_if_no_accounting"), patch.object(
        collector, "_novelty_reduce", return_value=[]
    ), patch.object(
        collector, "_compute_deltas", return_value={}
    ):
        collector._parse_and_compute_sync("snapshot")
    drain_volumetric_events()
    delta = SimpleNamespace(bytes_in=0, bytes_out=80_000_000, new_conn=2)
    with patch.object(
        collector, "_router_own_sources", return_value=frozenset()
    ), patch.object(collector, "_poll_interval_seconds", return_value=15):
        collector._emit_device_traffic({("192.168.1.2", "203.0.113.1"): delta})
    event = drain_volumetric_events()[0]
    assert event["active_connections"] == 80
    assert event["new_connections"] == 2
    assert FastPreFilter()._check_correlated_anomalies(event) is None


def test_upload_location_matches_destination_and_represents_most_internet_upload():
    from api.detection.volumetric import drain_volumetric_events
    from api.network.traffic_accounting.collector import _TrafficAccountingCollector

    collector = _TrafficAccountingCollector()
    source = "192.168.1.2"
    outgoing = SimpleNamespace(bytes_in=0, bytes_out=60, new_conn=1)
    other = SimpleNamespace(bytes_in=0, bytes_out=40, new_conn=1)
    deltas = {(source, "8.8.8.8"): outgoing, (source, "1.1.1.1"): other}
    with patch.object(
        collector, "_router_own_sources", return_value=frozenset()
    ), patch(
        "api.network.traffic_accounting.collector.iphash", side_effect=lambda ip: ip
    ):
        collector._emit_device_traffic(
            deltas,
            interval_seconds=15,
            unfamiliar_destinations={
                (source, "8.8.8.8"): ("JP", "Japan"),
                ("192.168.1.3", "1.1.1.1"): ("US", "United States"),
            },
        )
    [event] = drain_volumetric_events()
    assert event["upload_country"]["destination_country_code"] == "JP"
    assert event["upload_country"]["upload_share"] == 0.6
    detector = EnhancedAnomalyDetector()
    alert = detector._create_alert_from_event(
        event,
        AnomalySeverity.MEDIUM,
        0.2,
        "tier2_ml",
        metadata={
            "confirmed_traffic_patterns": ["internet_upload"],
            "feature_evidence": [
                {
                    "feature": "internet_upload_rate_mibps",
                    "observed": 4.0,
                    "baseline_mean": 0.5,
                    "sigma": 3.2,
                }
            ],
        },
    )
    assert "33.55 Mb/s" in alert.description
    assert "60% of internet upload to Japan [JP]" in alert.description
