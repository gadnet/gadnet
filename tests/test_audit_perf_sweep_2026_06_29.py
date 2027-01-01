#!/usr/bin/env python3

from __future__ import annotations

import os
import statistics
from datetime import UTC, datetime, timedelta

import pytest


def test_default_response_class_emits_compact_utf8_json():
    from api import app_factory
    from api.cache import cache_headers
    from api.cache.cache_headers import FastJSONResponse

    assert app_factory.DEFAULT_RESPONSE_CLASS is FastJSONResponse
    assert cache_headers._DefaultJSONResponse is FastJSONResponse
    response = FastJSONResponse(content={"city": "Łódź", "missing": float("nan")})
    assert response.body.decode("utf-8") == '{"city":"Łódź","missing":null}'


def test_conntrack_flow_has_slots():
    from api.network.traffic_accounting.parser import ConntrackFlow

    flow = ConntrackFlow(
        family="ipv4",
        protocol="tcp",
        orig_src="192.168.1.10",
        orig_dst="93.184.216.34",
        orig_sport=12345,
        orig_dport=443,
        orig_bytes=100,
        reply_bytes=200,
    )
    assert not hasattr(flow, "__dict__")
    with pytest.raises((AttributeError, TypeError)):
        flow.unexpected = 1  # type: ignore[attr-defined]


def test_ml_anomaly_result_has_slots():
    from api.detection.tier2 import MLAnomalyResult

    result = MLAnomalyResult(
        is_anomaly=False,
        confidence=0.1,
        anomaly_score=0.0,
        features_used=16,
        model_version="v3.0",
    )
    assert not hasattr(result, "__dict__")
    assert result.timestamp is not None
    with pytest.raises(AttributeError):
        result.unexpected = 1  # type: ignore[attr-defined]


def test_tier1_single_pass_stats_match_statistics():
    from api.detection.tier1 import FastPreFilter

    pre = FastPreFilter()
    metric = "test_metric"
    baseline = [10.0, 11.0, 9.0, 10.5, 9.5, 10.2, 9.8, 10.1, 9.9, 10.3]

    for v in baseline[:-1]:
        assert (
            pre._check_statistical_anomalies({"metric_name": metric, "value": v})
            is None
        )

    assert (
        pre._check_statistical_anomalies({"metric_name": metric, "value": baseline[-1]})
        is None
    )

    window = list(pre.rolling_windows[metric])
    ref_mean = statistics.mean(window)
    ref_stdev = statistics.stdev(window)
    outlier = ref_mean + 100 * ref_stdev
    evidence = pre._check_statistical_anomalies(
        {"metric_name": metric, "value": outlier}
    )
    assert evidence is not None
    assert evidence.rule == "zscore_outlier"

    judged_window = window
    assert evidence.detail["baseline_mean"] == pytest.approx(
        statistics.mean(judged_window), abs=1e-4
    )
    assert evidence.detail["baseline_stdev"] == pytest.approx(
        statistics.stdev(judged_window), abs=1e-4
    )
    assert evidence.detail["sample_count"] == len(judged_window)
    assert evidence.detail["baseline_includes_sample"] is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits only")
def test_model_artifact_perms_gate_rejects_world_writable(tmp_path):
    from api.detection.tier2 import IncrementalMLDetector

    artifact = tmp_path / "anomaly_model.v3.0.joblib"
    artifact.write_bytes(b"not-a-real-model")

    os.chmod(artifact, 0o644)
    assert (
        IncrementalMLDetector._artifact_is_safe(str(artifact), artifact.stat()) is True
    )

    os.chmod(artifact, 0o666)
    assert (
        IncrementalMLDetector._artifact_is_safe(str(artifact), artifact.stat()) is False
    )


def test_unresolved_alerts_age_out():
    import asyncio

    from api.detection.anomaly_detector import (
        AnomalyAlert,
        AnomalySeverity,
        AnomalyType,
        EnhancedAnomalyDetector,
    )

    now = datetime.now(UTC)

    def _alert(aid: str, detected: datetime, resolved: bool, resolved_at=None):
        return AnomalyAlert(
            id=aid,
            type=AnomalyType.NETWORK_ANOMALY,
            severity=AnomalySeverity.LOW,
            confidence=0.5,
            description="t",
            detected_at=detected,
            source="test",
            metadata={},
            resolved=resolved,
            resolved_at=resolved_at,
        )

    det = EnhancedAnomalyDetector()
    det.active_alerts = {
        "fresh_unresolved": _alert("fresh_unresolved", now, False),
        "stale_unresolved": _alert("stale_unresolved", now - timedelta(days=8), False),
        "old_resolved": _alert(
            "old_resolved",
            now - timedelta(days=2),
            True,
            resolved_at=now - timedelta(days=2),
        ),
    }

    asyncio.run(det._cleanup_old_alerts())

    assert "fresh_unresolved" in det.active_alerts
    assert "stale_unresolved" not in det.active_alerts
    assert "old_resolved" not in det.active_alerts


def test_cache_writeback_tasks_drained_on_stop():
    import asyncio

    from api.cache.advanced_cache import AdvancedCache

    async def _run():
        cache = AdvancedCache()

        async def _sleeper():
            await asyncio.sleep(60)

        task = asyncio.create_task(_sleeper())
        cache._writeback_tasks.add(task)
        task.add_done_callback(cache._writeback_tasks.discard)

        await cache.stop()

        assert task.cancelled()
        assert len(cache._writeback_tasks) == 0

    asyncio.run(_run())


def test_wifi_security_monitor_stop_cancels_tasks():
    import asyncio

    from api.network.wireless.wifi_security_monitor import WiFiSecurityMonitor

    async def _run():
        mon = WiFiSecurityMonitor()

        async def _loop():
            await asyncio.sleep(60)

        mon._tasks = [asyncio.create_task(_loop()) for _ in range(3)]
        tasks = list(mon._tasks)

        await mon.shutdown()

        assert all(t.cancelled() for t in tasks)
        assert mon._tasks == []

    asyncio.run(_run())
