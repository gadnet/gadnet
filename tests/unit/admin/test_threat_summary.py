from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.dashboards import security, threat_summary
from api.auth import refusal_counters
from api.detection import anomaly_detector


@pytest.fixture
def sources(monkeypatch):
    metrics = AsyncMock(
        return_value={
            "total_requests": 10,
            "blocked_requests": 0,
            "failed_auth_attempts": 0,
            "rate_limited_requests": 0,
        }
    )
    stats = AsyncMock(
        return_value={
            "active_alerts": 0,
            "active_severity_distribution": {},
            "model_trained": True,
        }
    )
    monkeypatch.setattr(threat_summary, "_calculate_security_metrics", metrics)
    monkeypatch.setattr(anomaly_detector, "get_detection_stats", stats)
    return metrics, stats


@pytest.mark.asyncio
async def test_successful_empty_reads_are_real_zeros(sources):
    metrics, _ = sources
    result = await threat_summary.get_threat_summary()
    assert result["threat_level"] == "normal"
    assert result["blocked_24h"] == result["failed_auth_24h"] == 0
    assert result["anomaly_active"] == 0
    assert not result["partial"] and not result["unavailable"]
    assert metrics.await_args.kwargs == {"strict": True}


@pytest.mark.asyncio
async def test_counter_failure_preserves_critical_alerts(sources):
    metrics, stats = sources
    metrics.side_effect = OSError("audit unavailable")
    stats.return_value = {
        "active_alerts": 344,
        "active_severity_distribution": {
            "critical": 6,
            "high": 2,
            "medium": 336,
        },
        "model_drift_detected": True,
    }
    result = await threat_summary.get_threat_summary()
    assert result["blocked_24h"] is None and result["failed_auth_24h"] is None
    assert result["anomaly_active"] == 344
    assert result["threat_level"] == "critical"
    assert result["partial"] and not result["unavailable"]


@pytest.mark.asyncio
async def test_missing_anomaly_snapshot_cannot_give_an_all_clear(sources):
    _, stats = sources
    stats.return_value = {}
    result = await threat_summary.get_threat_summary()
    assert result["blocked_24h"] == 0
    assert result["anomaly_active"] is None
    assert result["threat_level"] == "unknown"
    assert result["partial"]


@pytest.mark.asyncio
async def test_both_sources_missing_are_no_data(sources):
    metrics, stats = sources
    metrics.return_value = {}
    stats.side_effect = ConnectionError("worker unavailable")
    result = await threat_summary.get_threat_summary()
    assert result["unavailable"]
    assert result["blocked_24h"] is None
    assert result["anomaly_active"] is None
    assert result["threat_level"] == "unknown"


@pytest.mark.asyncio
async def test_strict_metrics_do_not_fall_back_to_http_401(monkeypatch):
    monkeypatch.setattr(
        security, "db", SimpleNamespace(zrevrangebyscore=AsyncMock(return_value=[]))
    )
    monkeypatch.setattr(
        refusal_counters,
        "count_refusals",
        AsyncMock(return_value=dict.fromkeys(refusal_counters.KINDS, 0)),
    )
    monkeypatch.setattr(
        security, "_count_failed_sign_ins", AsyncMock(return_value=None)
    )
    now = datetime.now(UTC)
    with pytest.raises(OSError, match="Authentication audit"):
        await security._calculate_security_metrics(
            now - timedelta(days=1), now, strict=True
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [None, [], ["broken", None]])
async def test_strict_refusal_read_rejects_incomplete_or_invalid_results(
    monkeypatch, value
):
    monkeypatch.setattr(
        refusal_counters,
        "db",
        type("DB", (), {"mget": AsyncMock(return_value=value)})(),
    )
    with pytest.raises(OSError):
        await refusal_counters.count_refusals(0, 3600, strict=True)


@pytest.mark.asyncio
async def test_missing_hourly_keys_are_valid_zero_counts(monkeypatch):
    monkeypatch.setattr(
        refusal_counters,
        "db",
        type("DB", (), {"mget": AsyncMock(return_value=[None, None])})(),
    )
    assert await refusal_counters.count_refusals(0, 3600, strict=True) == dict.fromkeys(
        refusal_counters.KINDS, 0
    )


@pytest.mark.asyncio
async def test_performance_spikes_do_not_inflate_security_threat_level(sources):
    _, stats = sources
    stats.return_value = {
        "active_alerts": 7,
        "active_severity_distribution": {
            "critical": 7,
        },
        "active_security_severity_distribution": {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
        "model_trained": True,
    }
    result = await threat_summary.get_threat_summary()
    assert result["anomaly_active"] == 7
    assert result["threat_level"] == "normal"
