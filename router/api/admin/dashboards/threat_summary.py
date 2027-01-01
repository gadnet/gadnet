import math
from datetime import UTC, datetime, timedelta
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from .security import _calculate_security_metrics, _calculate_threat_level

_logger = get_module_logger(__name__)
_SEVERITIES = {"normal": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _count(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )


async def get_threat_summary() -> dict[str, Any]:
    result: dict[str, Any] = {
        "threat_level": "unknown",
        "blocked_24h": None,
        "failed_auth_24h": None,
        "rate_limited_24h": None,
        "anomaly_active": None,
        "anomaly_severity": None,
        "ml_model_trained": None,
        "ml_model_stale": None,
        "ml_drift_detected": None,
        "ml_drift_psi": None,
        "ml_model_age_hours": None,
        "metrics_available": False,
        "anomaly_available": False,
    }
    try:
        now = datetime.now(UTC)
        metrics = await _calculate_security_metrics(
            now - timedelta(days=1), now, strict=True
        )
        names = (
            "total_requests",
            "blocked_requests",
            "failed_auth_attempts",
            "rate_limited_requests",
        )
        if not all(_count(metrics.get(name)) for name in names):
            raise ValueError("Incomplete security metrics")
        result.update(
            metrics_available=True,
            blocked_24h=metrics["blocked_requests"],
            failed_auth_24h=metrics["failed_auth_attempts"],
            rate_limited_24h=metrics["rate_limited_requests"],
            threat_level=_calculate_threat_level(metrics),
        )
    except Exception as exc:
        _logger.debug("Threat card access counters unavailable: %s", exc)

    try:
        from ...detection import anomaly_detector

        stats = await anomaly_detector.get_detection_stats()
        if not _count(stats.get("active_alerts")):
            raise ValueError("Anomaly snapshot unavailable")
        severity = stats.get("active_severity_distribution")
        if not isinstance(severity, dict) or not all(
            _count(v) for v in severity.values()
        ):
            raise ValueError("Anomaly severity unavailable")
        if sum(severity.values()) != stats["active_alerts"]:
            raise ValueError("Incomplete anomaly severity counts")
        result.update(
            anomaly_available=True,
            anomaly_active=stats["active_alerts"],
            anomaly_severity=severity,
            ml_model_trained=stats.get("model_trained"),
            ml_model_stale=stats.get("model_stale"),
            ml_drift_detected=stats.get("model_drift_detected"),
            ml_drift_psi=stats.get("model_drift_psi"),
            ml_model_age_hours=stats.get("model_age_hours"),
        )
        level = result["threat_level"]
        security_severity = (
            stats.get("active_security_severity_distribution")
            if isinstance(stats.get("active_security_severity_distribution"), dict)
            else severity
        )
        for name in ("critical", "high", "medium", "low"):
            if security_severity.get(name, 0) > 0:
                if _SEVERITIES[name] > _SEVERITIES.get(level, -1):
                    result["threat_level"] = name
                break
    except Exception as exc:
        _logger.debug("Threat card anomaly snapshot unavailable: %s", exc)

    complete = result["metrics_available"] and result["anomaly_available"]
    if not complete and result["threat_level"] in ("normal", "low"):
        result["threat_level"] = "unknown"
    result["partial"] = not complete
    result["unavailable"] = not (
        result["metrics_available"] or result["anomaly_available"]
    )
    return result
