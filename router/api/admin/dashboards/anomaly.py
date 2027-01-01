#!/usr/bin/env python3

import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field

from api.i18n import _

from ...auth.dependencies import (
    get_current_user_from_request,
    require_admin,
    verify_csrf_token_state_changing,
)
from ...auth.models import User
from ...cache.advanced_cache import CacheLevel, advanced_cache
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPValidationError,
)
from ...detection import AnomalyAlert, AnomalySeverity, AnomalyType, anomaly_detector
from ...detection.settings import DetectionSettings, runtime_values, settings_values
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ..routes._common import crud_endpoint

if TYPE_CHECKING:
    from ...network.firewall import FirewallRule

anomaly_router = APIRouter(
    prefix="/admin/api/anomaly",
    tags=["anomaly-detection"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class DetectionSettingsResponse(BaseModel):
    settings: DetectionSettings
    application_status: str


class DetectionSettingsUpdatedResponse(DetectionSettingsResponse):
    success: bool
    training_changes: str


@anomaly_router.get(
    "/settings", responses=ADMIN_RESPONSES | {200: {"model": DetectionSettingsResponse}}
)
async def get_detection_settings():
    from ...core.config import get_config
    from ...core.database import db

    configured = settings_values(get_config().monitoring)
    applied = await db.get("anomaly:settings:applied")
    return {
        "settings": configured,
        "application_status": "applied" if applied == configured else "unconfirmed",
    }


@anomaly_router.put(
    "/settings",
    responses=WRITE_RESPONSES | {200: {"model": DetectionSettingsUpdatedResponse}},
)
async def update_detection_settings(
    body: DetectionSettings,
    current_user: User = Depends(get_current_user_from_request),
):
    from ...core.config import _set_system_values, get_config
    from ...core.worker_mode import is_separate_worker_mode

    values = runtime_values(body)
    serialized = {
        k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in values.items()
    }
    try:
        _set_system_values(serialized)
    except (OSError, ValueError) as exc:
        raise HTTPInternalError(detail=_("Failed to save detection settings.")) from exc
    for key, value in values.items():
        setattr(get_config().monitoring, key, value)
    from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

    schedule_lbu_commit_debounced(reason="anomaly_settings")

    status = "pending_worker"
    if is_separate_worker_mode() and not anomaly_detector._running:
        await anomaly_detector._publish_anomaly_control(
            "apply_detection_settings", settings=body.model_dump()
        )
    else:
        try:
            await anomaly_detector.apply_detection_settings(body)
            status = "applied"
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Detection settings saved; live apply failed: %s", exc
            )
            status = "saved_not_applied"
    from ...infrastructure.logging.audit_logger import audit_logger

    try:
        await audit_logger.log_security_event(
            event_type="anomaly_settings_updated",
            username=current_user.username,
            details={"settings": body.model_dump(), "application_status": status},
            severity="medium",
        )
    except Exception as exc:
        get_module_logger(__name__).warning("Detection settings audit failed: %s", exc)
    return {
        "success": True,
        "settings": body.model_dump(),
        "application_status": status,
        "training_changes": "Contamination takes effect at the next successful training.",
    }


class AnomalyAlertResponse(BaseModel):

    id: str
    type: str
    severity: str
    confidence: float
    description: str
    detected_at: str
    source: str
    metadata: dict[str, Any]
    resolved: bool
    resolved_at: str | None = None


class AnomalyStatsResponse(BaseModel):

    total_alerts: int
    active_alerts: int = Field(..., description="Open alerts that need attention")
    informational_alerts: int = 0
    resolved_alerts: int
    severity_distribution: dict[str, int]
    type_distribution: dict[str, int]
    ml_enabled: bool
    model_trained: bool
    model_samples_seen: int
    tier2_anomalies: int
    tier2_normal: int
    tier2_unassessed: int = 0
    model_cohorts_total: int = 0
    model_cohorts_trained: int = 0
    model_cohorts_warming: int = 0
    model_cohort_evictions: int = 0
    model_max_cohorts: int | None = None
    model_cohorts_evicting: bool = False
    model_cohorts: dict[str, Any] = Field(default_factory=dict)
    system_status: str
    model_last_update: str | None = None
    model_age_hours: float | None = None
    model_stale: bool = False
    model_drift_psi: float | None = None
    model_drift_detected: bool = False
    model_score_mean: float | None = None
    model_score_samples: int | None = None
    model_score_p50: float | None = None
    model_score_p95: float | None = None
    model_drift_alerts: int = 0
    feedback_false_positives: int = 0
    feedback_rate: float = 0.0


class AnomalyMetricsResponse(BaseModel):

    timestamp: str
    cpu_usage_anomaly: float
    memory_usage_anomaly: float
    network_traffic_anomaly: float
    connection_count_anomaly: float
    security_events_anomaly: float


class AnomalyResolveResponse(BaseModel):

    success: bool
    message: str
    resolved_at: str
    resolved_by: str


class AnomalyFeedbackResponse(BaseModel):

    success: bool
    alert_id: str
    classification: str


class AnomalyTrendsResponse(BaseModel):

    time_period_hours: int
    total_alerts: int
    alerts_by_hour: dict[str, int]
    severity_trends: dict[str, int]
    type_trends: dict[str, int]
    confidence_average: float


class DetectionBaselineResponse(BaseModel):

    success: bool
    retrained: bool | None = None
    persisted: bool | None = None
    dispatched_to_worker: bool = False
    message: str | None = None
    triggered_at: str
    triggered_by: str
    ml_enabled: bool
    samples_seen: int | None = None
    model_last_update: str | None = None
    drift_psi: float | None = None
    drift_detected: bool = False


class AnomalyDetectionConfigResponse(BaseModel):

    detection_enabled: bool
    statistical_window_size: int
    behavioral_learning_period_days: int
    ml: dict[str, Any]
    tier1_thresholds: dict[str, Any]
    tier1_zone_overrides: dict[str, Any]
    security_patterns: dict[str, Any]


class TestAnomalyResponse(BaseModel):

    success: bool
    alert_id: str
    message: str
    generated_at: str


class IpsConfigResponse(BaseModel):

    enforcement_mode: str
    auto_types: list[str]
    auto_critical: bool
    auto_expire_hours: int
    require_tier_agreement: bool
    known_anomaly_types: list[str]
    portscan_detection_enabled: bool = True
    portscan_allow_sources: list[str] = []
    bruteforce_detection_enabled: bool = True
    enforcement_zones: list[str] = Field(default_factory=lambda: ["*"])
    zone_options: list[dict[str, str]] = Field(default_factory=list)


class IpsConfigUpdateResponse(BaseModel):

    success: bool
    changed: list[str]
    config: IpsConfigResponse


class IpsBlockedListResponse(BaseModel):

    blocked: list[dict[str, Any]]
    count: int


class IpsReleaseResponse(BaseModel):

    success: bool
    mac: str
    target_zone: str
    actions: dict[str, Any]


@anomaly_router.get(
    "/alerts",
    response_model=list[AnomalyAlertResponse],
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get anomaly detection alerts",
)
async def get_anomaly_alerts(
    severity: str | None = Query(None, description="Filter by severity"),
    limit: int = Query(100, ge=1, le=1000, description="Number of alerts to return"),
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        severity_filter = None
        if severity:
            try:
                severity_filter = AnomalySeverity(severity.lower())
            except ValueError as ve:
                raise HTTPValidationError(
                    detail=_(
                        "Invalid severity: %(severity)s. Must be one of: low, medium, high, critical"
                    )
                    % {"severity": severity},
                ) from ve

        alerts = await anomaly_detector.get_active_alerts(severity_filter)

        alerts = alerts[:limit]

        response_alerts = []
        for alert in alerts:
            response_alerts.append(
                AnomalyAlertResponse(
                    id=alert.id,
                    type=alert.type.value,
                    severity=alert.severity.value,
                    confidence=alert.confidence,
                    description=alert.description,
                    detected_at=alert.detected_at.isoformat(),
                    source=alert.source,
                    metadata=alert.metadata,
                    resolved=alert.resolved,
                    resolved_at=(
                        alert.resolved_at.isoformat() if alert.resolved_at else None
                    ),
                )
            )

        get_module_logger(__name__).info(
            f"Retrieved {len(response_alerts)} anomaly alerts for user {current_user.username}"
        )
        return response_alerts

    except HTTPValidationError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error retrieving anomaly alerts: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.post(
    "/alerts/{alert_id}/resolve",
    response_model=AnomalyResolveResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Resolve an anomaly alert",
)
@crud_endpoint("anomaly alert", "resolve")
async def resolve_anomaly_alert(
    alert_id: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        success = await anomaly_detector.resolve_alert(alert_id)

        if not success:
            raise HTTPNotFoundError(detail=_("Alert not found or already resolved"))

        get_module_logger(__name__).info(
            f"Alert {alert_id} resolved by user {current_user.username}"
        )

        return {
            "success": True,
            "message": f"Alert {alert_id} resolved successfully",
            "resolved_at": datetime.now(UTC).isoformat(),
            "resolved_by": current_user.username,
        }

    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error resolving alert {alert_id}: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


class AnomalyReviewResponse(BaseModel):

    alert_id: str
    verdict: str = Field(..., description="expected | check | suspicious")
    needed_attention: bool
    reasons: list[dict[str, Any]]
    facts: dict[str, Any]
    reviewed_at: str


@anomaly_router.get(
    "/alerts/{alert_id}/review",
    response_model=AnomalyReviewResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="The router's own review of an open anomaly alert",
)
async def review_anomaly_alert(
    alert_id: str, current_user: User = Depends(get_current_user_from_request)
):
    from ...detection.alert_review import review_alert

    try:
        alerts = await anomaly_detector.get_active_alerts()
        alert = next((a for a in alerts if a.id == alert_id), None)
    except Exception as e:
        get_module_logger(__name__).error(f"Error reading alert {alert_id}: {e}")
        raise HTTPInternalError(detail=_("Internal server error")) from e
    if alert is None:
        raise HTTPNotFoundError(detail=_("Alert not found or already resolved"))
    try:
        return await review_alert(alert)
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error reviewing alert {alert_id}: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


class AlertExceptionRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    kind: Literal["mute", "trust"]
    days: Literal[1, 7, 30] | None = Field(None, description="None = until removed")
    destination: str | None = Field(
        None, max_length=253, description="For trust: a destination the review names"
    )


class AlertExceptionResponse(BaseModel):

    id: str
    kind: str
    subject: str = Field(..., description="Device MAC, or 'router'")
    label: str
    signals: list[str]
    destination: str | None = None
    until: str | None = None
    created_at: str
    created_by: str


class AlertExceptionListResponse(BaseModel):

    exceptions: list[AlertExceptionResponse]


class AlertExceptionRemovedResponse(BaseModel):

    success: bool


@anomaly_router.get(
    "/exceptions",
    response_model=AlertExceptionListResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Muted events and trusted destinations",
)
async def get_alert_exceptions():
    from ...detection.alert_exceptions import list_exceptions

    try:
        return {"exceptions": await list_exceptions()}
    except Exception as e:
        get_module_logger(__name__).error(f"Error reading alert exceptions: {e}")
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.post(
    "/alerts/{alert_id}/exception",
    response_model=AlertExceptionResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Mute this kind of event on its device, or trust its destination",
)
@crud_endpoint("anomaly alert exception", "create")
async def create_alert_exception(
    alert_id: str,
    body: AlertExceptionRequest,
    current_user: User = Depends(get_current_user_from_request),
):
    from ...detection.alert_exceptions import ExceptionRefused, add_exception

    try:
        alerts = await anomaly_detector.get_active_alerts()
        alert = next((a for a in alerts if a.id == alert_id), None)
        if alert is None:
            raise HTTPNotFoundError(detail=_("Alert not found or already resolved"))
        return await add_exception(
            alert,
            body.kind,
            days=body.days,
            destination=body.destination,
            created_by=current_user.username,
        )
    except HTTPNotFoundError:
        raise
    except ExceptionRefused as e:
        messages = {
            "urgent": _("This event may be an attack and cannot be muted."),
            "unknown_destination": _("This destination is not part of the event."),
            "too_many": _("Too many exceptions. Remove one first."),
        }
        raise HTTPValidationError(
            detail=messages.get(e.code, _("This event cannot be muted."))
        ) from e
    except Exception as e:
        get_module_logger(__name__).error(f"Error storing alert exception: {e}")
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.delete(
    "/exceptions/{exception_id}",
    response_model=AlertExceptionRemovedResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Remove a mute or a trusted destination",
)
@crud_endpoint("anomaly alert exception", "delete")
async def delete_alert_exception(
    exception_id: str, current_user: User = Depends(get_current_user_from_request)
):
    from ...detection.alert_exceptions import remove_exception

    try:
        removed = await remove_exception(exception_id)
    except Exception as e:
        get_module_logger(__name__).error(f"Error removing alert exception: {e}")
        raise HTTPInternalError(detail=_("Internal server error")) from e
    if not removed:
        raise HTTPNotFoundError(detail=_("Exception not found"))
    return {"success": True}


class AnomalyFeedbackRequest(BaseModel):

    classification: str


@anomaly_router.post(
    "/alerts/{alert_id}/feedback",
    response_model=AnomalyFeedbackResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Submit operator feedback on an ML anomaly alert",
)
@crud_endpoint("anomaly alert", "feedback")
async def submit_anomaly_feedback(
    alert_id: str,
    body: AnomalyFeedbackRequest,
    current_user: User = Depends(get_current_user_from_request),
):
    classification = body.classification.strip().lower()
    if classification not in ("false_positive", "true_positive"):
        raise HTTPValidationError(
            detail=_(
                "Invalid classification. Must be 'false_positive' or 'true_positive'"
            )
        )
    try:
        recorded = await anomaly_detector.record_anomaly_feedback(
            alert_id, false_positive=(classification == "false_positive")
        )
        if not recorded:
            raise HTTPNotFoundError(
                detail=_("Alert not found or ML detector unavailable")
            )

        get_module_logger(__name__).info(
            f"Anomaly feedback ({classification}) on {alert_id} "
            f"by user {current_user.username}"
        )
        return {
            "success": True,
            "alert_id": alert_id,
            "classification": classification,
        }

    except (HTTPNotFoundError, HTTPValidationError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error recording feedback for alert {alert_id}: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.get(
    "/stats",
    response_model=AnomalyStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get anomaly detection statistics",
)
async def get_anomaly_statistics(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        cache_key = f"anomaly_stats:{current_user.username}"
        cached = await advanced_cache.get(cache_key, CacheLevel.REDIS)
        if cached:
            get_module_logger(__name__).debug(
                f"Cache hit for anomaly stats: {current_user.username}"
            )
            return AnomalyStatsResponse(**cached)

        stats = await anomaly_detector.get_detection_stats()

        response = AnomalyStatsResponse(
            total_alerts=stats.get("total_alerts", 0),
            active_alerts=stats.get("active_alerts", 0),
            informational_alerts=stats.get("informational_alerts", 0),
            resolved_alerts=stats.get("resolved_alerts", 0),
            severity_distribution=stats.get("severity_distribution", {}),
            type_distribution=stats.get("type_distribution", {}),
            ml_enabled=stats.get("ml_enabled", False),
            model_trained=stats.get("model_trained", False),
            model_samples_seen=stats.get("model_samples_seen", 0),
            tier2_anomalies=stats.get("tier2_anomalies", 0),
            tier2_normal=stats.get("tier2_normal", 0),
            tier2_unassessed=stats.get("tier2_unassessed", 0),
            model_cohorts_total=stats.get("model_cohorts_total", 0),
            model_cohorts_trained=stats.get("model_cohorts_trained", 0),
            model_cohorts_warming=stats.get("model_cohorts_warming", 0),
            model_cohort_evictions=stats.get("model_cohort_evictions", 0),
            model_max_cohorts=stats.get("model_max_cohorts"),
            model_cohorts_evicting=stats.get("model_cohorts_evicting", False),
            model_cohorts=stats.get("model_cohorts", {}),
            system_status=stats.get("system_status", "unknown"),
            model_last_update=stats.get("model_last_update"),
            model_age_hours=stats.get("model_age_hours"),
            model_stale=stats.get("model_stale", False),
            model_drift_psi=stats.get("model_drift_psi"),
            model_drift_detected=stats.get("model_drift_detected", False),
            model_score_mean=stats.get("model_score_mean"),
            model_score_samples=stats.get("model_score_samples"),
            model_score_p50=stats.get("model_score_p50"),
            model_score_p95=stats.get("model_score_p95"),
            model_drift_alerts=stats.get("model_drift_alerts", 0),
            feedback_false_positives=stats.get("feedback_false_positives", 0),
            feedback_rate=stats.get("feedback_rate", 0.0),
        )

        await advanced_cache.set(
            cache_key,
            response.model_dump(),
            ttl=60,
            cache_level=CacheLevel.REDIS,
            tags=["anomaly", f"user:{current_user.username}"],
            encrypt=True,
        )

        get_module_logger(__name__).debug(
            f"Retrieved anomaly detection statistics for user {current_user.username}"
        )
        return response

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error retrieving anomaly statistics: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.get(
    "/metrics/current",
    response_model=AnomalyMetricsResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get current anomaly detection metrics",
)
async def get_current_anomaly_metrics(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        from ...detection import anomaly_detector

        try:
            anomaly_results = await anomaly_detector.analyze_current_state()

            current_metrics = {
                "timestamp": datetime.now(UTC).isoformat(),
                "cpu_usage_anomaly": anomaly_results.get("cpu_anomaly_score", 0.0),
                "memory_usage_anomaly": anomaly_results.get(
                    "memory_anomaly_score", 0.0
                ),
                "network_traffic_anomaly": anomaly_results.get(
                    "network_anomaly_score", 0.0
                ),
                "connection_count_anomaly": anomaly_results.get(
                    "connection_anomaly_score", 0.0
                ),
                "security_events_anomaly": anomaly_results.get(
                    "security_anomaly_score", 0.0
                ),
            }

            return current_metrics

        except Exception as anomaly_error:
            get_module_logger(__name__).warning(
                f"Anomaly detector not available, using baseline metrics: {anomaly_error}",
                exc_info=True,
            )

            current_metrics = {
                "timestamp": datetime.now(UTC).isoformat(),
                "cpu_usage_anomaly": 0.0,
                "memory_usage_anomaly": 0.0,
                "network_traffic_anomaly": 0.0,
                "connection_count_anomaly": 0.0,
                "security_events_anomaly": 0.0,
            }

            return current_metrics

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error retrieving current anomaly metrics: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.get(
    "/trends",
    response_model=AnomalyTrendsResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get anomaly detection trends over time",
)
async def get_anomaly_trends(
    hours: int = Query(24, ge=1, le=168, description="Number of hours to analyze"),
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        from ...core.database import db
        from ...detection.anomaly_detector import INDEX_ANOMALY_ALERT

        cutoff_time = datetime.now(UTC) - timedelta(hours=hours)
        cutoff_score = cutoff_time.timestamp()

        alert_keys = await db.zrevrangebyscore(
            INDEX_ANOMALY_ALERT,
            min_score=cutoff_score,
            max_score=float("+inf"),
            count=100,
        )
        if not alert_keys:
            scanned_keys = await db.keys("anomaly_alert:*")
            for key in scanned_keys:
                try:
                    alert_data = await db.get(key)
                    if alert_data and "detected_at" in alert_data:
                        detected_ts = datetime.fromisoformat(
                            alert_data["detected_at"]
                        ).timestamp()
                        await db.zadd(INDEX_ANOMALY_ALERT, key, detected_ts)
                except Exception:
                    continue
            alert_keys = await db.zrevrangebyscore(
                INDEX_ANOMALY_ALERT,
                min_score=cutoff_score,
                max_score=float("+inf"),
                count=100,
            )

        trends = {
            "time_period_hours": hours,
            "total_alerts": 0,
            "alerts_by_hour": {},
            "severity_trends": {},
            "type_trends": {},
            "confidence_average": 0.0,
        }

        for i in range(hours):
            hour_timestamp = (cutoff_time + timedelta(hours=i)).strftime(
                "%Y-%m-%d %H:00"
            )
            trends["alerts_by_hour"][hour_timestamp] = 0

        alert_count = 0
        total_confidence = 0.0

        alert_data_list = await db.mget(alert_keys) if alert_keys else []
        for alert_data in alert_data_list:
            try:
                if alert_data and "detected_at" in alert_data:
                    detected_at = datetime.fromisoformat(alert_data["detected_at"])

                    if detected_at >= cutoff_time:
                        alert_count += 1
                        total_confidence += alert_data.get("confidence", 0.0)

                        hour_key = detected_at.strftime("%Y-%m-%d %H:00")
                        if hour_key in trends["alerts_by_hour"]:
                            trends["alerts_by_hour"][hour_key] += 1

                        severity = alert_data.get("severity", "unknown")
                        trends["severity_trends"][severity] = (
                            trends["severity_trends"].get(severity, 0) + 1
                        )

                        alert_type = alert_data.get("type", "unknown")
                        trends["type_trends"][alert_type] = (
                            trends["type_trends"].get(alert_type, 0) + 1
                        )

            except Exception as parse_error:
                get_module_logger(__name__).debug(
                    f"Error parsing alert data: {parse_error}"
                )
                continue

        trends["total_alerts"] = alert_count
        trends["confidence_average"] = (
            total_confidence / alert_count if alert_count > 0 else 0.0
        )

        get_module_logger(__name__).debug(
            f"Retrieved anomaly trends for {hours} hours for user {current_user.username}"
        )
        return trends

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error retrieving anomaly trends: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.post(
    "/training/baseline",
    response_model=DetectionBaselineResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Update anomaly detection baseline (retraining)",
)
@crud_endpoint("detection baseline", "update")
async def update_detection_baseline(
    current_user: User = Depends(get_current_user_from_request),
):
    triggered_at = datetime.now(UTC).isoformat()
    try:
        from ...core.worker_mode import is_separate_worker_mode

        if is_separate_worker_mode() and not anomaly_detector._running:
            await anomaly_detector._publish_anomaly_control("retrain")
            snap = await anomaly_detector.get_detection_stats()
            return {
                "success": True,
                "retrained": None,
                "persisted": None,
                "dispatched_to_worker": True,
                "message": (
                    "Retrain dispatched to the detection worker. The outcome is "
                    "asynchronous - re-check drift_psi and model_last_update "
                    "after the next scheduler tick."
                ),
                "triggered_at": triggered_at,
                "triggered_by": current_user.username,
                "ml_enabled": snap.get(
                    "ml_enabled", anomaly_detector.tier2 is not None
                ),
                "samples_seen": snap.get("model_samples_seen"),
                "model_last_update": snap.get("model_last_update"),
                "drift_psi": snap.get("model_drift_psi"),
                "drift_detected": snap.get("model_drift_detected", False),
            }

        retrained = await anomaly_detector.retrain_model()
        persisted = await anomaly_detector.persist_model() if retrained else False

        model_info: dict[str, Any] = {}
        if anomaly_detector.tier2 is not None:
            try:
                model_info = anomaly_detector.tier2.get_model_info()
            except Exception as info_err:
                get_module_logger(__name__).debug(
                    f"get_model_info failed after retrain: {info_err}"
                )

        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="ml_baseline_retrain_triggered",
                username=current_user.username,
                details={
                    "retrained": retrained,
                    "persisted": persisted,
                    "samples_seen": model_info.get("samples_seen"),
                    "drift_psi": model_info.get("drift_psi"),
                    "model_version": model_info.get("model_version"),
                },
                severity="low",
            )
        except Exception as audit_err:
            get_module_logger(__name__).debug(
                f"Retrain audit mirror failed: {audit_err}"
            )

        get_module_logger(__name__).info(
            f"Anomaly baseline retrain by {current_user.username}: "
            f"retrained={retrained} persisted={persisted}"
        )

        return {
            "success": retrained,
            "retrained": retrained,
            "persisted": persisted,
            "triggered_at": triggered_at,
            "triggered_by": current_user.username,
            "ml_enabled": anomaly_detector.tier2 is not None,
            "samples_seen": model_info.get("samples_seen"),
            "model_last_update": model_info.get("last_update"),
            "drift_psi": model_info.get("drift_psi"),
            "drift_detected": model_info.get("drift_detected", False),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error triggering baseline update: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.get(
    "/config",
    response_model=AnomalyDetectionConfigResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get anomaly detection configuration",
)
async def get_anomaly_detection_config(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        from ...core.config import get_config
        from ...core.worker_mode import is_separate_worker_mode
        from ...detection import tier1 as _tier1

        mon = get_config().monitoring
        _live_tier1 = getattr(anomaly_detector, "tier1", None)

        def _knob(attr: str, fallback: Any) -> Any:
            if _live_tier1 is None:
                return fallback
            return getattr(_live_tier1, attr, fallback)

        config = {
            "detection_enabled": anomaly_detector._running or is_separate_worker_mode(),
            "statistical_window_size": _tier1.TIER1_ROLLING_WINDOW_SIZE,
            "behavioral_learning_period_days": 7,
            "ml": {
                "enabled": anomaly_detector.tier2 is not None,
                "score_threshold": mon.ML_ANOMALY_SCORE_THRESHOLD,
                "contamination": mon.ML_ANOMALY_CONTAMINATION,
                "min_training_samples": mon.ML_ANOMALY_MIN_TRAINING_SAMPLES,
                "retrain_interval_minutes": mon.ML_ANOMALY_RETRAIN_INTERVAL_MINUTES,
                "staleness_hours": mon.ML_ANOMALY_STALENESS_HOURS,
                "drift_psi_threshold": mon.ML_ANOMALY_DRIFT_PSI_THRESHOLD,
                "pre_serve_drift_multiple": mon.ML_ANOMALY_PRE_SERVE_DRIFT_MULTIPLE,
                "score_history_size": mon.ML_ANOMALY_SCORE_HISTORY_SIZE,
                "drift_psi_bins": mon.ML_ANOMALY_DRIFT_PSI_BINS,
                "max_consecutive_drift_refusals": (
                    mon.ML_ANOMALY_MAX_CONSECUTIVE_DRIFT_REFUSALS
                ),
                "baseline_blend": mon.ML_ANOMALY_BASELINE_BLEND,
                "high_severity_margin": mon.ML_ANOMALY_HIGH_SEVERITY_MARGIN,
                "normal_buffer_size": mon.ML_ANOMALY_NORMAL_BUFFER_SIZE,
            },
            "tier1_thresholds": {
                **(
                    dict(_live_tier1.thresholds)
                    if _live_tier1 is not None
                    else {
                        "bandwidth_mbps": _tier1.TIER1_BANDWIDTH_MBPS_THRESHOLD,
                        "connections": _tier1.TIER1_CONNECTIONS_THRESHOLD,
                        "failed_logins": _tier1.TIER1_FAILED_LOGINS_THRESHOLD,
                        "packet_loss_rate": _tier1.TIER1_PACKET_LOSS_THRESHOLD,
                        "cpu_usage": _tier1.TIER1_CPU_USAGE_THRESHOLD,
                        "memory_usage": _tier1.TIER1_MEMORY_USAGE_THRESHOLD,
                    }
                ),
                "fraction_metrics": sorted(_tier1.TIER1_FRACTION_METRICS),
                "critical_multiplier": _knob(
                    "critical_multiplier", mon.ML_TIER1_CRITICAL_MULTIPLIER
                ),
            },
            "tier1_zone_overrides": dict(mon.ML_TIER1_ZONE_OVERRIDES or {}),
            "tier1_device_type_overrides": dict(
                mon.ML_TIER1_DEVICE_TYPE_OVERRIDES or {}
            ),
            "tier1_time_overrides": dict(mon.ML_TIER1_TIME_OVERRIDES or {}),
            "security_patterns": {
                "brute_force_threshold": (
                    _live_tier1.thresholds.get(
                        "failed_logins", _tier1.TIER1_FAILED_LOGINS_THRESHOLD
                    )
                    if _live_tier1 is not None
                    else _tier1.TIER1_FAILED_LOGINS_THRESHOLD
                ),
                "brute_force_window_seconds": _knob(
                    "brute_force_window_seconds",
                    mon.ML_TIER1_BRUTE_FORCE_WINDOW_SECONDS,
                ),
                "port_scan_threshold": _knob(
                    "unique_ports_threshold", mon.ML_TIER1_UNIQUE_PORTS_THRESHOLD
                ),
                "zscore_threshold": _knob(
                    "zscore_threshold", mon.ML_TIER1_ZSCORE_THRESHOLD
                ),
                "zscore_min_samples": _knob(
                    "zscore_min_samples", mon.ML_TIER1_ZSCORE_MIN_SAMPLES
                ),
            },
        }

        return config

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error retrieving anomaly detection config: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.post(
    "/test/generate",
    response_model=TestAnomalyResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Generate test anomaly for testing purposes (development only)",
)
async def generate_test_anomaly(
    anomaly_type: str = Query(..., description="Type of test anomaly to generate"),
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        from ...core.config import get_config

        if not get_config().debug_mode:
            raise HTTPAuthorizationError(
                detail=_("Test anomaly generation only available in debug mode"),
            )

        valid_types = [t.value for t in AnomalyType]
        if anomaly_type not in valid_types:
            raise HTTPValidationError(
                detail=_("Invalid anomaly type. Must be one of: %(valid_types)s")
                % {"valid_types": valid_types},
            )

        test_alert = AnomalyAlert(
            id=f"test_{anomaly_type}_{int(datetime.now(UTC).timestamp())}",
            type=AnomalyType(anomaly_type),
            severity=AnomalySeverity.MEDIUM,
            confidence=0.85,
            description=f"Test {anomaly_type} anomaly generated for testing",
            detected_at=datetime.now(UTC),
            source="test_generator",
            metadata={
                "test_mode": True,
                "generated_by": current_user.username,
                "test_type": anomaly_type,
            },
        )

        await anomaly_detector._process_alert(test_alert)

        get_module_logger(__name__).info(
            f"Test anomaly generated: {test_alert.id} by user {current_user.username}"
        )

        return {
            "success": True,
            "alert_id": test_alert.id,
            "message": f"Test {anomaly_type} anomaly generated successfully",
            "generated_at": test_alert.detected_at.isoformat(),
        }

    except (HTTPAuthorizationError, HTTPValidationError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error generating test anomaly: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


class IpsConfigUpdate(BaseModel):

    enforcement_mode: str | None = None
    auto_types: str | None = None
    auto_critical: bool | None = None
    auto_expire_hours: int | None = None
    require_tier_agreement: bool | None = None
    enforcement_zones: list[str] | None = Field(default=None, max_length=64)
    portscan_detection_enabled: bool | None = None
    bruteforce_detection_enabled: bool | None = None
    portscan_allow_sources: str | None = Field(default=None, max_length=2048)


def _current_ips_posture() -> dict[str, Any]:
    from ...core.config import get_config

    cfg = get_config().security
    mon = get_config().monitoring
    raw_types = getattr(cfg, "IPS_AUTO_TYPES", "") or ""
    from ...network.zones import zone_manager

    raw_zones = getattr(cfg, "IPS_ENFORCEMENT_ZONES", "*")
    return {
        "enforcement_zones": [z for z in raw_zones.split(",") if z],
        "zone_options": [
            {"id": key, "name": zone.zone_name}
            for key, zone in sorted(zone_manager.zones.items())
        ],
        "enforcement_mode": (
            getattr(cfg, "IPS_ENFORCEMENT_MODE", "dry_run") or "dry_run"
        ).lower(),
        "auto_types": [t.strip() for t in raw_types.split(",") if t.strip()],
        "auto_critical": bool(getattr(cfg, "IPS_AUTO_CRITICAL", True)),
        "auto_expire_hours": int(getattr(cfg, "IPS_AUTO_EXPIRE_HOURS", 1)),
        "require_tier_agreement": bool(
            getattr(cfg, "IPS_REQUIRE_TIER_AGREEMENT", True)
        ),
        "known_anomaly_types": sorted(t.value for t in AnomalyType),
        "portscan_detection_enabled": bool(
            getattr(mon, "PORTSCAN_DETECTION_ENABLED", True)
        ),
        "portscan_allow_sources": _split_sources(
            getattr(mon, "PORTSCAN_ALLOW_SOURCES", "") or ""
        ),
        "bruteforce_detection_enabled": bool(
            getattr(mon, "BRUTE_FORCE_DETECTION_ENABLED", True)
        ),
    }


_PORTSCAN_ALLOW_MAX = 64


def _split_sources(raw: str) -> list[str]:
    return [part for part in re.split(r"[\s,]+", raw) if part]


def _normalize_portscan_sources(raw: str) -> str:
    import ipaddress

    out: list[str] = []
    for part in _split_sources(raw):
        try:
            address = str(ipaddress.ip_address(part))
        except ValueError as exc:
            raise HTTPValidationError(
                detail=_("Not an IP address in the scan allowlist: %(entry)s")
                % {"entry": part[:64]}
            ) from exc
        if address not in out:
            out.append(address)
    if len(out) > _PORTSCAN_ALLOW_MAX:
        raise HTTPValidationError(
            detail=_("The scan allowlist holds at most %(max)s addresses.")
            % {"max": _PORTSCAN_ALLOW_MAX}
        )
    return ",".join(out)


async def _rate_limit_ips_mode_change(username: str) -> None:
    import time as _time

    from ...core.exceptions import HTTPRateLimitError
    from ...infrastructure.middleware.rate_limiting.redis_limiter import (
        redis_rate_limiter,
    )
    from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus

    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin:ips_mode_change:{username}",
        max_requests=1,
        window_seconds=30,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - _time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before changing "
                "the IPS mode again."
            )
            % {"remaining": remaining},
        )


@anomaly_router.get(
    "/ips/config",
    response_model=IpsConfigResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="Get the live IPS auto-enforcement posture",
)
async def get_ips_config(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        return _current_ips_posture()
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error reading IPS config: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


def _parse_ips_setting_changes(
    body: IpsConfigUpdate, zone_options: list[dict[str, Any]]
) -> tuple[dict[str, tuple[str, Any]], dict[str, tuple[str, Any]]]:
    changes: dict[str, tuple[str, Any]] = {}

    if body.enforcement_mode is not None:
        mode = body.enforcement_mode.strip().lower()
        if mode not in ("off", "dry_run", "auto"):
            raise HTTPValidationError(
                detail=_(
                    "Invalid enforcement_mode. Must be 'off', 'dry_run' or 'auto'."
                )
            )
        changes["IPS_ENFORCEMENT_MODE"] = (mode, mode)

    if body.auto_types is not None:
        candidates = [t.strip() for t in body.auto_types.split(",") if t.strip()]
        known = {t.value for t in AnomalyType}
        unknown = sorted(set(candidates) - known)
        if unknown:
            raise HTTPValidationError(
                detail=_("Unknown anomaly type(s) in auto_types: %(unknown)s")
                % {"unknown": ", ".join(unknown)}
            )
        normalized = ",".join(candidates)
        changes["IPS_AUTO_TYPES"] = (normalized, normalized)

    if body.enforcement_zones is not None:
        selected = sorted(set(body.enforcement_zones))
        known_zones = {z["id"] for z in zone_options}
        if selected != ["*"] and any(z not in known_zones for z in selected):
            raise HTTPValidationError(
                detail=_("Select existing network zones or all zones.")
            )
        normalized_zones = ",".join(selected)
        changes["IPS_ENFORCEMENT_ZONES"] = (normalized_zones, normalized_zones)

    if body.auto_critical is not None:
        changes["IPS_AUTO_CRITICAL"] = (
            "true" if body.auto_critical else "false",
            bool(body.auto_critical),
        )

    if body.auto_expire_hours is not None:
        hours = int(body.auto_expire_hours)
        if hours < 1 or hours > 168:
            raise HTTPValidationError(
                detail=_("auto_expire_hours must be between 1 and 168.")
            )
        changes["IPS_AUTO_EXPIRE_HOURS"] = (str(hours), hours)

    if body.require_tier_agreement is not None:
        changes["IPS_REQUIRE_TIER_AGREEMENT"] = (
            "true" if body.require_tier_agreement else "false",
            bool(body.require_tier_agreement),
        )

    monitoring_changes: dict[str, tuple[str, Any]] = {}
    if body.portscan_detection_enabled is not None:
        monitoring_changes["PORTSCAN_DETECTION_ENABLED"] = (
            "true" if body.portscan_detection_enabled else "false",
            bool(body.portscan_detection_enabled),
        )
    if body.bruteforce_detection_enabled is not None:
        monitoring_changes["BRUTE_FORCE_DETECTION_ENABLED"] = (
            "true" if body.bruteforce_detection_enabled else "false",
            bool(body.bruteforce_detection_enabled),
        )
    if body.portscan_allow_sources is not None:
        normalized_sources = _normalize_portscan_sources(body.portscan_allow_sources)
        monitoring_changes["PORTSCAN_ALLOW_SOURCES"] = (
            normalized_sources,
            normalized_sources,
        )
    return changes, monitoring_changes


async def _notify_ips_worker(values: dict[str, Any]) -> None:
    try:
        from ...detection.anomaly_detector import anomaly_detector

        await anomaly_detector._publish_anomaly_control(
            "apply_config",
            values=values,
        )
    except (
        Exception
    ) as exc:  # noqa: BLE001
        get_module_logger(__name__).warning(
            f"IPS settings: worker notification failed: {exc!r}"
        )


@anomaly_router.put(
    "/ips/config",
    response_model=IpsConfigUpdateResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Update IPS auto-enforcement settings",
)
async def update_ips_config(
    body: IpsConfigUpdate,
    current_user: User = Depends(get_current_user_from_request),
):
    from ...core.config import _set_system_values, get_config

    config = get_config()
    before = _current_ips_posture()
    changes, monitoring_changes = _parse_ips_setting_changes(
        body, before["zone_options"]
    )
    all_changes = {**changes, **monitoring_changes}
    if not all_changes:
        return {"success": True, "changed": [], "config": before}

    mode_change = "IPS_ENFORCEMENT_MODE" in changes and (
        changes["IPS_ENFORCEMENT_MODE"][1] != before["enforcement_mode"]
    )
    raised_to_auto = mode_change and changes["IPS_ENFORCEMENT_MODE"][1] == "auto"

    if mode_change:
        await _rate_limit_ips_mode_change(current_user.username)

    try:
        _set_system_values({key: value for key, (value, _) in all_changes.items()})
        for config_section, section_changes in (
            (config.security, changes),
            (config.monitoring, monitoring_changes),
        ):
            for key, (_raw, parsed) in section_changes.items():
                setattr(config_section, key, parsed)
    except (FileNotFoundError, OSError) as exc:
        get_module_logger(__name__).error(
            f"IPS settings: persist failed: {exc!r}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Failed to persist IPS settings to system.conf.")
        ) from exc

    await _notify_ips_worker({key: parsed for key, (_, parsed) in all_changes.items()})
    after = _current_ips_posture()
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="ips_config_updated",
            username=current_user.username,
            details={
                "changed_keys": list(all_changes),
                "before": before,
                "after": after,
                "raised_to_auto": raised_to_auto,
                "actor": "admin_panel",
            },
            severity="critical" if raised_to_auto else "high",
        )
    except Exception as audit_err:  # noqa: BLE001
        get_module_logger(__name__).warning(
            f"IPS settings: audit emission failed: {audit_err}"
        )

    get_module_logger(__name__).info(
        f"IPS config updated by {current_user.username}: {list(changes)}"
    )
    return {"success": True, "changed": list(changes), "config": after}


async def read_ips_drop_rules(*, primary_only: bool = False) -> list["FirewallRule"]:
    from ...detection.enforcement_gate import IPS_ENFORCER_ACTOR
    from ...network.firewall import FirewallAction, firewall_manager

    rules = (
        await firewall_manager.get_active_rules(primary_only=True)
        if primary_only
        else await firewall_manager.get_active_rules()
    )
    return [
        rule
        for rule in rules
        if rule.created_by == IPS_ENFORCER_ACTOR and rule.action == FirewallAction.DROP
    ]


@anomaly_router.get(
    "/ips/blocked",
    response_model=IpsBlockedListResponse,
    responses=ADMIN_RESPONSES,
    status_code=200,
    summary="List devices currently auto-blocked by the IPS gate",
)
async def list_ips_blocked_devices(
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        ips_rules = await read_ips_drop_rules()
        identities: dict[str, Any] = {}
        try:
            from ...core.database_keys import DatabaseKeys
            from ...devices.identity import resolve_identities

            identities = await resolve_identities(
                rule.source_mac for rule in ips_rules if rule.source_mac
            )
        except Exception:  # noqa: BLE001
            identities = {}
        blocked: list[dict[str, Any]] = []
        for rule in ips_rules:
            mac = rule.source_mac
            identity = None
            if mac and identities:
                try:
                    identity = identities.get(DatabaseKeys.normalize_mac_for_key(mac))
                except ValueError:
                    identity = None
            blocked.append(
                {
                    "mac": mac,
                    "rule_id": rule.rule_id,
                    "device_name": identity.name if identity else None,
                    "identity": identity.to_public_dict() if identity else None,
                    "created_at": (
                        rule.created_at.isoformat() if rule.created_at else None
                    ),
                    "expires_at": (
                        rule.expires_at.isoformat() if rule.expires_at else None
                    ),
                }
            )

        blocked.sort(key=lambda b: b.get("created_at") or "", reverse=True)
        return {"blocked": blocked, "count": len(blocked)}
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error listing IPS-blocked devices: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Internal server error")) from e


@anomaly_router.post(
    "/ips/blocked/{mac}/release",
    response_model=IpsReleaseResponse,
    responses=WRITE_RESPONSES,
    status_code=200,
    summary="Release a device the IPS gate auto-blocked",
)
async def release_ips_blocked_device(
    mac: str,
    target_zone: str | None = Query(
        None,
        description=(
            "Zone to restore the device to. Omit to restore the zone the device "
            "was in before the IPS isolated it."
        ),
    ),
    current_user: User = Depends(get_current_user_from_request),
):
    normalized_mac = (mac or "").strip().replace("-", ":").lower()
    if not normalized_mac:
        raise HTTPValidationError(detail=_("A device MAC address is required."))

    from ...detection.enforcement_gate import release_isolation

    outcome = await release_isolation(
        normalized_mac,
        reason="admin_release",
        actor=current_user.username,
        target_zone=target_zone,
        event_type="ips_device_released",
    )

    return {
        "success": (
            outcome.get("released") is True and not outcome.get("retry_pending", False)
        ),
        "mac": normalized_mac,
        "target_zone": outcome.get("target_zone"),
        "actions": outcome.get("actions", {}),
    }
