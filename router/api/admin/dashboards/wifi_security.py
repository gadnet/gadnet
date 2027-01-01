#!/usr/bin/env python3

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from ...auth.dependencies import (
    get_current_user_from_request,
    require_admin,
    verify_csrf_token_state_changing,
)
from ...core.database import db
from ...core.exceptions import HTTPInternalError, HTTPNotFoundError

from ...i18n import _
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.captive_portal.portal import captive_portal_manager
from ...network.wireless.wifi_config import wifi_config_manager
from ...network.wireless.wifi_security_monitor import wifi_security_monitor
from ..routes._common import crud_endpoint

wifi_security_router = APIRouter(
    prefix="/admin/wifi-security",
    tags=["wifi-security"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

class WiFiSecurityMetrics(BaseModel):

    time_period_hours: int
    failed_auth_attempts: int
    blocked_devices: int
    config_changes: int
    rate_limit_violations: int
    active_sessions: int
    pending_devices: int
    timestamp: str


class WiFiSecurityEvent(BaseModel):

    event_type: str
    timestamp: str
    mac_address: str | None = None
    ip_address: str | None = None
    username: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class WiFiSystemStatus(BaseModel):

    ap_running: bool
    config_exists: bool
    ssid: str | None = None
    channel: int | None = None
    security_mode: str | None = None
    connected_clients: int
    last_modified: str | None = None
    modified_by: str | None = None


@wifi_security_router.get(
    "/metrics", response_model=WiFiSecurityMetrics, responses=ADMIN_RESPONSES
)
async def get_wifi_security_metrics(
    hours: int = Query(default=24, ge=1, le=168),
    current_user: dict = Depends(get_current_user_from_request),
):
    try:
        metrics = await wifi_security_monitor.get_security_metrics(hours=hours)

        if not metrics:
            raise HTTPInternalError(
                detail=_("Failed to retrieve security metrics"),
            )

        return WiFiSecurityMetrics(**metrics)

    except HTTPInternalError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting WiFi security metrics: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Error retrieving metrics"),
        ) from e


@wifi_security_router.get(
    "/events", response_model=list[WiFiSecurityEvent], responses=ADMIN_RESPONSES
)
async def get_wifi_security_events(
    limit: int = Query(default=50, ge=1, le=500),
    current_user: dict = Depends(get_current_user_from_request),
):
    try:
        events = await wifi_security_monitor.get_recent_security_events(limit=limit)

        return [WiFiSecurityEvent(**event) for event in events]

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting WiFi security events: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Error retrieving events"),
        ) from e


@wifi_security_router.get(
    "/status", response_model=WiFiSystemStatus, responses=ADMIN_RESPONSES
)
async def get_wifi_system_status(
    current_user: dict = Depends(get_current_user_from_request),
):
    try:
        wifi_status = await wifi_config_manager.get_wifi_status()

        return WiFiSystemStatus(
            ap_running=wifi_status.get("service_active", False),
            config_exists=wifi_status.get("config_exists", False),
            ssid=wifi_status.get("ssid"),
            channel=wifi_status.get("channel"),
            security_mode=wifi_status.get("security_mode"),
            connected_clients=wifi_status.get("connected_clients", 0),
            last_modified=wifi_status.get("last_modified"),
            modified_by=wifi_status.get("modified_by"),
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting WiFi system status: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Error retrieving status"),
        ) from e


@wifi_security_router.get("/dashboard", response_model=dict, responses=ADMIN_RESPONSES)
async def get_wifi_security_dashboard(
    hours: int = Query(default=24, ge=1, le=168),
    current_user: dict = Depends(get_current_user_from_request),
):
    try:
        metrics = await wifi_security_monitor.get_security_metrics(hours=hours)
        events = await wifi_security_monitor.get_recent_security_events(limit=20)
        wifi_status = await wifi_config_manager.get_wifi_status()
        portal_stats = await captive_portal_manager.get_statistics()

        dashboard = {
            "metrics": metrics,
            "recent_events": events,
            "wifi_status": wifi_status,
            "captive_portal": portal_stats,
            "summary": {
                "security_health": _calculate_security_health(metrics),
                "active_threats": _count_active_threats(metrics),
                "recommendations": _generate_recommendations(metrics, wifi_status),
            },
            "timestamp": datetime.now(UTC).isoformat(),
        }

        return dashboard

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting WiFi security dashboard: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Error retrieving dashboard"),
        ) from e


@wifi_security_router.get("/alerts", response_model=dict, responses=ADMIN_RESPONSES)
async def get_active_wifi_alerts(
    current_user: dict = Depends(get_current_user_from_request),
):
    try:
        alerts = []

        user_context = {
            "username": "system",
            "roles": ["admin"],
            "is_super_admin": True,
        }
        alert_keys = await db.keys("wifi_security:alerts:*", user_context=user_context)

        if alert_keys:
            alert_values = await db.mget(alert_keys)
            for key, alert_data in zip(alert_keys, alert_values):
                if alert_data:
                    alert_type = (
                        key.split(":")[2] if len(key.split(":")) > 2 else "unknown"
                    )

                    alerts.append({"type": alert_type, "data": alert_data, "key": key})

        return {
            "active_alerts": alerts,
            "count": len(alerts),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting active alerts: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Error retrieving alerts"),
        ) from e


@wifi_security_router.post(
    "/alerts/{alert_id}/acknowledge",
    response_model=dict,
    responses=WRITE_RESPONSES,
)
@crud_endpoint("wifi alert", "acknowledge")
async def acknowledge_wifi_alert(
    alert_id: str, current_user: dict = Depends(get_current_user_from_request)
):
    try:
        alert_key = f"wifi_security:alerts:{alert_id}"

        alert_exists = await db.exists(alert_key)

        if not alert_exists:
            raise HTTPNotFoundError(detail=_("Alert not found"))

        await db.delete(alert_key)

        get_module_logger(__name__).info(
            f"Alert {alert_id} acknowledged by {getattr(current_user, 'username', None)}"
        )

        return {"success": True, "message": "Alert acknowledged", "alert_id": alert_id}

    except (HTTPNotFoundError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error acknowledging alert: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Error acknowledging alert"),
        ) from e


def _calculate_security_health(metrics: dict[str, Any]) -> str:
    try:
        failed_auth = metrics.get("failed_auth_attempts", 0)
        blocked_devices = metrics.get("blocked_devices", 0)
        rate_violations = metrics.get("rate_limit_violations", 0)

        threat_score = (failed_auth * 1) + (blocked_devices * 5) + (rate_violations * 2)

        if threat_score == 0:
            return "excellent"
        if threat_score < 10:
            return "good"
        if threat_score < 25:
            return "fair"
        return "poor"

    except Exception:
        return "unknown"


def _count_active_threats(metrics: dict[str, Any]) -> int:
    try:
        threats = 0

        if metrics.get("failed_auth_attempts", 0) > 10:
            threats += 1

        if metrics.get("blocked_devices", 0) > 5:
            threats += 1

        if metrics.get("rate_limit_violations", 0) > 3:
            threats += 1

        return threats

    except Exception:
        return 0


def _generate_recommendations(
    metrics: dict[str, Any], wifi_status: dict[str, Any]
) -> list[str]:
    recommendations = []

    try:
        if metrics.get("failed_auth_attempts", 0) > 20:
            recommendations.append(
                "High number of failed authentication attempts detected. "
                "Review blocked devices and consider tightening security policies."
            )

        if metrics.get("blocked_devices", 0) > 10:
            recommendations.append(
                "Multiple devices blocked due to failed authentication. "
                "Verify that legitimate users have correct certificates."
            )

        if metrics.get("rate_limit_violations", 0) > 5:
            recommendations.append(
                "Rate limit violations detected. "
                "Review user activity and adjust limits if needed."
            )

        if not wifi_status.get("service_active"):
            recommendations.append(
                "WiFi Access Point service is not running. "
                "Check service status and logs."
            )

        if metrics.get("pending_devices", 0) > 50:
            recommendations.append(
                "High number of pending devices. "
                "Consider running cleanup to remove expired devices."
            )

        if not recommendations:
            recommendations.append("No security issues detected. System is healthy.")

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error generating recommendations: {e}", exc_info=True
        )
        recommendations.append("Unable to generate recommendations due to error.")

    return recommendations
