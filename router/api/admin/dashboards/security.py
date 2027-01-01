#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Body, Depends, Query
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth.dependencies import (
    require_admin,
    require_roles,
    verify_csrf_token_state_changing,
)
from ...auth.models import User
from ...cache.advanced_cache import CacheLevel, advanced_cache
from ...core.config import get_config
from ...core.database import db
from ...core.exceptions import HTTPInternalError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger

INDEX_VALIDATION_LOG = "index:validation_log"

security_router = APIRouter(
    prefix="/admin/security",
    tags=["Security Dashboard"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class SecurityMetrics(BaseModel):

    timestamp: str = Field(description="Metrics timestamp")
    total_requests: int = Field(description="Total API requests")
    blocked_requests: int = Field(description="Blocked malicious requests")
    failed_auth_attempts: int = Field(description="Failed authentication attempts")
    rate_limited_requests: int = Field(description="Rate limited requests")
    unique_clients: int = Field(description="Unique client IPs")
    threat_level: str = Field(description="Overall threat level")


class ThreatAlert(BaseModel):

    alert_id: str = Field(description="Alert identifier")
    timestamp: str = Field(description="Alert timestamp")
    severity: str = Field(description="Alert severity: low, medium, high, critical")
    threat_type: str = Field(description="Type of threat detected")
    client_ip: str = Field(description="Source IP address")
    description: str = Field(description="Threat description")
    blocked: bool = Field(description="Whether request was blocked")


class SecurityEvent(BaseModel):

    event_id: str = Field(description="Event identifier")
    timestamp: str = Field(description="Event timestamp")
    event_type: str = Field(description="Event type")
    username: str | None = Field(description="Associated username")
    client_ip: str = Field(description="Source IP address")
    details: dict[str, Any] = Field(description="Event details")


class SecuritySummary(BaseModel):

    current_time: str
    system_status: str
    security_level: str
    active_threats: int
    total_blocked_today: int
    authentication_success_rate: float
    top_threat_types: list[dict[str, Any]]
    recent_alerts: list[ThreatAlert]


@security_router.get(
    "/metrics", response_model=SecurityMetrics, responses=ADMIN_RESPONSES
)
async def get_security_metrics(
    timeframe: str = Query("1h", description="Time frame: 1h, 24h, 7d"),
    current_user: User = Depends(require_roles(["admin"])),
) -> SecurityMetrics:
    try:
        cache_key = f"security_metrics:{current_user.username}:{timeframe}"
        cached = await advanced_cache.get(cache_key, CacheLevel.REDIS)
        if cached:
            get_module_logger(__name__).debug(
                f"Cache hit for security metrics: {current_user.username}"
            )
            return SecurityMetrics(**cached)

        now = datetime.now(UTC)
        if timeframe == "1h":
            start_time = now - timedelta(hours=1)
        elif timeframe == "24h":
            start_time = now - timedelta(days=1)
        elif timeframe == "7d":
            start_time = now - timedelta(days=7)
        else:
            start_time = now - timedelta(hours=1)

        metrics = await _calculate_security_metrics(start_time, now)

        response = SecurityMetrics(
            timestamp=now.isoformat(),
            total_requests=metrics.get("total_requests", 0),
            blocked_requests=metrics.get("blocked_requests", 0),
            failed_auth_attempts=metrics.get("failed_auth_attempts", 0),
            rate_limited_requests=metrics.get("rate_limited_requests", 0),
            unique_clients=metrics.get("unique_clients", 0),
            threat_level=_calculate_threat_level(metrics),
        )

        await advanced_cache.set(
            cache_key,
            response.model_dump(),
            ttl=30,
            cache_level=CacheLevel.REDIS,
            tags=["security", f"user:{current_user.username}"],
            encrypt=True,
        )

        return response

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting security metrics: {e}")
        raise HTTPInternalError(detail=_("Failed to retrieve security metrics")) from e


@security_router.get(
    "/threats", response_model=list[ThreatAlert], responses=ADMIN_RESPONSES
)
async def get_threat_alerts(
    limit: int = Query(50, le=200, description="Maximum number of alerts to return"),
    severity: str | None = Query(
        None, description="Filter by severity: low, medium, high, critical"
    ),
    current_user: User = Depends(require_roles(["admin"])),
) -> list[ThreatAlert]:
    try:
        alerts = await _get_threat_alerts(limit, severity)
        return alerts

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting threat alerts: {e}")
        raise HTTPInternalError(detail=_("Failed to retrieve threat alerts")) from e


@security_router.get(
    "/events", response_model=list[SecurityEvent], responses=ADMIN_RESPONSES
)
async def get_security_events(
    event_type: str | None = Query(None, description="Filter by event type"),
    client_ip: str | None = Query(None, description="Filter by client IP"),
    limit: int = Query(100, le=500, description="Maximum number of events to return"),
    current_user: User = Depends(require_roles(["admin"])),
) -> list[SecurityEvent]:
    try:
        events = await _get_security_events(event_type, client_ip, limit)
        return events

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting security events: {e}")
        raise HTTPInternalError(detail=_("Failed to retrieve security events")) from e


@security_router.get(
    "/summary", response_model=SecuritySummary, responses=ADMIN_RESPONSES
)
async def get_security_summary(
    current_user: User = Depends(require_roles(["admin"])),
) -> SecuritySummary:
    try:
        cache_key = f"security_summary:{current_user.username}"
        cached = await advanced_cache.get(cache_key, CacheLevel.REDIS)
        if cached:
            get_module_logger(__name__).debug(
                f"Cache hit for security summary: {current_user.username}"
            )
            cached["recent_alerts"] = [
                ThreatAlert(**alert) for alert in cached.get("recent_alerts", [])
            ]
            return SecuritySummary(**cached)

        now = datetime.now(UTC)
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

        today_metrics = await _calculate_security_metrics(today_start, now)

        recent_alerts = await _get_threat_alerts(10, None)

        auth_success_rate = await _calculate_auth_success_rate(today_start, now)

        top_threats = await _get_top_threat_types(today_start, now)

        active_threats = len(
            [alert for alert in recent_alerts if alert.severity in ["high", "critical"]]
        )
        security_level = _determine_security_level(today_metrics, active_threats)
        system_status = "secure" if security_level == "normal" else "elevated"

        response = SecuritySummary(
            current_time=now.isoformat(),
            system_status=system_status,
            security_level=security_level,
            active_threats=active_threats,
            total_blocked_today=today_metrics.get("blocked_requests", 0),
            authentication_success_rate=auth_success_rate,
            top_threat_types=top_threats,
            recent_alerts=recent_alerts,
        )

        await advanced_cache.set(
            cache_key,
            response.model_dump(),
            ttl=60,
            cache_level=CacheLevel.REDIS,
            tags=["security", f"user:{current_user.username}"],
            encrypt=True,
        )

        return response

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting security summary: {e}")
        raise HTTPInternalError(detail=_("Failed to retrieve security summary")) from e


@security_router.post("/block-ip", response_model=dict, responses=WRITE_RESPONSES)
async def block_ip_address(
    ip_address: str = Body(...),
    duration_hours: int = Body(24, ge=1, le=168, description="Block duration in hours"),
    reason: str = Body(..., description="Reason for blocking"),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        import ipaddress

        try:
            ipaddress.IPv4Address(ip_address)
        except ipaddress.AddressValueError as e:
            raise HTTPValidationError(detail=_("Invalid IP address format")) from e

        block_data = {
            "ip_address": ip_address,
            "blocked_by": current_user.username,
            "blocked_at": datetime.now(UTC).isoformat(),
            "duration_hours": duration_hours,
            "reason": reason,
            "active": True,
        }

        await db.set(
            f"blocked_ip:{ip_address}", block_data, expire=duration_hours * 3600
        )

        await _log_security_event(
            "ip_blocked",
            current_user.username,
            ip_address,
            {"reason": reason, "duration_hours": duration_hours},
        )

        return {
            "success": True,
            "message": f"IP {ip_address} blocked for {duration_hours} hours",
        }

    except (HTTPValidationError, HTTPInternalError):
        raise
    except Exception as e:
        get_module_logger(__name__).exception(f"Error blocking IP address: {e}")
        raise HTTPInternalError(detail=_("Failed to block IP address")) from e


@security_router.delete(
    "/unblock-ip/{ip_address}", response_model=dict, responses=WRITE_RESPONSES
)
async def unblock_ip_address(
    ip_address: str, current_user: User = Depends(require_roles(["admin"]))
) -> dict[str, Any]:
    try:
        await db.delete(f"blocked_ip:{ip_address}")

        await _log_security_event(
            "IP_UNBLOCKED",
            current_user.username,
            ip_address,
            {"unblocked_by": current_user.username},
        )

        return {"success": True, "message": f"IP {ip_address} has been unblocked"}

    except Exception as e:
        get_module_logger(__name__).exception(f"Error unblocking IP address: {e}")
        raise HTTPInternalError(detail=_("Failed to unblock IP address")) from e


@security_router.get("/config", response_model=dict, responses=ADMIN_RESPONSES)
async def get_security_config(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        return {
            "feature_flags": {
                "enhanced_webauthn_enabled": get_config().security.ENHANCED_WEBAUTHN_ENABLED,
                "strict_validation_enabled": get_config().security.STRICT_VALIDATION_ENABLED,
                "crypto_signature_verification": get_config().security.CRYPTO_SIGNATURE_VERIFICATION,
                "anti_replay_protection": get_config().security.ANTI_REPLAY_PROTECTION,
                "request_integrity_check": get_config().security.REQUEST_INTEGRITY_CHECK,
                "encrypt_redis_data": get_config().security.ENCRYPT_REDIS_DATA,
                "progressive_rate_limiting": get_config().security.PROGRESSIVE_RATE_LIMITING,
                "security_monitoring_enabled": get_config().security.SECURITY_MONITORING_ENABLED,
                "real_time_threat_detection": get_config().security.REAL_TIME_THREAT_DETECTION,
                "behavioral_analytics": get_config().security.BEHAVIORAL_ANALYTICS,
            },
            "security_settings": {
                "max_failed_attempts": get_config().security.MAX_FAILED_ATTEMPTS,
                "lockout_duration_minutes": get_config().security.LOCKOUT_DURATION_MINUTES,
                "webauthn_challenge_timeout": get_config().security.WEBAUTHN_CHALLENGE_TIMEOUT,
                "webauthn_require_user_verification": get_config().security.WEBAUTHN_REQUIRE_USER_VERIFICATION,
                "webauthn_allow_credential_cloning": get_config().security.WEBAUTHN_ALLOW_CREDENTIAL_CLONING,
            },
            "rate_limits": {
                "auth_rate_limit": get_config().security.AUTH_RATE_LIMIT,
                "api_rate_limit": get_config().security.RATE_LIMIT_PER_MINUTE,
            },
            "network_security": {
                "allowed_networks": get_config().security.ALLOWED_NETWORKS,
                "trusted_hosts": get_config().security.TRUSTED_HOSTS,
            },
        }

    except Exception as e:
        get_module_logger(__name__).exception(f"Error getting security config: {e}")
        raise HTTPInternalError(
            detail=_("Failed to retrieve security configuration")
        ) from e


async def _calculate_security_metrics(
    start_time: datetime, end_time: datetime, *, strict: bool = False
) -> dict[str, int]:
    try:
        start_timestamp = int(start_time.timestamp())
        end_timestamp = int(end_time.timestamp())

        log_keys = await db.zrevrangebyscore(
            "index:api_log", max_score=end_timestamp, min_score=start_timestamp
        )
        if strict and not isinstance(log_keys, list):
            raise OSError("Request log index unavailable")
        if log_keys:
            log_keys = [
                k.decode("utf-8") if isinstance(k, bytes) else k for k in log_keys
            ]

        total_requests = 0
        blocked_requests = 0
        failed_auth_attempts = 0
        rate_limited_requests = 0
        unique_clients = set()

        filtered_log_keys = log_keys or []

        if filtered_log_keys:
            log_data_list = await db.mget(filtered_log_keys)
            for log_data in log_data_list:
                if log_data:
                    total_requests += 1
                    unique_clients.add(log_data.get("client_ip", ""))

                    status_code = log_data.get("status_code")
                    if status_code == 401:
                        failed_auth_attempts += 1
                    elif status_code == 429:
                        rate_limited_requests += 1
                    elif log_data.get("threats_count", 0) > 0:
                        blocked_requests += 1

        from ...auth import refusal_counters

        if strict:
            refused = await refusal_counters.count_refusals(
                start_timestamp, end_timestamp, strict=True
            )
        else:
            refused = await refusal_counters.count_refusals(
                start_timestamp, end_timestamp
            )
        refused_total = sum(refused.values())
        blocked_requests += (
            refused[refusal_counters.THREAT] + refused[refusal_counters.NETWORK_DENIED]
        )
        rate_limited_requests += refused[refusal_counters.RATE_LIMITED]

        failed_sign_ins = (
            await _count_failed_sign_ins(start_time, end_time, strict=True)
            if strict
            else await _count_failed_sign_ins(start_time, end_time)
        )
        if strict and failed_sign_ins is None:
            raise OSError("Authentication audit unavailable")
        if failed_sign_ins is not None:
            failed_auth_attempts = failed_sign_ins

        return {
            "total_requests": total_requests + refused_total,
            "blocked_requests": blocked_requests,
            "failed_auth_attempts": failed_auth_attempts,
            "rate_limited_requests": rate_limited_requests,
            "unique_clients": len(unique_clients),
        }

    except (ConnectionError, OSError, KeyError, ValueError, TypeError) as e:
        get_module_logger(__name__).error(f"Error calculating security metrics: {e}")
        if strict:
            raise
        return {}


async def _get_threat_alerts(
    limit: int, severity_filter: str | None
) -> list[ThreatAlert]:
    try:
        alerts = []

        validation_keys = await db.zrevrangebyscore(
            INDEX_VALIDATION_LOG,
            min_score=0,
            max_score=float("+inf"),
            count=limit * 2,
        )

        keys_to_fetch = validation_keys[
            : limit * 2
        ]
        if not keys_to_fetch:
            return []

        validation_data_list = await db.mget(keys_to_fetch)

        for key, validation_data in zip(keys_to_fetch, validation_data_list):
            try:
                if not validation_data or not validation_data.get("threats_count", 0):
                    continue

                threats = validation_data.get("validation_result", {}).get(
                    "threats", []
                )
                for threat in threats:
                    severity = _determine_threat_severity(threat)

                    if severity_filter and severity != severity_filter:
                        continue

                    alert = ThreatAlert(
                        alert_id=f"alert_{key.split(':')[1]}",
                        timestamp=validation_data.get("timestamp", ""),
                        severity=severity,
                        threat_type=_categorize_threat(threat),
                        client_ip=validation_data.get("client_ip", ""),
                        description=threat,
                        blocked=True,
                    )
                    alerts.append(alert)

                    if len(alerts) >= limit:
                        break

            except (KeyError, ValueError, TypeError, IndexError):
                continue

            if len(alerts) >= limit:
                break

        return alerts[:limit]

    except (ConnectionError, OSError, KeyError, ValueError, TypeError) as e:
        get_module_logger(__name__).error(f"Error getting threat alerts: {e}")
        return []


async def _get_security_events(
    event_type: str | None, client_ip: str | None, limit: int
) -> list[SecurityEvent]:
    try:
        events = []

        from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

        event_keys = await db.zrevrange(AUDIT_INDEX_SECURITY, 0, limit * 2 - 1)
        if event_keys:
            event_keys = [
                k.decode("utf-8") if isinstance(k, bytes) else k for k in event_keys
            ]

        keys_to_fetch = event_keys
        if not keys_to_fetch:
            return []

        event_data_list = await db.mget(keys_to_fetch)

        for key, event_data in zip(keys_to_fetch, event_data_list):
            try:
                if not event_data:
                    continue

                if event_type and event_data.get("event_type") != event_type:
                    continue
                if client_ip and event_data.get("ip_address") != client_ip:
                    continue

                event = SecurityEvent(
                    event_id=key.split(":")[-1],
                    timestamp=event_data.get("timestamp", ""),
                    event_type=event_data.get("event_type", ""),
                    username=event_data.get("username"),
                    client_ip=event_data.get("ip_address", ""),
                    details=event_data.get("details", {}),
                )
                events.append(event)

                if len(events) >= limit:
                    break

            except (KeyError, ValueError, TypeError):
                continue

        return events[:limit]

    except (ConnectionError, OSError, KeyError, ValueError, TypeError) as e:
        get_module_logger(__name__).error(f"Error getting security events: {e}")
        return []


_NS_PER_SEC = 1_000_000_000


async def _auth_attempts_in_window(
    start_time: datetime, end_time: datetime, *, strict: bool = False
) -> list[dict]:
    from ...infrastructure.logging.audit_logger import AUDIT_INDEX_AUTH

    keys = await db.zrevrangebyscore(
        AUDIT_INDEX_AUTH,
        max_score=int(end_time.timestamp()) * _NS_PER_SEC,
        min_score=int(start_time.timestamp()) * _NS_PER_SEC,
    )
    if strict and not isinstance(keys, list):
        raise OSError("Authentication audit index unavailable")
    if not keys:
        return []
    keys = [k.decode("utf-8") if isinstance(k, bytes) else k for k in keys]
    records = await db.mget(keys)
    if strict and (
        not isinstance(records, list)
        or len(records) != len(keys)
        or any(not isinstance(r, dict) for r in records)
    ):
        raise OSError("Incomplete authentication audit read")
    return [r for r in records if isinstance(r, dict)]


async def _count_failed_sign_ins(
    start_time: datetime, end_time: datetime, *, strict: bool = False
) -> int | None:
    try:
        records = (
            await _auth_attempts_in_window(start_time, end_time, strict=True)
            if strict
            else await _auth_attempts_in_window(start_time, end_time)
        )
    except (ConnectionError, OSError, KeyError, ValueError, TypeError) as e:
        get_module_logger(__name__).debug(f"auth attempts unreadable: {e}")
        return None
    return sum(1 for r in records if not r.get("success", False))


async def _calculate_auth_success_rate(
    start_time: datetime, end_time: datetime
) -> float:
    try:
        records = await _auth_attempts_in_window(start_time, end_time)
        if not records:
            return 100.0
        successful = sum(1 for r in records if r.get("success", False))
        return (successful / len(records)) * 100

    except (ConnectionError, OSError, KeyError, ValueError, TypeError) as e:
        get_module_logger(__name__).error(f"Error calculating auth success rate: {e}")
        return 0.0


async def _get_top_threat_types(
    start_time: datetime, end_time: datetime
) -> list[dict[str, Any]]:
    try:
        threat_counts = {}

        validation_keys = await db.zrevrangebyscore(
            INDEX_VALIDATION_LOG,
            min_score=start_time.timestamp() * 1_000_000_000,
            max_score=end_time.timestamp() * 1_000_000_000,
        )

        if not validation_keys:
            return []

        validation_data_list = await db.mget(validation_keys)

        for validation_data in validation_data_list:
            try:
                if not validation_data:
                    continue

                log_time = datetime.fromisoformat(validation_data.get("timestamp", ""))
                if start_time <= log_time <= end_time:
                    threats = validation_data.get("validation_result", {}).get(
                        "threats", []
                    )

                    for threat in threats:
                        threat_type = _categorize_threat(threat)
                        threat_counts[threat_type] = (
                            threat_counts.get(threat_type, 0) + 1
                        )

            except (KeyError, ValueError, TypeError):
                continue

        sorted_threats = sorted(threat_counts.items(), key=lambda x: x[1], reverse=True)

        return [
            {"type": threat_type, "count": count}
            for threat_type, count in sorted_threats[:5]
        ]

    except (ConnectionError, OSError, KeyError, ValueError, TypeError) as e:
        get_module_logger(__name__).error(f"Error getting top threat types: {e}")
        return []


def _calculate_threat_level(metrics: dict[str, int]) -> str:
    total_requests = metrics.get("total_requests", 0)
    blocked_requests = metrics.get("blocked_requests", 0)
    failed_auth = metrics.get("failed_auth_attempts", 0)

    if total_requests == 0:
        return "normal"

    block_rate = (blocked_requests / total_requests) * 100
    auth_fail_rate = (failed_auth / total_requests) * 100

    if block_rate > 10 or auth_fail_rate > 20:
        return "critical"
    if block_rate > 5 or auth_fail_rate > 10:
        return "high"
    if block_rate > 2 or auth_fail_rate > 5:
        return "medium"
    return "normal"


def _determine_security_level(metrics: dict[str, int], active_threats: int) -> str:
    threat_level = _calculate_threat_level(metrics)

    if active_threats > 5 or threat_level == "critical":
        return "critical"
    if active_threats > 2 or threat_level == "high":
        return "elevated"
    if active_threats > 0 or threat_level == "medium":
        return "guarded"
    return "normal"


def _determine_threat_severity(threat: str) -> str:
    threat_lower = threat.lower()

    if any(pattern in threat_lower for pattern in ["injection", "script", "command"]):
        return "critical"
    if any(pattern in threat_lower for pattern in ["suspicious", "potential"]):
        return "high"
    if "pattern" in threat_lower:
        return "medium"
    return "low"


def _categorize_threat(threat: str) -> str:
    threat_lower = threat.lower()

    if "sql" in threat_lower and "injection" in threat_lower:
        return "SQL Injection"
    if "command" in threat_lower and "injection" in threat_lower:
        return "Command Injection"
    if "script" in threat_lower:
        return "XSS/Script Injection"
    if "suspicious pattern" in threat_lower:
        return "Malicious Pattern"
    if "integrity" in threat_lower:
        return "Request Tampering"
    if "webauthn" in threat_lower:
        return "Authentication Bypass"
    return "Unknown Threat"


async def _log_security_event(
    event_type: str, username: str, client_ip: str, details: dict[str, Any]
):
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type=event_type,
            username=username,
            ip_address=client_ip,
            details=details,
            severity="medium",
        )

    except (ConnectionError, OSError, ImportError, ValueError, TypeError) as e:
        get_module_logger(__name__).error(f"Error logging security event: {e}")
