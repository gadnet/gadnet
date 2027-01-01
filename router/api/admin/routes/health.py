#!/usr/bin/env python3

import time
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Request, status

from api.i18n import _

from ...auth import (
    User,
    require_admin,
    require_roles,
    webauthn_manager,
)
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.database import db
from ...core.exceptions import HTTPInternalError, HTTPValidationError
from ...devices import device_manager, policy_manager
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...monitoring.dashboard_health import ALL_BRIDGES, dashboard_health_checker
from ...network.zones import zone_manager
from ..models.responses import (
    HealthCheckSettingsResponse,
    NetworkStatsResponse,
    PoolUtilizationResponse,
    SaveHealthCheckSettingsResponse,
    SystemHealthResponse,
)
from ._common import crud_endpoint, standard_response

_audit_silent_logger = get_module_logger(__name__)
health_router = APIRouter(
    tags=["Health & Monitoring"],
    dependencies=[Depends(require_admin)],
)

_module_import_fallback_time = time.time()


def _calculate_uptime(start_time: float | None = None) -> str:
    try:
        anchor = start_time if start_time is not None else _module_import_fallback_time
        uptime_seconds = int(time.time() - anchor)
        delta = timedelta(seconds=uptime_seconds)
        days = delta.days
        hours, remainder = divmod(delta.seconds, 3600)
        minutes, seconds = divmod(remainder, 60)

        if days > 0:
            return f"{days}d {hours}h {minutes}m"
        if hours > 0:
            return f"{hours}h {minutes}m {seconds}s"
        return f"{minutes}m {seconds}s"
    except Exception:
        return "unknown"


async def _check_service_health(service_name: str) -> str:
    try:
        if service_name == "webauthn":
            if webauthn_manager is not None:
                return "healthy"
            return "degraded"

        if service_name == "device_manager":
            stats = await device_manager.get_device_stats()
            if stats is not None:
                return "healthy"
            return "degraded"

        if service_name == "policy_manager":
            if policy_manager is not None:
                return "healthy"
            return "degraded"

        return "unknown"

    except Exception as e:
        get_module_logger(__name__).warning(
            f"Service {service_name} health check failed: {e}", exc_info=True
        )
        return "degraded"


@health_router.get(
    "/network/status",
    response_model=NetworkStatsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get network status and statistics",
)
@crud_endpoint("network status", "get", audit_log=False)
async def get_network_status(
    current_user: User = Depends(require_admin),
):
    from ..pwa import get_device_stats_panel, get_panel_or_placeholder

    device_stats = await get_device_stats_panel()

    all_zones = await zone_manager.list_zones()

    devices_by_zone = device_stats.get("devices_by_zone") or {}
    zones_info = {}
    for zone_data in all_zones:
        zone_id = zone_data.zone_id
        zone_name = zone_data.zone_name or zone_id.title()
        device_count = devices_by_zone.get(zone_id, 0)
        zones_info[zone_id] = {
            "name": zone_name,
            "device_count": device_count,
            "status": "active" if device_count > 0 else "inactive",
        }

    router_status = await get_panel_or_placeholder("router_status")

    network_stats = NetworkStatsResponse(
        router_status=router_status,
        total_devices=device_stats.get("total_devices", 0),
        active_sessions=device_stats.get("active_sessions", 0),
        zones=zones_info,
    )

    return network_stats.model_dump()


@health_router.get(
    "/system/health",
    response_model=SystemHealthResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get system health status",
)
@crud_endpoint("system health", "get", audit_log=False)
async def get_system_health(
    request: Request,
    current_user: User = Depends(require_admin),
):
    db_status, db_latency_ms = await _probe_system_health_database()
    recent_activity = await _recent_audit_activity()

    services_health = {
        "webauthn": await _check_service_health("webauthn"),
        "device_manager": await _check_service_health("device_manager"),
        "policy_manager": await _check_service_health("policy_manager"),
    }

    overall_status = "healthy"
    if db_status != "healthy" or "degraded" in services_health.values():
        overall_status = "degraded"
    if db_status == "unhealthy" or "unhealthy" in services_health.values():
        overall_status = "unhealthy"

    pool_stats = None
    zone_pool_warnings = []
    try:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        pool_stats = await cert_ip_binding_manager.get_pool_utilization()
        if pool_stats.get("warning", False) and overall_status == "healthy":
            overall_status = "degraded"
        zone_pool_warnings = [
            f"{zone}: {utilization:.0f}% ({active}/{size})"
            for zone, (_start, _end, active, size, utilization) in (
                await _zone_dhcp_pool_metrics()
            ).items()
            if utilization >= 80
        ]
        if zone_pool_warnings and overall_status == "healthy":
            overall_status = "degraded"
    except Exception:
        pool_stats = None
        zone_pool_warnings = []

    return {
        "status": overall_status,
        "database": db_status,
        "db_latency_ms": round(db_latency_ms, 1),
        "uptime": _calculate_uptime(getattr(request.app.state, "start_time", None)),
        "recent_activity": recent_activity,
        "services": services_health,
        "dhcp_pool": pool_stats,
        "zone_pool_warnings": zone_pool_warnings or None,
        "timestamp": datetime.now(UTC).isoformat(),
    }


async def _probe_system_health_database() -> tuple[str, float]:
    key = f"health_check:{uuid4().hex}"
    probe = {"timestamp": datetime.now(UTC).isoformat()}
    started = time.perf_counter()
    try:
        written = await db.set(key, probe, expire=60)
        matched = bool(written and await db.get(key) == probe)
    except Exception:
        matched = False

    try:
        deleted = await db.delete(key)
    except Exception:
        deleted = False

    latency_ms = (time.perf_counter() - started) * 1000
    if not (matched and deleted):
        return "unhealthy", latency_ms
    return ("degraded" if latency_ms > 1000 else "healthy"), latency_ms


async def _recent_audit_activity() -> int:
    from ...infrastructure.logging.audit_logger import (
        AUDIT_INDEX_AUTH as _IDX_AUTH,
    )
    from ...infrastructure.logging.audit_logger import (
        AUDIT_INDEX_SECURITY as _IDX_SEC,
    )

    cutoff_ns = time.time_ns() - 30 * 1_000_000_000
    indexed_recent = await db.zcount(_IDX_SEC, cutoff_ns, float("inf"))
    indexed_recent += await db.zcount(_IDX_AUTH, cutoff_ns, float("inf"))
    if indexed_recent > 0:
        return indexed_recent

    recent_logs = await db.count_keys("security_event:*", ttl_seconds=30)
    recent_logs += await db.count_keys("auth_attempt:*", ttl_seconds=30)
    return recent_logs


async def _zone_dhcp_pool_metrics() -> (
    dict[str, tuple[str | None, str | None, int, int, float]]
):
    from ...network.zones.services.device_service import zone_count_key

    if not zone_manager or not zone_manager.zones:
        return {}

    zones = list(zone_manager.zones.items())
    try:
        counters = await db.mget([zone_count_key(zone_id) for zone_id, _ in zones])
    except Exception:
        counters = [None] * len(zones)

    metrics = {}
    for (zone_id, zone), raw in zip(zones, counters, strict=False):
        try:
            active = max(0, int(raw)) if raw is not None else 0
        except (TypeError, ValueError):
            active = 0

        start = zone.dhcp_range_start
        end = zone.dhcp_range_end
        pool_size = 0
        try:
            if start and end:
                pool_size = int(IPv4Address(end)) - int(IPv4Address(start)) + 1
        except (ValueError, TypeError) as exc:
            _audit_silent_logger.debug(
                "Invalid DHCP pool for %s", zone_id, exc_info=exc
            )
        utilization = (active / pool_size * 100) if pool_size > 0 else 0.0
        metrics[zone_id] = (start, end, active, pool_size, utilization)
    return metrics


@health_router.get(
    "/network/pool-utilization",
    response_model=PoolUtilizationResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get DHCP pool utilization for admin static IP range",
)
@crud_endpoint("DHCP pool utilization", "get", audit_log=False)
async def get_pool_utilization(
    current_user: User = Depends(require_admin),
):
    from ...cache.advanced_cache import advanced_cache

    async def _compute():
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        pool_stats = await cert_ip_binding_manager.get_pool_utilization()

        zone_stats = {
            zone_id: {
                "active_assignments": active,
                "pool_size": size,
                "utilization_percent": round(utilization, 1),
                "warning": utilization >= 80,
                "critical": utilization >= 95,
                "dhcp_range_start": start,
                "dhcp_range_end": end,
            }
            for zone_id, (start, end, active, size, utilization) in (
                await _zone_dhcp_pool_metrics()
            ).items()
        }

        return {
            "admin_pool": pool_stats,
            "zone_pools": zone_stats,
        }

    return await advanced_cache.get_or_compute(
        key="cache:admin:health:pool_utilization",
        compute_fn=_compute,
        ttl=60,
        tags=["network", "health"],
    )


@health_router.get(
    "/settings/health-checks",
    response_model=HealthCheckSettingsResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get health check settings including configurable bridge list",
)
@crud_endpoint("health check settings", "get", audit_log=False)
async def get_health_check_settings(
    current_user: User = Depends(require_admin),
):
    settings = await dashboard_health_checker.get_health_check_settings()
    return settings


@health_router.post(
    "/settings/health-checks",
    response_model=SaveHealthCheckSettingsResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Save health check settings",
)
@crud_endpoint("health check settings", "save")
async def save_health_check_settings(
    request: dict[str, Any],
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    bridges = request.get("bridges", [])

    if not isinstance(bridges, list):
        raise HTTPValidationError(detail=_("bridges must be a list"))

    valid_bridges = [b for b in bridges if b in ALL_BRIDGES]

    success = await dashboard_health_checker.save_health_check_settings(valid_bridges)

    if not success:
        raise HTTPInternalError(detail=_("Failed to save settings"))

    get_module_logger(__name__).info(
        f"Health check settings updated by {current_user.username}: bridges={valid_bridges}"
    )

    return standard_response(
        message=_("Health check settings saved successfully"), bridges=valid_bridges
    )
