import asyncio
import json
import os
import re
import subprocess
import time
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any, Literal

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field

from ..core.config import _get_system_value, get_config
from ..core.exceptions import HTTPServiceUnavailableError
from ..infrastructure.errors import (
    PUBLIC_RESPONSES,
    ErrorEnvelope,
    RestartStatusResponse,
)
from ..infrastructure.logging.logger_factory import get_module_logger
from ..version import BACKEND_VERSION

class LivenessResponse(BaseModel):

    status: Literal["alive"] = Field(
        description="Liveness sentinel. Always the literal 'alive' on 200."
    )
    version: str = Field(description="Backend version (GADNET_VERSION).")


class ReadinessResponse(BaseModel):

    status: Literal["ready"] = Field(description="Readiness sentinel for the 200 path.")


class HealthResponse(BaseModel):

    status: Literal["healthy", "degraded", "unhealthy"] = Field(
        description="Overall status derived from service sub-statuses."
    )
    degraded_subsystems: list[str] = Field(
        default_factory=list,
        description="Subsystems whose status is not 'healthy', as "
        "'name=status' (e.g. 'network_monitor=stopped'). Empty when healthy.",
    )
    version: str = Field(description="Backend version (GADNET_VERSION).")
    timestamp: str = Field(description="ISO 8601 UTC timestamp of the snapshot.")
    uptime_seconds: int = Field(
        description="Seconds since the FastAPI process started."
    )
    startup_pid: int = Field(description="PID captured at module import time.")
    startup_timestamp: str = Field(
        description="ISO 8601 UTC timestamp captured at module import time."
    )
    services: dict[str, Any] = Field(
        default_factory=dict,
        description="Per-service health (database, network_monitor, firewall, "
        "zone_manager, backups). Shape varies by helper.",
    )
    performance: dict[str, Any] = Field(
        default_factory=dict,
        description="Latency metrics for the health check itself.",
    )
    security: dict[str, Any] = Field(
        default_factory=dict,
        description="Security monitor sub-status.",
    )
    system: dict[str, Any] = Field(
        default_factory=dict,
        description="System counters (error handler statistics, etc.).",
    )


_audit_silent_logger = get_module_logger(__name__)
app_start_time = time.time()

STARTUP_PID = os.getpid()
STARTUP_TIMESTAMP = datetime.now(UTC).isoformat()

health_router = APIRouter(tags=["health"])


@health_router.get(
    "/livez", response_model=LivenessResponse, responses=PUBLIC_RESPONSES
)
async def liveness_probe() -> dict[str, str]:
    return {"status": "alive", "version": BACKEND_VERSION}


@health_router.get(
    "/readyz",
    response_class=Response,
    response_model=ReadinessResponse,
    responses=PUBLIC_RESPONSES | {503: {"description": "Service not ready"}},
)
async def readiness_probe() -> Response:
    try:
        from ..core.database import db

        timeout = float(
            _get_system_value("DATABASE_HEALTH_TIMEOUT_SECONDS", "2", float)
        )
        if not await asyncio.wait_for(db.ping(), timeout=timeout):
            return Response(
                content=json.dumps(
                    {"status": "not_ready", "reason": "database unavailable"}
                ),
                status_code=503,
                headers={"content-type": "application/json"},
            )
        return Response(
            content=json.dumps({"status": "ready"}),
            status_code=200,
            headers={"content-type": "application/json"},
        )
    except Exception as exc:
        get_module_logger(__name__).warning(
            "Readiness database probe failed", exc_info=exc
        )
        return Response(
            content=json.dumps(
                {"status": "not_ready", "reason": "database unavailable"}
            ),
            status_code=503,
            headers={"content-type": "application/json"},
        )


_PUBLIC_HEALTH_KEYS = ("status", "startup_pid")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})


def _is_loopback_caller(request: Request | None) -> bool:
    if request is None:
        return True
    host = request.client.host if request.client else None
    return host in _LOOPBACK_HOSTS


def _public_view(body: dict) -> dict:
    return {key: body[key] for key in _PUBLIC_HEALTH_KEYS if key in body}


@health_router.get("/health", response_model=HealthResponse, responses=PUBLIC_RESPONSES)
async def health_check(request: Request = None):
    start_time = time.time()
    full_detail = _is_loopback_caller(request)

    try:
        health_data = {
            "status": "healthy",
            "version": BACKEND_VERSION,
            "timestamp": datetime.now(UTC).isoformat(),
            "uptime_seconds": int(time.time() - app_start_time),
            "startup_pid": STARTUP_PID,
            "startup_timestamp": STARTUP_TIMESTAMP,
            "services": {},
            "performance": {},
            "security": {},
            "system": {},
        }

        await asyncio.gather(
            _check_database_health(health_data),
            _check_security_health(health_data),
            _check_error_handler_health(health_data),
            _check_network_health(health_data),
            _check_firewall_health(health_data),
        )

        total_latency = (time.time() - start_time) * 1000
        health_data["performance"] = {
            "health_check_latency_ms": round(total_latency, 2),
            "health_check_time": datetime.now(UTC).isoformat(),
        }

        overall_status = _determine_overall_status(health_data)
        health_data["status"] = overall_status
        health_data["degraded_subsystems"] = _collect_degraded_subsystems(health_data)

        body = health_data if full_detail else _public_view(health_data)

        if health_data["status"] == "unhealthy":
            return Response(
                content=json.dumps(body, indent=2),
                status_code=503,
                headers={"content-type": "application/json"},
            )
        if health_data["status"] == "degraded":
            return Response(
                content=json.dumps(body, indent=2),
                status_code=200,
                headers={
                    "content-type": "application/json",
                    "X-Health-Status": "degraded",
                },
            )
        if not full_detail:
            return Response(
                content=json.dumps(body),
                status_code=200,
                headers={"content-type": "application/json"},
            )
        return health_data

    except Exception as e:
        get_module_logger(__name__).error(f"Health check error: {e}")
        error_response = {
            "status": "unhealthy",
            "error": "Health check system failure",
            "timestamp": datetime.now(UTC).isoformat(),
            "version": BACKEND_VERSION,
        }
        if not full_detail:
            error_response = {"status": "unhealthy"}
        return Response(
            content=json.dumps(error_response),
            status_code=503,
            headers={"content-type": "application/json"},
        )


async def _check_dns_resolution(
    domain: str, dns_server: str = "127.0.0.1", port: int = 53
) -> bool:

    def has_address(rows: list[str]) -> bool:
        for value in rows:
            try:
                ip_address(value.strip())
                return True
            except ValueError:
                continue
        return False

    def _resolve() -> bool:
        nslookup_cmd = ["nslookup", domain, dns_server]
        if port != 53:
            nslookup_cmd = ["nslookup", f"-port={port}", domain, dns_server]
        for cmd in [
            nslookup_cmd,
            [
                "dig",
                "-r",
                f"@{dns_server}",
                "-p",
                str(port),
                domain,
                "A",
                "+short",
                "+time=2",
                "+tries=1",
            ],
        ]:
            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                if result.returncode != 0:
                    continue
                rows = result.stdout.decode("utf-8", errors="replace").splitlines()
                if cmd[0] == "dig":
                    if has_address(rows):
                        return True
                    continue
                answer = False
                for row in rows:
                    if row.lstrip().startswith("Name:"):
                        answer = True
                    if answer and (
                        match := re.match(r"\s*Address(?:\s+\d+)?:\s+(\S+)", row)
                    ):
                        if has_address([match[1]]):
                            return True
            except (FileNotFoundError, subprocess.TimeoutExpired):
                continue
        return False

    try:
        return await asyncio.get_event_loop().run_in_executor(None, _resolve)
    except Exception:
        return False


async def _check_redis_ping() -> bool:
    try:
        from ..core.database import db

        timeout = float(
            _get_system_value("DATABASE_HEALTH_TIMEOUT_SECONDS", "2", float)
        )
        return bool(await asyncio.wait_for(db.ping(primary_only=True), timeout=timeout))
    except Exception:
        return False


async def _read_restart_in_progress() -> bool:
    try:
        from ..core.database import db

        if await db.get("restart:in_progress"):
            return True
        return bool(await db.get("restart:heartbeat"))
    except Exception as exc:  # pragma: no cover
        get_module_logger(__name__).debug(
            "restart cycle read failed (defaulting to in-progress): %s", exc
        )
        return True


async def _check_internet_egress() -> bool:
    from ..core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return True

    def _route_probe() -> bool | None:
        try:
            route = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True,
                timeout=3,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return None
        if route.returncode != 0:
            return None
        return bool(route.stdout.strip())

    try:
        has_default_route = await asyncio.get_event_loop().run_in_executor(
            None, _route_probe
        )
    except Exception:
        has_default_route = None
    if has_default_route is False:
        return False

    try:
        from . import nft_state

        return nft_state.has_masquerade(await nft_state.read_table(max_age=5))
    except Exception as e:
        get_module_logger(__name__).warning(
            f"internet-egress probe could not read inet gadnet ({e}) — "
            "failing open so the redirect gate is not blocked by an "
            "unobservable check"
        )
        return True


def _check_certificate_files() -> bool:
    from ..core.config import _get_system_value

    cert_path = _get_system_value("SERVER_CERT_PATH", "/etc/gadnet/certs/server.pem")
    key_path = _get_system_value("SERVER_KEY_PATH", "/etc/gadnet/certs/server.key")
    return os.path.isfile(cert_path) and os.path.isfile(key_path)


def _collect_degraded_subsystems(health_data: dict) -> list[str]:
    offenders: list[str] = []
    contributors = (
        ("database", health_data.get("services", {}).get("database", {}).get("status")),
        (
            "network_monitor",
            health_data.get("services", {}).get("network_monitor", {}).get("status"),
        ),
        ("firewall", health_data.get("services", {}).get("firewall", {}).get("status")),
        (
            "zone_manager",
            health_data.get("services", {}).get("zone_manager", {}).get("status"),
        ),
        (
            "browser_only",
            health_data.get("services", {}).get("browser_only", {}).get("status"),
        ),
        ("security", health_data.get("security", {}).get("monitor_status")),
    )
    for name, status in contributors:
        if status and status != "healthy":
            offenders.append(f"{name}={status}")
    return offenders


async def collect_health_snapshot(*, include_network: bool = True) -> dict:
    health_data: dict = {"services": {}, "security": {}, "system": {}}
    checks = [
        _check_database_health(health_data),
        _check_security_health(health_data),
        _check_firewall_health(health_data),
    ]
    if include_network:
        checks.append(_check_network_health(health_data))
    await asyncio.gather(*checks)
    if not include_network:
        health_data["services"]["network_monitor"] = {"status": "healthy"}
    health_data["status"] = _determine_overall_status(health_data)
    health_data["degraded_subsystems"] = _collect_degraded_subsystems(health_data)
    return health_data


RESTART_LOG_PATH = "/var/log/gadnet/restart.log"


def _read_restart_log_tail(path: str) -> str:
    limit = max(1, int(_get_system_value("RESTART_LOG_TAIL_BYTES", "65536", int)))
    with open(path, "rb") as log:
        log.seek(0, os.SEEK_END)
        log.seek(max(0, log.tell() - limit))
        return log.read(limit).decode("utf-8", errors="replace")


def read_last_restart_verdict(path: str = RESTART_LOG_PATH) -> dict | None:
    try:
        content = _read_restart_log_tail(path)
    except OSError:
        return None
    blocks = content.split("=" * 46)
    last_block = blocks[-2] if len(blocks) >= 2 else content
    if not last_block.strip():
        return None
    with_issues = "RESTART COMPLETED WITH ISSUES" in last_block
    failed: list[str] = []
    if with_issues:
        tail = content[content.rfind("RESTART COMPLETED WITH ISSUES") :]
        for line in tail.splitlines()[1:3]:
            for part in line.split():
                name, sep, value = part.partition("=")
                if sep and value in ("0", "?") and name != "gadnet_start_rc":
                    failed.append(name)
                elif sep and name == "gadnet_start_rc" and value not in ("0",):
                    failed.append(f"gadnet_start_rc={value}")
    return {
        "completed": "RESTART COMPLETED SUCCESSFULLY" in last_block,
        "with_issues": with_issues,
        "failed_checks": failed,
    }


async def _get_health_status_detail() -> tuple[str, list[str]]:
    try:
        health_data = await collect_health_snapshot()
        return health_data["status"], health_data["degraded_subsystems"]
    except Exception:
        return "unhealthy", ["health_probe=exception"]


async def _get_health_status_level() -> str:
    level, _ = await _get_health_status_detail()
    return level


async def _load_restart_log() -> str:
    try:
        return await asyncio.to_thread(_read_restart_log_tail, RESTART_LOG_PATH)
    except Exception as exc:
        get_module_logger(__name__).warning("Restart log unavailable", exc_info=True)
        raise HTTPServiceUnavailableError(detail="Restart log unavailable") from exc


def _restart_status_message(
    status: RestartStatusResponse, degraded_subsystems: list[str]
) -> str:
    if status.restart_in_progress and status.redirect_ready:
        return "Restart still in progress — waiting for the new instance to bind"
    if status.success:
        return "All services ready — redirecting to admin panel"
    if status.redirect_ready:
        settling = list(degraded_subsystems)
        if not status.internet_ready:
            settling.append("internet")
        if settling:
            return f"Admin panel ready — redirecting (still settling: {', '.join(settling)})"
        return "Admin panel ready — redirecting to admin panel"

    waiting = []
    if not status.dns_ready:
        waiting.append("DNS")
    if not status.redis_ready:
        waiting.append("Redis")
    if not status.certs_ready:
        waiting.append("certificates")
    if status.health_status == "unhealthy":
        detail = f": {', '.join(degraded_subsystems)}" if degraded_subsystems else ""
        waiting.append(f"health (unhealthy{detail})")
    return (
        f"Service not yet ready, waiting for: {', '.join(waiting)}"
        if waiting
        else "Restart in progress or failed"
    )


@health_router.get(
    "/api/restart-status",
    response_model=RestartStatusResponse,
    responses=PUBLIC_RESPONSES
    | {
        503: {
            "model": ErrorEnvelope,
            "description": "Restart log unavailable — probe failed.",
        },
    },
    summary="Probe post-restart readiness for admin.gadnet redirect.",
    tags=["Health"],
)
async def get_restart_status() -> RestartStatusResponse:
    hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    admin_domain = f"admin.{hostname}"
    router_ip = str(_get_system_value("ROUTER_IP", "192.168.1.1"))
    content = await _load_restart_log()
    blocks = content.split("=" * 46)
    last_block = blocks[-2] if len(blocks) >= 2 else content
    restart_completed = "RESTART COMPLETED SUCCESSFULLY" in last_block
    service_running = "listening" in last_block or restart_completed

    dns_ready, redis_ready, health, internet_ready, certs_ready = await asyncio.gather(
        _check_dns_resolution(admin_domain, router_ip),
        _check_redis_ping(),
        _get_health_status_detail(),
        _check_internet_egress(),
        asyncio.to_thread(_check_certificate_files),
    )
    health_status, degraded_subsystems = health
    restart_in_progress = await _read_restart_in_progress()
    services_ready = redis_ready and certs_ready and health_status == "healthy"
    redirect_ready = (
        dns_ready and redis_ready and certs_ready and health_status != "unhealthy"
    )
    status = RestartStatusResponse(
        success=(
            service_running
            and restart_completed
            and dns_ready
            and services_ready
            and internet_ready
        ),
        redirect_ready=redirect_ready,
        handover_ready=redirect_ready and not restart_in_progress,
        startup_pid=STARTUP_PID,
        restart_in_progress=restart_in_progress,
        internet_ready=internet_ready,
        service_running=service_running,
        restart_completed=restart_completed,
        dns_ready=dns_ready,
        redis_ready=redis_ready,
        certs_ready=certs_ready,
        health_status=health_status,
        services_ready=services_ready,
        services_ready_in_log="SERVICES_READY:" in last_block,
        admin_domain=admin_domain,
        router_ip=router_ip,
        message="",
        timestamp=datetime.now(UTC),
    )
    status.message = _restart_status_message(status, degraded_subsystems)
    return status


async def _check_database_health(health_data: dict):
    from ..core.health.database import check_database_health

    try:
        db_health = await check_database_health()

        health_data["services"]["database"] = {
            "status": db_health["status"],
            "latency_ms": db_health.get("latency_ms"),
            "circuit_breaker": db_health.get("circuit_breaker"),
            "type": "redis_with_file_fallback",
            "timestamp": db_health.get("timestamp"),
        }

        if "error" in db_health:
            health_data["services"]["database"]["error"] = db_health["error"][:100]

        await _check_circuit_breaker_status(db_health)

        await _check_backup_integrity(health_data)

    except Exception as e:
        get_module_logger(__name__).warning(f"Database health check failed: {e}")
        health_data["services"]["database"] = {
            "status": "unhealthy",
            "error": str(e)[:100],
            "latency_ms": None,
        }


async def _check_security_health(health_data: dict):
    try:
        from ..security.monitor import security_monitor

        security_start = time.time()
        security_stats = await security_monitor.get_security_status()
        security_latency = (time.time() - security_start) * 1000

        health_data["security"] = {
            "monitor_status": "healthy",
            "active_threats": security_stats.get("active_threats", 0),
            "blocked_ips": security_stats.get("blocked_ips", 0),
            "latency_ms": round(security_latency, 2),
        }
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Security monitor health check failed: {e}"
        )
        health_data["security"] = {"monitor_status": "degraded", "error": str(e)[:100]}


async def _check_error_handler_health(health_data: dict):
    try:
        from ..infrastructure.error_handling import error_handler

        error_stats = await error_handler.get_error_statistics()
        health_data["system"]["error_handling"] = {
            "total_errors": error_stats.get("total_errors", 0),
            "recovery_rate": error_stats.get("recovery_rate_percent", 0),
            "critical_errors": error_stats.get("critical_errors", 0),
        }
    except Exception as e:
        get_module_logger(__name__).debug(f"Error getting error handler stats: {e}")


async def _check_network_health(health_data: dict):
    try:
        from ..network import network_monitor

        network_start = time.time()
        router_status = getattr(network_monitor, "last_router_status", None)
        status_at = getattr(network_monitor, "last_router_status_at", None)
        network_latency = (time.time() - network_start) * 1000

        task = network_monitor._monitoring_task
        monitor_running = task is not None and not task.done()
        health_data["services"]["network_monitor"] = {
            "status": "healthy" if monitor_running else "stopped",
            "router_status": router_status.status if router_status else "unknown",
            "status_age_seconds": (
                round(time.monotonic() - status_at, 1)
                if isinstance(status_at, (int, float))
                else None
            ),
            "latency_ms": round(network_latency, 2),
        }
    except Exception as e:
        get_module_logger(__name__).warning(f"Network monitor health check failed: {e}")
        health_data["services"]["network_monitor"] = {
            "status": "degraded",
            "error": str(e)[:100],
        }


async def _check_firewall_health(health_data: dict):
    try:
        from ..network import firewall_manager, zone_manager

        if firewall_manager is None:
            health_data["services"]["firewall"] = {
                "status": "unknown",
                "error": "firewall_manager singleton unavailable",
            }
        else:
            init_error = getattr(firewall_manager, "last_init_error", None)
            if not firewall_manager.enabled:
                fw_status = "disabled"
            elif init_error:
                fw_status = "degraded"
            else:
                fw_status = "healthy"
            firewall_entry: dict[str, object] = {
                "status": fw_status,
                "enabled": firewall_manager.enabled,
            }
            if init_error:
                firewall_entry["init_error"] = init_error
            health_data["services"]["firewall"] = firewall_entry

        if zone_manager is None:
            health_data["services"]["zone_manager"] = {
                "status": "unknown",
                "error": "zone_manager singleton unavailable",
            }
        else:
            zone_init_error = getattr(zone_manager, "last_init_error", None)
            topology_recovery_required = (
                getattr(zone_manager, "topology_recovery_required", False) is True
            )
            if zone_init_error or topology_recovery_required:
                zone_status = "degraded"
            elif zone_manager._initialized:
                zone_status = "healthy"
            else:
                zone_status = "not_initialized"
            zone_entry: dict[str, object] = {
                "status": zone_status,
                "initialized": zone_manager._initialized,
            }
            if zone_init_error:
                zone_entry["init_error"] = zone_init_error
            if topology_recovery_required:
                zone_entry["topology_recovery_required"] = True
            health_data["services"]["zone_manager"] = zone_entry
            browser_manager = getattr(zone_manager, "_browser_only_manager", None)
            if browser_manager is not None:
                browser_error = getattr(browser_manager, "last_init_error", None)
                health_data["services"]["browser_only"] = {
                    "status": "degraded" if browser_error else "healthy",
                }
                if browser_error:
                    health_data["services"]["browser_only"][
                        "init_error"
                    ] = browser_error
    except Exception as e:
        get_module_logger(__name__).warning(f"Firewall/Zone health check failed: {e}")
        health_data["services"]["firewall"] = {"status": "unknown"}
        health_data["services"]["zone_manager"] = {"status": "unknown"}


def _determine_overall_status(health_data: dict) -> str:
    service_statuses = [
        health_data["services"].get("database", {}).get("status", "unknown"),
        health_data["services"].get("network_monitor", {}).get("status", "unknown"),
        health_data["services"].get("firewall", {}).get("status", "unknown"),
        health_data["services"].get("zone_manager", {}).get("status", "unknown"),
        health_data["security"].get("monitor_status", "unknown"),
    ]

    if "browser_only" in health_data["services"]:
        service_statuses.append(
            health_data["services"]["browser_only"].get("status", "unknown")
        )
    if "unhealthy" in service_statuses:
        return "unhealthy"
    if any(status != "healthy" for status in service_statuses):
        return "degraded"
    return "healthy"


async def get_health_status() -> dict:
    try:
        from ..core.database import db

        test_result = await db.get("health_test_key")

        return {
            "status": "healthy",
            "timestamp": datetime.now(UTC).isoformat(),
            "database": "healthy" if test_result is not None else "unknown",
        }
    except Exception as e:
        get_module_logger(__name__).error(f"Internal health check failed: {e}")
        return {
            "status": "degraded",
            "timestamp": datetime.now(UTC).isoformat(),
            "error": str(e)[:100],
        }


async def _check_circuit_breaker_status(db_health: dict):
    try:
        from ..core.database import db
        from ..security.alerting import security_alerting

        cb_status = db_health.get("circuit_breaker", "unknown")

        status_key = "circuit_breaker_last_status"
        previous_status = await db.get(status_key)

        if previous_status and previous_status != cb_status:
            get_module_logger(__name__).warning(
                f"Circuit breaker status changed: {previous_status} -> {cb_status}"
            )

            if cb_status == "open":
                severity = "high"
                message = "Database circuit breaker opened - Redis connection failed, using file fallback"
            elif cb_status == "half_open":
                severity = "medium"
                message = "Database circuit breaker half-open - testing Redis recovery"
            elif cb_status == "closed":
                severity = "low"
                message = "Database circuit breaker closed - Redis connection restored"
            else:
                severity = "low"
                message = f"Circuit breaker status: {cb_status}"

            await security_alerting.send_security_alert(
                title="Database Circuit Breaker Status Change",
                message=message,
                severity=severity,
                threat_type="infrastructure_failure",
                details={
                    "previous_status": previous_status,
                    "current_status": cb_status,
                    "latency_ms": db_health.get("latency_ms"),
                    "timestamp": datetime.now(UTC).isoformat(),
                },
                correlation_id=f"circuit_breaker_{int(time.time())}",
                alert_id="system_health",
            )

            get_module_logger(__name__).info(f"Circuit breaker alert sent: {message}")

        await db.set(status_key, cb_status, expire=3600)

    except Exception as e:
        get_module_logger(__name__).error(f"Circuit breaker alerting error: {e}")


def _probe_backup_readability(backup_dir: str) -> tuple[int, int, list[str]] | None:
    import os
    from heapq import nlargest

    if not os.path.exists(backup_dir):
        return None

    backup_files = [name for name in os.listdir(backup_dir) if name.endswith(".enc")]
    recent_backups = nlargest(3, backup_files)
    corrupted_files: list[str] = []
    logger = get_module_logger(__name__)
    for name in recent_backups:
        path = os.path.join(backup_dir, name)
        try:
            if os.path.getsize(path) == 0:
                corrupted_files.append(name)
                logger.warning("Backup file is empty: %s", name)
                continue
            with open(path, "rb") as backup:
                if not backup.read(100):
                    corrupted_files.append(name)
                    logger.warning("Backup file header corrupted: %s", name)
        except Exception as exc:
            corrupted_files.append(name)
            logger.error("Backup verification failed for %s: %s", name, exc)
    return len(backup_files), len(recent_backups), corrupted_files


async def _check_backup_integrity(health_data: dict):
    try:
        from ..security.alerting import security_alerting

        summary = await asyncio.to_thread(
            _probe_backup_readability, get_config().database.BACKUP_DIR
        )
        if summary is None:
            health_data["services"]["backups"] = {
                "status": "no_backups",
                "reason": "Backup directory does not exist",
            }
            return

        total_backups, checked, corrupted_files = summary
        if not total_backups:
            health_data["services"]["backups"] = {"status": "no_backups", "count": 0}
            return

        corrupted_count = len(corrupted_files)
        readable_count = checked - corrupted_count

        health_data["services"]["backups"] = {
            "status": "readable" if corrupted_count == 0 else "degraded",
            "total_backups": total_backups,
            "verified": 0,
            "readable": readable_count,
            "checked": checked,
            "verification_scope": "readability_only",
            "integrity_verified": False,
            "restore_verified": False,
            "freshness_checked": False,
            "corrupted": corrupted_count,
            "last_check": datetime.now(UTC).isoformat(),
        }

        if corrupted_count > 0:
            await security_alerting.send_security_alert(
                title="Backup Readability Issue Detected",
                message=f"{corrupted_count} backup file(s) are empty or unreadable",
                severity="medium",
                threat_type="data_integrity",
                details={
                    "total_backups": total_backups,
                    "verified": 0,
                    "readable": readable_count,
                    "verification_scope": "readability_only",
                    "corrupted": corrupted_count,
                    "corrupted_files": corrupted_files,
                },
                correlation_id=f"backup_integrity_{int(time.time())}",
                alert_id="system_health",
            )

            get_module_logger(__name__).warning(
                f"Backup readability alert sent: {corrupted_count} unreadable files"
            )

    except Exception as e:
        get_module_logger(__name__).error(f"Backup integrity check error: {e}")
        health_data["services"]["backups"] = {
            "status": "check_failed",
            "error": str(e)[:100],
        }
