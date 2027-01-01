from __future__ import annotations

import asyncio
from typing import Any, Literal, TypedDict

from pydantic import BaseModel, Field

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

HealKind = Literal["finalize", "restart", "wizard", "none"]

_BLOCKING_PHASES = frozenset({"3.5"})


class ReadinessIssue(BaseModel):
    code: str = Field(description="Stable issue identifier")
    blocking: bool = Field(description="True when the dashboard must not render")
    heal: HealKind = Field(
        description="Repair the interstitial may run: finalize-setup, a service "
        "restart, the setup wizard, or none"
    )
    detail: str | None = Field(default=None, description="Technical detail")


class AdminReadiness(BaseModel):
    ready: bool = Field(description="False when at least one issue is blocking")
    issues: list[ReadinessIssue] = Field(default_factory=list)
    health_status: str = Field(description="healthy / degraded / unhealthy")
    degraded_subsystems: list[str] = Field(default_factory=list)
    restart_in_progress: bool = False
    process_pid: int = Field(description="PID of the process answering")
    last_restart: dict | None = Field(
        default=None, description="Verdict of the newest restart.log block"
    )


class StartupSnapshot(TypedDict):
    phases: dict[str, dict[str, Any]]
    yield_at_ms: object
    completed_at: object


def read_startup_snapshot() -> StartupSnapshot:
    from ..startup.lifespan import STARTUP_META, STARTUP_PHASES

    return {
        "phases": dict(STARTUP_PHASES),
        "yield_at_ms": STARTUP_META.get("yield_at_ms"),
        "completed_at": STARTUP_META.get("completed_at"),
    }


async def _admin_username() -> str | None:
    from ..core.database import db

    try:
        flag = await db.get("system:admin_configured")
    except Exception:
        return None
    if isinstance(flag, dict):
        name = flag.get("username")
        return str(name) if name else None
    return None


async def _stage_transition_issue(username: str | None) -> ReadinessIssue:
    heal: HealKind = "finalize"
    detail = None
    if username:
        try:
            from ..registration.certificate.core_routes import (
                _certificate_serial_missing_keystore_proof,
            )

            serial = await _certificate_serial_missing_keystore_proof(username)
        except Exception as exc:
            _logger.warning(f"readiness: keystore proof lookup failed: {exc}")
            serial = None
        if serial:
            heal = "wizard"
            detail = "certificate_not_installed"
    return ReadinessIssue(
        code="stage_transition_pending",
        blocking=True,
        heal=heal,
        detail=detail,
    )


def _append_health_issues(
    issues: list[ReadinessIssue],
    services: dict[str, Any],
    health_status: str,
    degraded: list[str],
) -> None:
    for name in ("zone_manager", "firewall"):
        init_error = services.get(name, {}).get("init_error")
        if init_error:
            issues.append(
                ReadinessIssue(
                    code=f"{name}_init_failed",
                    blocking=True,
                    heal="restart",
                    detail=str(init_error)[:300],
                )
            )
    if health_status == "unhealthy":
        issues.append(
            ReadinessIssue(
                code="backend_unhealthy",
                blocking=True,
                heal="restart",
                detail=", ".join(degraded) or None,
            )
        )
    elif health_status == "degraded":
        issues.append(
            ReadinessIssue(
                code="backend_degraded",
                blocking=False,
                heal="none",
                detail=", ".join(degraded) or None,
            )
        )


def _append_startup_issues(
    issues: list[ReadinessIssue], phases: dict[str, dict[str, Any]]
) -> None:
    for phase_id, record in phases.items():
        if record.get("status") != "failed":
            continue
        blocking = phase_id in _BLOCKING_PHASES
        issues.append(
            ReadinessIssue(
                code=f"startup_phase_failed:{phase_id}",
                blocking=blocking,
                heal="restart" if blocking else "none",
                detail=(record.get("error") or "")[:300] or None,
            )
        )


async def collect_admin_readiness() -> AdminReadiness:
    import os

    from ..core import admin_state
    from ..core.database import db
    from . import health_check

    issues: list[ReadinessIssue] = []

    admin_now = await admin_state.is_admin_configured()
    started_with_admin = admin_state.admin_at_process_start()

    try:
        restart_in_progress = await health_check._read_restart_in_progress()
    except Exception:
        restart_in_progress = False
    if restart_in_progress:
        issues.append(
            ReadinessIssue(code="restart_in_progress", blocking=True, heal="none")
        )

    if admin_now and started_with_admin is False and not restart_in_progress:
        issues.append(await _stage_transition_issue(await _admin_username()))

    try:
        if await db.get("setup:finalize_incomplete"):
            issues.append(
                ReadinessIssue(
                    code="finalize_incomplete", blocking=True, heal="finalize"
                )
            )
    except Exception as exc:
        _logger.debug(f"readiness: finalize_incomplete read failed: {exc}")

    health_status = "unknown"
    degraded: list[str] = []
    try:
        snapshot = await health_check.collect_health_snapshot(include_network=False)
        health_status = snapshot["status"]
        degraded = list(snapshot["degraded_subsystems"])
        _append_health_issues(
            issues, snapshot.get("services", {}), health_status, degraded
        )
    except Exception as exc:
        _logger.warning(f"readiness: health snapshot failed: {exc}")
        health_status = "unknown"

    try:
        from ..startup.lifespan import STARTUP_PHASES

        _append_startup_issues(issues, STARTUP_PHASES)
    except Exception as exc:
        _logger.debug(f"readiness: startup phases unavailable: {exc}")

    last_restart = await asyncio.to_thread(health_check.read_last_restart_verdict)
    if last_restart and last_restart.get("with_issues"):
        issues.append(
            ReadinessIssue(
                code="last_restart_with_issues",
                blocking=False,
                heal="none",
                detail=", ".join(last_restart.get("failed_checks") or []) or None,
            )
        )

    return AdminReadiness(
        ready=not any(i.blocking for i in issues),
        issues=issues,
        health_status=health_status,
        degraded_subsystems=degraded,
        restart_in_progress=restart_in_progress,
        process_pid=os.getpid(),
        last_restart=last_restart,
    )
