from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from ..infrastructure.logging.audit_logger import AuditLogger

_logger = get_module_logger(__name__)
_audit_silent_logger = get_module_logger(__name__)

_LOG_LINE_RE = re.compile(r"^\[(?P<ts>[^\]]+)\] \[corr=(?P<corr>[^\]]+)\] (?P<msg>.*)$")
_PROCESSED_KEY = "processed_restart_correlations"
_PROCESSED_TTL_SECONDS = 86400


async def emit_restart_started(
    correlation_id: str | None,
    *,
    username: str,
    client_ip: str,
    restart_pid: int | None,
) -> None:
    if not correlation_id:
        return
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="gadnet_restart_spawned",
            severity="medium",
            username=username,
            ip_address=client_ip,
            details={
                "correlation_id": correlation_id,
                "restart_pid": restart_pid,
            },
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "gadnet_restart_spawned audit emit failed", exc_info=_audit_exc
        )


def _tail_log_lines(log_path: Path, max_bytes: int = 256 * 1024) -> list[str]:
    try:
        size = log_path.stat().st_size
    except OSError:
        return []
    offset = max(0, size - max_bytes)
    try:
        with log_path.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read()
    except OSError:
        return []
    text = chunk.decode("utf-8", errors="replace")
    if offset > 0:
        _, _, text = text.partition("\n")
    return [line for line in text.split("\n") if line]


@dataclass
class _RestartLogSummary:
    first_ts: str
    last_ts: str
    phase_count: int = 0
    outcome: str | None = None

    def add(self, timestamp: str, message: str) -> None:
        self.last_ts = timestamp
        self.phase_count += "PHASE " in message
        upper = message.upper()
        if "RESTART COMPLETED SUCCESSFULLY" in upper or "SERVICES_READY" in upper:
            self.outcome = "completed"
        elif self.outcome != "completed" and (
            "RESTART COMPLETED WITH ISSUES" in upper or upper.startswith("ERROR:")
        ):
            self.outcome = "failed"


def _summarize_restart_log(
    lines: list[str], requested_ids: set[str]
) -> dict[str, _RestartLogSummary]:
    summaries: dict[str, _RestartLogSummary] = {}
    for line in lines:
        match = _LOG_LINE_RE.match(line)
        if not match:
            continue
        corr_id = match.group("corr")
        if requested_ids and corr_id not in requested_ids:
            continue
        timestamp = match.group("ts")
        summary = summaries.get(corr_id)
        if summary is None:
            summary = summaries[corr_id] = _RestartLogSummary(timestamp, timestamp)
        summary.add(timestamp, match.group("msg"))
    return summaries


def _duration_seconds(first_ts: str | None, last_ts: str | None) -> float | None:
    if not first_ts or not last_ts:
        return None
    fmt = "%Y-%m-%d %H:%M:%S"
    try:
        start = datetime.strptime(first_ts, fmt).replace(tzinfo=UTC)
        end = datetime.strptime(last_ts, fmt).replace(tzinfo=UTC)
    except ValueError:
        return None
    return max(0.0, (end - start).total_seconds())


def _seconds_since(ts: str) -> float | None:
    fmt = "%Y-%m-%d %H:%M:%S"
    try:
        when = datetime.strptime(ts, fmt).replace(tzinfo=UTC)
    except ValueError:
        return None
    return max(0.0, (datetime.now(UTC) - when).total_seconds())


_IN_PROGRESS_GRACE_SECONDS = 180.0


async def replay_restart_log_to_audit(
    log_path: str = "/var/log/gadnet/restart.log",
    *,
    correlation_ids: list[str] | None = None,
) -> int:
    path = Path(log_path)
    if not path.exists():
        return 0

    lines = _tail_log_lines(path)
    if not lines:
        return 0

    summaries = _summarize_restart_log(lines, set(correlation_ids or ()))
    if not summaries:
        return 0

    try:
        already_processed_raw = await db.get(_PROCESSED_KEY)
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "restart_audit replay: Redis dedupe lookup failed",
            exc_info=_audit_exc,
        )
        already_processed_raw = None
    already_processed: set[str] = (
        set(already_processed_raw) if isinstance(already_processed_raw, list) else set()
    )
    if isinstance(already_processed_raw, dict):
        already_processed = set(already_processed_raw.keys())

    new_emissions = 0
    try:
        from ..infrastructure.logging.audit_logger import audit_logger
    except Exception as _audit_exc:
        _logger.warning(
            "restart_audit replay: audit_logger unavailable", exc_info=_audit_exc
        )
        return 0

    for corr_id in sorted(summaries.keys() - already_processed):
        if await _replay_restart_summary(
            audit_logger, path, corr_id, summaries[corr_id]
        ):
            already_processed.add(corr_id)
            new_emissions += 1

    if new_emissions:
        try:
            await db.set(
                _PROCESSED_KEY,
                sorted(already_processed),
                expire=_PROCESSED_TTL_SECONDS,
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "restart_audit replay: Redis dedupe write failed",
                exc_info=_audit_exc,
            )

    return new_emissions


async def _replay_restart_summary(
    audit_logger: AuditLogger,
    path: Path,
    corr_id: str,
    summary: _RestartLogSummary,
) -> bool:
    first_ts = summary.first_ts
    last_ts = summary.last_ts
    outcome = summary.outcome

    if outcome is None:
        age_s = _seconds_since(last_ts)
        if age_s is not None and age_s < _IN_PROGRESS_GRACE_SECONDS:
            _logger.info(
                "restart_audit replay: skipping correlation_id=%s — log "
                "still being written (last entry %.1fs ago); will retry "
                "on next boot",
                corr_id,
                age_s,
            )
            return False

    duration_s = _duration_seconds(first_ts, last_ts)
    event_type = (
        "gadnet_restart_completed"
        if outcome == "completed"
        else (
            "gadnet_restart_failed"
            if outcome == "failed"
            else "gadnet_restart_unresolved"
        )
    )
    severity = "medium" if event_type == "gadnet_restart_completed" else "high"
    details: dict[str, Any] = {
        "correlation_id": corr_id,
        "first_log_ts": first_ts,
        "last_log_ts": last_ts,
        "duration_seconds": duration_s,
        "phase_count": summary.phase_count,
        "log_path": str(path),
    }
    emitted = False
    try:
        await audit_logger.log_security_event(
            event_type=event_type,
            severity=severity,
            details=details,
        )
        emitted = True
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            f"{event_type} audit emit failed", exc_info=_audit_exc
        )

    _record_restart_metrics(event_type, duration_s)
    return emitted


def _record_restart_metrics(event_type: str, duration_s: float | None) -> None:
    try:
        from ..monitoring.metrics import (
            transition_seconds,
            transitions_total,
        )

        if duration_s is not None:
            transition_seconds.labels(phase="D").observe(duration_s)
        if event_type == "gadnet_restart_completed":
            transitions_total.labels(outcome="success").inc()
        elif event_type == "gadnet_restart_failed":
            transitions_total.labels(outcome="restart_failed").inc()
    except Exception as _metric_exc:
        _audit_silent_logger.debug(
            "transition metric emit failed (Phase D)",
            exc_info=_metric_exc,
        )
