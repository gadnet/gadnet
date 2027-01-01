from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from .anomaly_detector import AnomalyAlert

_logger = get_module_logger(__name__)

EXCEPTIONS_KEY = "anomaly:alert_exceptions"
MAX_EXCEPTIONS = 200
KIND_MUTE = "mute"
KIND_TRUST = "trust"
LEVEL_ATTENTION = "attention"
LEVEL_INFO = "info"
ROUTER_SUBJECT = "router"
_REVIEW_TIMEOUT_SECONDS = 10


class ExceptionRefused(ValueError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def subject_of(alert: AnomalyAlert) -> str | None:
    subject = (alert.metadata or {}).get("subject") or {}
    if subject.get("mac"):
        return str(subject["mac"]).lower()
    return ROUTER_SUBJECT if subject.get("kind") == "router" else None


def signals_of(alert: AnomalyAlert) -> set[str]:
    metadata = alert.metadata or {}
    patterns = metadata.get("confirmed_traffic_patterns")
    if patterns:
        return {str(p) for p in patterns}
    tier1 = metadata.get("tier1") or {}
    rule = tier1.get("rule")
    if not rule:
        return set()
    if rule == "exfiltration_shape":
        return {"internet_upload"}
    return {f"{rule}:{tier1.get('metric') or ''}"}


def _is_live(record: dict[str, Any], now: datetime) -> bool:
    until = record.get("until")
    if not until:
        return True
    try:
        return datetime.fromisoformat(until) > now
    except (TypeError, ValueError):
        return False


async def list_exceptions(now: datetime | None = None) -> list[dict[str, Any]]:
    now = now or datetime.now(UTC)
    stored = await db.get(EXCEPTIONS_KEY)
    records = stored if isinstance(stored, list) else []
    live = [r for r in records if isinstance(r, dict) and _is_live(r, now)]
    return sorted(live, key=lambda r: str(r.get("created_at")), reverse=True)


_write_lock = asyncio.Lock()


async def add_exception(
    alert: AnomalyAlert,
    kind: str,
    *,
    days: int | None,
    destination: str | None,
    created_by: str,
) -> dict[str, Any]:
    from .alert_review import is_urgent, review_alert

    subject = subject_of(alert)
    signals = sorted(signals_of(alert))
    if subject is None or not signals:
        raise ExceptionRefused("not_mutable")
    if is_urgent(alert):
        raise ExceptionRefused("urgent")
    now = datetime.now(UTC)
    if kind == KIND_TRUST:
        items = ((await review_alert(alert, now=now))["facts"]["destinations"] or {})[
            "items"
        ] or []
        if subject == ROUTER_SUBJECT or destination not in {i["name"] for i in items}:
            raise ExceptionRefused("unknown_destination")
    else:
        destination = None
    record = {
        "id": uuid.uuid4().hex,
        "kind": kind,
        "subject": subject,
        "label": str(((alert.metadata or {}).get("subject") or {}).get("label") or ""),
        "signals": signals,
        "destination": destination,
        "until": (now + timedelta(days=days)).isoformat() if days else None,
        "created_at": now.isoformat(),
        "created_by": created_by,
    }
    identity = ("kind", "subject", "signals", "destination")
    async with _write_lock:
        kept = [
            r
            for r in await list_exceptions(now)
            if any(r.get(field) != record[field] for field in identity)
        ]
        if len(kept) >= MAX_EXCEPTIONS:
            raise ExceptionRefused("too_many")
        if not await db.set(EXCEPTIONS_KEY, [record, *kept]):
            raise OSError("alert exceptions not stored")
    return record


async def remove_exception(exception_id: str) -> bool:
    async with _write_lock:
        records = await list_exceptions()
        kept = [r for r in records if r.get("id") != exception_id]
        if len(kept) == len(records):
            return False
        if not await db.set(EXCEPTIONS_KEY, kept):
            raise OSError("alert exceptions not stored")
    return True


def trusted_destinations(
    records: list[dict[str, Any]], alert: AnomalyAlert
) -> set[str]:
    subject = subject_of(alert)
    return {
        str(r["destination"]).lower()
        for r in records
        if r.get("kind") == KIND_TRUST
        and r.get("subject") == subject
        and r.get("destination")
    }


def _muted(records: list[dict[str, Any]], alert: AnomalyAlert) -> bool:
    subject, signals = subject_of(alert), signals_of(alert)
    return bool(signals) and any(
        r.get("kind") == KIND_MUTE
        and r.get("subject") == subject
        and signals <= set(r.get("signals") or ())
        for r in records
    )


async def assign_level(alert: AnomalyAlert) -> None:
    from .alert_review import (
        VERDICT_EXPECTED,
        VERDICT_SUSPICIOUS,
        is_urgent,
        review_alert,
    )

    metadata = alert.metadata = dict(alert.metadata or {})
    metadata["level"] = LEVEL_ATTENTION
    metadata.pop("level_reason", None)
    if is_urgent(alert) or subject_of(alert) is None:
        return
    try:
        async with asyncio.timeout(_REVIEW_TIMEOUT_SECONDS):
            review = await review_alert(alert)
            if service := review["facts"].get("session_service"):
                metadata["destination_service"] = {
                    k: service[k] for k in ("name", "kind", "host")
                }
            if review["verdict"] == VERDICT_SUSPICIOUS:
                return
            reason = None
            if review["verdict"] == VERDICT_EXPECTED:
                codes = {r["code"] for r in review["reasons"]}
                reason = "trusted" if "trusted_destination" in codes else "expected"
            elif _muted(await list_exceptions(), alert):
                reason = "muted"
    except Exception as exc:  # noqa: BLE001
        _logger.warning("Alert %s not reviewed: %s", alert.id, exc)
        return
    if reason:
        metadata.update(level=LEVEL_INFO, level_reason=reason)


def is_informational(alert: AnomalyAlert) -> bool:
    return (alert.metadata or {}).get("level") == LEVEL_INFO
