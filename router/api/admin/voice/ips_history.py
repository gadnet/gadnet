import asyncio
import time
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ...auth.models import WeeklySchedule
from ...core.database import get_db
from ...infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY
from ..routes._audit_query import read_scored_index
from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

_RECORD_LIMIT = 16_384
_BATCH_SIZE = 64
_CLASSIFY_BUDGET_SECONDS = 1.7
_AUDIT_READ_TIMEOUT_SECONDS = 2.5
_CACHE_TTL_SECONDS = 15
_APPLIED = "threat_enforcement_applied"
_DRY_RUN = "threat_enforcement_dryrun"
_PERIOD_LABELS = {
    "last_24h": ("Ostatnie 24 godziny", "Last 24 hours"),
    "today": ("Dzisiaj", "Today"),
    "last_7_days": ("Ostatnie 7 dni", "Last 7 days"),
}


@dataclass(frozen=True, slots=True)
class _AuditOutcome:
    kind: str
    timestamp: datetime | None = None

    def within(self, start: datetime, end: datetime) -> str:
        if self.timestamp is None:
            return self.kind
        if self.timestamp > end:
            return "unreadable"
        return "other" if self.timestamp < start else self.kind


@dataclass(frozen=True, slots=True)
class _AuditTotals:
    counts: Counter[str]
    scanned: int
    limited: bool
    latest_drop_at: datetime | None


_cached_outcomes: dict[str, tuple[float, _AuditOutcome]] = {}
_cached_outcomes_until = 0.0
_outcome_lock = asyncio.Lock()


def _recorded_outcome(key: str, record: object) -> _AuditOutcome:
    if not isinstance(record, dict) or (
        not isinstance(record.get("event_id"), str)
        or key != f"security_event:{record['event_id']}"
        or not isinstance(record.get("event_type"), str)
    ):
        return _AuditOutcome("unreadable")
    event = record["event_type"]
    if event not in {_APPLIED, _DRY_RUN}:
        return _AuditOutcome("other")
    from ...detection.enforcement_gate import IPS_ENFORCER_ACTOR

    stamp = record.get("timestamp")
    if record.get("username") != IPS_ENFORCER_ACTOR or not isinstance(stamp, str):
        return _AuditOutcome("unreadable")
    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError:
        return _AuditOutcome("unreadable")
    if moment.utcoffset() is None:
        return _AuditOutcome("unreadable")
    if event == _DRY_RUN:
        return _AuditOutcome("dry_run", moment)
    details = record.get("details")
    actions = details.get("actions") if isinstance(details, dict) else None
    result = actions.get("drop_rule") if isinstance(actions, dict) else None
    if not isinstance(result, str) or not result:
        return _AuditOutcome("unreadable")
    from ...network.firewall import FirewallManager

    kind = "applied" if FirewallManager.rule_result_ok(result) else "not_installed"
    return _AuditOutcome(kind, moment)


async def _classify_batch(
    batch: list[tuple[str, float]],
) -> list[_AuditOutcome]:
    missing = [
        key
        for key, score in batch
        if key not in _cached_outcomes or _cached_outcomes[key][0] != score
    ]
    payloads = (
        dict(zip(missing, await get_db().mget_primary(missing), strict=True))
        if missing
        else {}
    )
    outcomes = []
    for key, score in batch:
        if key in payloads:
            outcome = _recorded_outcome(key, payloads[key])
            if outcome.kind != "unreadable" and len(_cached_outcomes) < _RECORD_LIMIT:
                _cached_outcomes[key] = (score, outcome)
        else:
            outcome = _cached_outcomes[key][1]
        outcomes.append(outcome)
    return outcomes


async def _read_counts(start: datetime, end: datetime) -> _AuditTotals:
    global _cached_outcomes_until

    records = await read_scored_index(
        AUDIT_INDEX_SECURITY,
        start.timestamp() * 10**9,
        end.timestamp() * 10**9,
        offset=0,
        count=_RECORD_LIMIT + 1,
        primary_only=True,
    )
    limited = len(records) > _RECORD_LIMIT
    records = records[:_RECORD_LIMIT]
    counts: Counter[str] = Counter()
    scanned = 0
    latest_drop_at = None
    async with _outcome_lock:
        now = time.monotonic()
        if now >= _cached_outcomes_until:
            _cached_outcomes.clear()
            _cached_outcomes_until = now + _CACHE_TTL_SECONDS
        try:
            async with asyncio.timeout(_CLASSIFY_BUDGET_SECONDS):
                for offset in range(0, len(records), _BATCH_SIZE):
                    batch = records[offset : offset + _BATCH_SIZE]
                    outcomes = await _classify_batch(batch)
                    for outcome in outcomes:
                        kind = outcome.within(start, end)
                        counts[kind] += 1
                        if (
                            kind == "applied"
                            and (stamp := outcome.timestamp) is not None
                        ):
                            if latest_drop_at is None or stamp > latest_drop_at:
                                latest_drop_at = stamp
                    scanned += len(outcomes)
        except TimeoutError:
            if not scanned:
                raise
            limited = True
    return _AuditTotals(counts, scanned, limited, latest_drop_at)


async def ips_drop_history_snapshot(
    language: str, *, period: str = "last_24h"
) -> ExecutionResult:
    operation = "get_ips_drop_history"
    en = language == "en"
    if period not in _PERIOD_LABELS:
        message = (
            "Specify today, the last 24 hours or the last 7 days."
            if en
            else "Wskaż dzisiaj, ostatnie 24 godziny albo ostatnie 7 dni."
        )
        return _reply(operation, message, success=False)
    end = datetime.now(UTC)
    start = end - timedelta(days=7 if period == "last_7_days" else 1)
    if period == "today":
        try:
            local = end.astimezone(ZoneInfo(WeeklySchedule().timezone))
        except (ValueError, ZoneInfoNotFoundError):
            message = (
                "The router's timezone is unavailable."
                if en
                else "Brak odczytu strefy czasowej routera."
            )
            return _reply(operation, message, success=False)
        start = local.replace(hour=0, minute=0, second=0, microsecond=0)
    sample = await optional_read(
        _read_counts(start, end), timeout=_AUDIT_READ_TIMEOUT_SECONDS
    )
    if sample is None:
        message = (
            "The IPS audit history is unavailable."
            if en
            else "Historia działań IPS w audycie jest niedostępna."
        )
        return _reply(operation, message, success=False)

    counts = sample.counts
    partial = sample.limited or bool(counts["unreadable"])
    applied, not_installed, dry_run = (
        counts["applied"],
        counts["not_installed"],
        counts["dry_run"],
    )
    window = _PERIOD_LABELS[period][en]
    if en:
        message = (
            f"{window} — audit records of IPS device DROP rules added — {applied}. "
            f"Attempts without a DROP rule added — {not_installed}. Simulated decisions — {dry_run}."
        )
        if partial:
            message += (
                " The audit read was partial. Counts cover only the checked records."
            )
    else:
        message = (
            f"{window} — zapisane w audycie dodania reguł DROP dla urządzeń przez IPS — {applied}. "
            f"Próby bez dodania reguły — {not_installed}. Decyzje w symulacji — {dry_run}."
        )
        if partial:
            message += (
                " Odczyt audytu był częściowy. Liczby obejmują tylko sprawdzone wpisy."
            )
    latest = sample.latest_drop_at
    stamp = (
        latest.astimezone(UTC).isoformat(timespec="seconds")
        if latest is not None
        else None
    )
    if stamp is not None:
        message += (
            f" Latest recorded device DROP found — {stamp}."
            if en
            else f" Najnowsza znaleziona blokada urządzenia — {stamp}."
        )
    return _reply(
        operation,
        message,
        period=period,
        from_time=start.isoformat(),
        through=end.isoformat(),
        recorded_drop_rules=applied,
        drop_rules_not_installed=not_installed,
        simulated_decisions=dry_run,
        audit_rows_scanned=sample.scanned,
        observation_complete=not partial,
        latest_recorded_drop_at=stamp,
    )
