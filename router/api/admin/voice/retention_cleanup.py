from datetime import UTC, date, datetime, timedelta
from typing import TypedDict

from ...core.database import get_db
from ...infrastructure.persistence.retention_manager import (
    DataCategory,
    retention_stats_key,
)
from .dispatcher import ExecutionResult
from .operations_status import _reply, _timestamp
from .status_sources import optional_read

_ACTION = "get_retention_cleanup"
_WINDOW_DAYS = 7


class RecordedRun(TypedDict):
    recorded_at: str
    deleted_count: int
    archived_count: int
    anonymized_count: int


def _recorded_run(
    value: object, category: DataCategory, day: date, checked_at: datetime
) -> RecordedRun | None:
    if not isinstance(value, dict) or value.get("category") != category.value:
        return None
    stamp = _timestamp(value.get("timestamp"))
    if stamp is None:
        return None
    recorded_at = datetime.fromisoformat(stamp)
    if recorded_at > checked_at or recorded_at.date() != day:
        return None
    deleted = value.get("deleted_count")
    archived = value.get("archived_count")
    anonymized = value.get("anonymized_count")
    if not (
        type(deleted) is int
        and type(archived) is int
        and type(anonymized) is int
        and min(deleted, archived, anonymized) >= 0
    ):
        return None
    return {
        "recorded_at": stamp,
        "deleted_count": deleted,
        "archived_count": archived,
        "anonymized_count": anonymized,
    }


async def _observe_cleanup(
    now: datetime,
) -> tuple[dict[str, RecordedRun], int] | None:
    days = [now.date() - timedelta(days=ago) for ago in range(_WINDOW_DAYS)]
    slots = [(day, category) for day in days for category in DataCategory]
    rows = await get_db().mget_primary(
        [retention_stats_key(category, day) for day, category in slots]
    )
    if len(rows) != len(slots):
        return None
    latest: dict[str, RecordedRun] = {}
    malformed = 0
    for (day, category), value in zip(slots, rows, strict=True):
        if value is None:
            continue
        row = _recorded_run(value, category, day, now)
        if row is None:
            malformed += 1
        else:
            latest.setdefault(category.value, row)
    return latest, malformed


async def retention_cleanup_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    now = datetime.now(UTC)
    observation = await optional_read(_observe_cleanup(now), timeout=1.5)
    if observation is None:
        message = (
            "The saved retention cleanup statistics could not be read from Redis."
            if en
            else "Brak odczytu zapisanych statystyk czyszczenia danych z Redisa."
        )
        return _reply(_ACTION, message, success=False, observation_status="unavailable")

    runs, malformed = observation
    newest = max(runs.values(), key=lambda row: row["recorded_at"], default=None)
    latest = newest["recorded_at"] if newest else None
    if newest is not None:
        deleted = newest["deleted_count"]
        archived = newest["archived_count"]
        anonymized = newest["anonymized_count"]
        message = (
            f"The most recent saved cleanup statistics are from {latest}. "
            f"They report {deleted} deleted, {archived} archived and {anonymized} anonymized. "
            f"The seven-day window contains records for {len(runs)} categories."
            if en
            else f"Ostatnie zapisane statystyki czyszczenia pochodzą z {latest}. "
            f"Zapis wskazuje {deleted} usuniętych, {archived} zarchiwizowanych i {anonymized} zanonimizowanych rekordów. "
            f"W siedmiodniowym oknie są zapisy dla {len(runs)} kategorii."
        )
    else:
        message = (
            "There are no usable cleanup records in the last seven UTC calendar days."
            if en
            else "Brak wiarygodnych zapisów czyszczenia z ostatnich siedmiu dni kalendarzowych UTC."
        )
    if malformed:
        message += (
            " Some stored records could not be interpreted."
            if en
            else " Część zapisów ma nieprawidłowy format."
        )
    return _reply(
        _ACTION,
        message,
        success=bool(runs) or not malformed,
        observation_status="partial" if malformed else "complete",
        checked_at=now.isoformat(),
        window_days=_WINDOW_DAYS,
        latest_recorded_at=latest,
        latest_by_category=runs,
        malformed_records=malformed,
    )
