from datetime import UTC, datetime

from ...core.database import db
from ...network.dns_filter.apply_observation import (
    POLICY_APPLY_KEY,
    POLICY_APPLY_TTL_SECONDS,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_OUTCOMES = {
    "reloaded": (
        "Zastosowano konfigurację filtra DNS i przeładowano Unbound.",
        "DNS filtering configuration was applied and Unbound was reloaded.",
    ),
    "unchanged": (
        "Zakończono przygotowanie reguł filtra DNS bez przeładowania Unbound.",
        "DNS filtering rules were processed without reloading Unbound.",
    ),
    "failed": (
        "Ostatnia zapisana próba zastosowania reguł filtra DNS zakończyła się błędem.",
        "The last recorded attempt to apply DNS filtering rules failed.",
    ),
}


async def _policy_apply_record() -> list:
    return await db.mget_primary([POLICY_APPLY_KEY])


def _observation(value: object) -> tuple[str, datetime, int, int] | None:
    if not isinstance(value, dict):
        return None
    state, timestamp, duration = (
        value.get("state"),
        value.get("completed_at"),
        value.get("duration_ms"),
    )
    if (
        not isinstance(state, str)
        or state not in _OUTCOMES
        or not isinstance(timestamp, str)
        or len(timestamp) > 40
        or type(duration) is not int
        or duration < 0
    ):
        return None
    try:
        stamp = datetime.fromisoformat(timestamp)
        age = (datetime.now(UTC) - stamp).total_seconds()
    except (TypeError, ValueError):
        return None
    if not 0 <= age < POLICY_APPLY_TTL_SECONDS:
        return None
    return state, stamp, duration, int(age)


async def dns_filter_apply_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    records = await optional_read(_policy_apply_record(), timeout=0.5)
    if records == [None]:
        message = (
            "There is no retained DNS filter apply result from the last 24 hours."
            if en
            else "Brak zapisanego wyniku zastosowania filtra DNS z ostatnich 24 godzin."
        )
        details: dict = {"state": "no_record"}
    elif records and len(records) == 1 and (observation := _observation(records[0])):
        state, stamp, duration, age = observation
        message = _OUTCOMES[state][en]
        message += f" Recorded {age} s ago." if en else f" Zapisano {age} s temu."
        details = {
            "state": state,
            "completed_at": stamp.astimezone(UTC).isoformat(),
            "duration_ms": duration,
            "age_seconds": age,
        }
    else:
        message = (
            "The DNS filter apply record is unavailable."
            if en
            else "Odczyt wyniku zastosowania filtra DNS jest niedostępny."
        )
        details = {"state": "unavailable"}
    return ExecutionResult(
        action="get_dns_filter_apply",
        success=details["state"] in _OUTCOMES,
        message=message,
        speech_text=message,
        details=details,
    )
