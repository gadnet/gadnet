import asyncio
import re
import time
from datetime import UTC, datetime
from typing import Any

from ...infrastructure.logging.audit_logger import (
    AUDIT_INDEX_LOOP_GUARD,
    AUDIT_INDEX_SECURITY,
)
from .dispatcher import ExecutionResult
from .operations_status import _indexed_audit_records
from .status_sources import optional_read

_INTERFACE = re.compile(r"[a-zA-Z0-9_.:-]{1,15}")
_WINDOW_HOURS = 168
_EVENT_LIMIT = 3
_INDEX_LIMIT = 64
_FALLBACK_LIMIT = 192
_LABELS = {
    "network_loop_detected": ("Zapisano wykrycie pętli", "Loop detection recorded"),
    "network_loop_blocked": ("Zapisano blokadę portu", "Port block recorded"),
    "network_loop_block_failed": (
        "Nie udało się zablokować portu",
        "Port block failed",
    ),
    "network_loop_released": ("Zapisano zwolnienie blokady", "Block release recorded"),
}
_REASONS = {
    "hold expired": ("upłynął czas blokady", "hold expired"),
    "guard switched off": ("wyłączono ochronę", "guard switched off"),
    "guard stopped": ("zatrzymano ochronę", "guard stopped"),
}


def _interface(value: Any) -> str | None:
    return value if isinstance(value, str) and _INTERFACE.fullmatch(value) else None


def _project(record: dict, score: float, target: str | None) -> dict | None:
    details = record.get("details")
    if not isinstance(details, dict) or not (
        bridge := _interface(details.get("bridge"))
    ):
        return None
    if target is not None and bridge != target:
        return None
    event_type = record["event_type"]
    event: dict[str, Any] = {
        "event_type": event_type,
        "bridge": bridge,
        "timestamp": datetime.fromtimestamp(score / 10**9, UTC).isoformat(
            timespec="seconds"
        ),
    }
    if port := _interface(details.get("port")):
        event["port"] = port
    if isinstance(ports := details.get("ports"), list):
        event["ports"] = list(
            dict.fromkeys(name for item in ports[:16] if (name := _interface(item)))
        )
    if event_type == "network_loop_released":
        if type(ok := details.get("ok")) is bool:
            event["release_succeeded"] = ok
        if isinstance(reason := details.get("reason"), str) and reason in _REASONS:
            event["release_reason"] = reason
    elif event_type == "network_loop_blocked":
        if type(hold := details.get("hold_seconds")) is int and 0 < hold <= 86400:
            event["hold_seconds"] = hold
    return event


def _message(event: dict, en: bool) -> str:
    label = _LABELS[event["event_type"]][en]
    if event.get("release_succeeded") is False:
        label = "Block release failed" if en else "Nie udało się zwolnić blokady"
    stamp = event["timestamp"].removesuffix("+00:00").replace("T", " ")
    parts = [f"{label} ({stamp} UTC)", event["bridge"]]
    if port := event.get("port"):
        parts.append(f"port {port}")
    if ports := event.get("ports"):
        parts.append(
            ("involved ports" if en else "porty związane ze zdarzeniem")
            + " "
            + ", ".join(ports)
        )
    if hold := event.get("hold_seconds"):
        parts.append(
            f"planned hold {hold} s" if en else f"planowany czas blokady {hold} s"
        )
    if reason := event.get("release_reason"):
        parts.append(_REASONS[reason][en])
    return " · ".join(parts) + "."


async def loop_guard_history_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    en = language == "en"
    now = time.time_ns()
    reads = await asyncio.gather(
        *(
            optional_read(
                _indexed_audit_records(
                    index, limit, now_ns=now, window_hours=_WINDOW_HOURS
                ),
                timeout=0.8,
            )
            for index, limit in (
                (AUDIT_INDEX_LOOP_GUARD, _INDEX_LIMIT),
                (AUDIT_INDEX_SECURITY, _FALLBACK_LIMIT),
            )
        )
    )
    operation = "get_loop_guard_history"
    if all(read is None for read in reads):
        message = (
            "Loop guard history is unavailable."
            if en
            else "Historia ochrony przed pętlami jest niedostępna."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    records: dict[str, tuple[float, dict]] = {}
    limited = False
    for read in reads:
        if read is None:
            limited = True
            continue
        complete, rows = read
        limited |= not complete
        for key, score, payload in rows:
            if (
                not isinstance(payload, dict)
                or not isinstance(payload.get("event_id"), str)
                or key != f"security_event:{payload['event_id']}"
            ):
                limited = True
                continue
            event_type = payload.get("event_type")
            if isinstance(event_type, str) and event_type in _LABELS:
                records.setdefault(key, (score, payload))
    events = []
    for _, (score, payload) in sorted(
        records.items(), key=lambda item: (item[1][0], item[0]), reverse=True
    ):
        if event := _project(payload, score, target):
            events.append(event)
            if len(events) == _EVENT_LIMIT:
                break
    lines = [_message(event, en) for event in events]
    if not lines:
        lines.append(
            "No matching loop guard event was found in the records checked for the last seven days."
            if en
            else "W odczytanych zapisach z ostatnich siedmiu dni brak pasujących zdarzeń ochrony przed pętlami."
        )
    if limited:
        lines.append(
            "The audit read was partial." if en else "Odczyt dziennika był częściowy."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            "window_hours": _WINDOW_HOURS,
            "bridge": target,
            "events": events,
            "scan_limited": limited,
        },
    )
