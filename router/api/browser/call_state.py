from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

CALL_PREFIX = "browser:call:"
PULSE_PREFIX = "browser:call_pulse:"
IN_CALL_STATES = frozenset({"ringing", "active"})
STATES = frozenset({"idle", "ringing", "active", "ended", "off"})
KINDS = frozenset({"cellular", "voip", "unknown"})
_PULSE_RETENTION_SECONDS = 14 * 24 * 3600
REFRESH_SECONDS = 60


def _int_setting(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(str(_get_system_value(name, str(default))))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, value))


def enabled() -> bool:
    return str(
        _get_system_value("BROWSER_CALL_PROTECTION_ENABLED", "true")
    ).lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def state_ttl_seconds() -> int:
    return _int_setting(
        "BROWSER_CALL_STATE_TTL_SECONDS", 150, 2 * REFRESH_SECONDS + 10, 3600
    )


def tail_seconds() -> int:
    return _int_setting("FRAUD_CALL_TAIL_SECONDS", 600, 0, 7200)


def lookback_seconds() -> int:
    return _int_setting("FRAUD_CALL_LOOKBACK_SECONDS", 300, 0, 3600)


def alert_cooldown_seconds() -> int:
    return _int_setting("FRAUD_CALL_ALERT_COOLDOWN_SECONDS", 300, 30, 86400)


def pulse_seconds() -> int:
    return _int_setting("BROWSER_CALL_PULSE_SECONDS", 600, 60, 86400)


def pulse_status_window_seconds() -> int:
    return 2 * pulse_seconds() + REFRESH_SECONDS


def _now() -> datetime:
    return datetime.now(UTC)


def _parse_time(value: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return at if at.tzinfo else at.replace(tzinfo=UTC)


@dataclass(frozen=True)
class CallReport:
    state: str
    kind: str
    unknown_caller: bool | None
    seq: int
    platform: str
    capabilities: tuple[str, ...]


def parse_report(payload: Any) -> CallReport | None:
    if not isinstance(payload, dict):
        return None
    state = payload.get("state")
    if state not in STATES:
        return None
    kind = payload.get("kind", "unknown")
    if kind not in KINDS:
        kind = "unknown"
    unknown_caller = payload.get("unknown_caller")
    if not isinstance(unknown_caller, bool):
        unknown_caller = None
    seq = payload.get("seq", 0)
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        return None
    platform = payload.get("platform", "android")
    if platform not in ("android", "windows"):
        platform = "android"
    raw_caps = payload.get("capabilities")
    caps: tuple[str, ...] = ()
    if isinstance(raw_caps, list):
        caps = tuple(
            sorted(
                {c for c in raw_caps if isinstance(c, str) and c in _KNOWN_CAPABILITIES}
            )
        )
    return CallReport(state, kind, unknown_caller, seq, platform, caps)


_KNOWN_CAPABILITIES = frozenset(
    {"audio_mode", "audio_mode_listener", "voice_playback", "telephony", "screening"}
)


def in_call(record: Any, now: datetime | None = None) -> bool:
    if not isinstance(record, dict) or record.get("state") not in IN_CALL_STATES:
        return False
    at = _parse_time(record.get("updated_at"))
    if at is None:
        return False
    return ((now or _now()) - at).total_seconds() <= state_ttl_seconds()


def in_tail(record: Any, now: datetime | None = None) -> bool:
    if not isinstance(record, dict) or record.get("state") != "ended":
        return False
    at = _parse_time(record.get("ended_at"))
    if at is None:
        return False
    return ((now or _now()) - at).total_seconds() <= tail_seconds()


def counts(record: Any, now: datetime | None = None) -> bool:
    return in_call(record, now) or in_tail(record, now)


@dataclass(frozen=True)
class Outcome:
    changed: bool
    started: bool


async def record(
    username: str, session_id: str, report: CallReport, now: datetime | None = None
) -> Outcome:
    now = now or _now()
    stamp = now.isoformat()
    key = f"{CALL_PREFIX}{username}"
    pulse_key = f"{PULSE_PREFIX}{session_id}"
    raw = await db.get(key)
    previous: dict[str, Any] = raw if isinstance(raw, dict) else {}
    was = counts(previous, now)
    was_calling = in_call(previous, now)

    if report.state == "off":
        await db.delete(pulse_key)
        if previous and previous.get("session_id") == session_id:
            await db.delete(key)
            return Outcome(changed=was, started=False)
        return Outcome(changed=False, started=False)

    await db.set(
        pulse_key,
        {
            "username": username,
            "at": stamp,
            "platform": report.platform,
            "capabilities": list(report.capabilities),
        },
        expire=_PULSE_RETENTION_SECONDS,
    )

    same_phone = bool(previous) and previous.get("session_id") == session_id
    if same_phone and report.seq and report.seq < int(previous.get("seq") or 0):
        return Outcome(changed=False, started=False)

    if report.state in IN_CALL_STATES:
        since = previous.get("since") if was_calling else stamp
        await db.set(
            key,
            {
                "state": report.state,
                "kind": report.kind,
                "unknown_caller": report.unknown_caller,
                "session_id": session_id,
                "since": since,
                "updated_at": stamp,
                "seq": report.seq,
            },
            expire=state_ttl_seconds(),
        )
        changed = not was_calling or previous.get("state") != report.state
        return Outcome(changed=changed, started=not was_calling)

    if was_calling and same_phone:
        tail = tail_seconds()
        if tail:
            await db.set(
                key,
                {
                    **previous,
                    "state": "ended",
                    "ended_at": stamp,
                    "updated_at": stamp,
                    "seq": report.seq,
                },
                expire=tail,
            )
        else:
            await db.delete(key)
        return Outcome(changed=not tail, started=False)
    return Outcome(changed=False, started=False)


async def ingest(username: str, session_id: str, report: CallReport) -> Outcome:
    outcome = await record(username, session_id, report)
    if outcome.changed:
        from .events import notify_browser_policy_dirty

        notify_browser_policy_dirty([username], reason="call_state")
    if outcome.started:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="fraud_call_started",
            username=username,
            severity="info",
            details={"kind": report.kind, "session_id": session_id},
        )
        try:
            from ..detection.fraud_analyzer import fraud_analyzer

            await fraud_analyzer.on_call_started(username)
        except Exception as exc:  # noqa: BLE001
            _logger.warning("call-start check for %s failed: %s", username, exc)
    return outcome


def answer() -> dict[str, Any]:
    return {
        "success": True,
        "pulse_seconds": pulse_seconds(),
        "refresh_seconds": REFRESH_SECONDS,
        "state_ttl_seconds": state_ttl_seconds(),
    }


async def call_for(username: str, now: datetime | None = None) -> dict | None:
    try:
        rec = await db.get(f"{CALL_PREFIX}{username}")
    except Exception as exc:  # noqa: BLE001
        _logger.debug("call state of %s unreadable: %s", username, exc)
        return None
    return rec if counts(rec, now) else None


async def people_in_call(now: datetime | None = None) -> dict[str, dict]:
    now = now or _now()
    out: dict[str, dict] = {}
    try:
        keys = await db.keys(f"{CALL_PREFIX}*")
    except Exception as exc:  # noqa: BLE001
        _logger.debug("call state scan failed: %s", exc)
        return out
    for key in keys or []:
        rec = await db.get(key)
        if counts(rec, now):
            out[str(key)[len(CALL_PREFIX) :]] = rec
    return out


async def protection_status(
    username: str, now: datetime | None = None
) -> list[dict[str, Any]]:
    now = now or _now()
    rows: list[dict[str, Any]] = []
    try:
        keys = await db.keys(f"{PULSE_PREFIX}*")
    except Exception as exc:  # noqa: BLE001
        _logger.debug("call pulse scan failed: %s", exc)
        return rows
    limit = pulse_status_window_seconds()
    for key in keys or []:
        pulse = await db.get(key)
        if not isinstance(pulse, dict) or pulse.get("username") != username:
            continue
        age = _pulse_age(pulse, username, now)
        rows.append(
            {
                "session_id": str(key)[len(PULSE_PREFIX) :],
                "status": "active" if age is not None and age <= limit else "stale",
                "last_report_seconds": int(age) if age is not None else None,
                "capabilities": list(pulse.get("capabilities") or []),
            }
        )
    return sorted(rows, key=lambda r: r["session_id"])


def _pulse_age(pulse: object, username: str, now: datetime) -> float | None:
    if not isinstance(pulse, dict) or pulse.get("username") != username:
        return None
    at = _parse_time(pulse.get("at"))
    if at is None or at > now:
        return None
    return (now - at).total_seconds()


async def indexed_protection_summary(
    username: str, user_uuid: str, *, now: datetime | None = None
) -> dict[str, int]:
    from .store import indexed_browser_session_batches

    reference = now or _now()
    limit = pulse_status_window_seconds()
    summary = {"paired_browsers": 0, "recent": 0, "stale": 0, "unconfirmed": 0}
    latest: float | None = None
    async for sessions in indexed_browser_session_batches(username, user_uuid):
        pulses = await db.mget_primary(
            [PULSE_PREFIX + session["session_id"] for session, _seen in sessions]
        )
        if len(pulses) != len(sessions):
            raise ValueError("Incomplete call protection pulse batch")
        for pulse in pulses:
            summary["paired_browsers"] += 1
            age = _pulse_age(pulse, username, reference)
            if age is None:
                summary["unconfirmed"] += 1
            else:
                summary["recent" if age <= limit else "stale"] += 1
                latest = age if latest is None else min(latest, age)
    if latest is not None:
        summary["latest_report_age_seconds"] = int(latest)
    return summary


async def forget_person(username: str) -> None:
    await db.delete(f"{CALL_PREFIX}{username}")
    try:
        keys = await db.keys(f"{PULSE_PREFIX}*")
    except Exception:  # noqa: BLE001
        return
    for key in keys or []:
        pulse = await db.get(key)
        if isinstance(pulse, dict) and pulse.get("username") == username:
            await db.delete(key)


def snapshot_block(record_counts: bool) -> dict[str, Any]:
    return {
        "call_protection": enabled(),
        "pulse_seconds": pulse_seconds(),
        "refresh_seconds": REFRESH_SECONDS,
        "tail_seconds": tail_seconds(),
        "call_active": bool(record_counts),
    }
