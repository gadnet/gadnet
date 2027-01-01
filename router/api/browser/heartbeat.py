from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_SESSION_PATTERN = "browser:session:*"
_SEEN_PREFIX = "browser:session_seen:"
_ALERT_PREFIX = "browser:silent_alert:"
_ALERT_REPEAT_SECONDS = 6 * 3600
_LIVE_STATES = {"REACHABLE", "DELAY", "PROBE"}


def grace_minutes() -> int:
    try:
        value = int(str(_get_system_value("GUARDIAN_HEARTBEAT_GRACE_MIN", "30")))
    except (TypeError, ValueError):
        return 30
    return max(5, min(1440, value))


def _age_minutes(seen: dict[str, Any], now: datetime) -> float | None:
    try:
        at = datetime.fromisoformat(str(seen.get("at")))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return (now - at).total_seconds() / 60.0


async def address_is_live(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        from ..infrastructure.system.subprocess_manager import (
            run_command_with_timeout,
        )

        rc, out, _err = await run_command_with_timeout(
            ["ip", "neigh", "show", ip], timeout=5.0
        )
    except Exception:  # noqa: BLE001
        return False
    if rc != 0:
        return False
    for line in out.decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if parts and parts[0] == ip and parts[-1] in _LIVE_STATES:
            return True
    return False


async def _monitored(username: str) -> bool:
    row = await db.get_user_by_username(username)
    if not row or not row.get("is_active", True):
        return False
    return bool(row.get("policy_roles"))


async def check_silent_browsers(now: datetime | None = None) -> list[str]:
    now = now or datetime.now(UTC)
    grace = grace_minutes()
    alerted: list[str] = []
    try:
        keys = await db.keys(_SESSION_PATTERN)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("silent-browser check: session scan failed: %s", exc)
        return alerted
    for key in keys or []:
        try:
            record = await db.get(key)
            if not isinstance(record, dict) or record.get("revoked"):
                continue
            session_id = str(record.get("session_id") or "")
            username = str(record.get("username") or "")
            seen = await db.get(f"{_SEEN_PREFIX}{session_id}")
            if not session_id or not username or not isinstance(seen, dict):
                continue
            age = _age_minutes(seen, now)
            if age is None or age < grace:
                continue
            if not await _monitored(username):
                continue
            if not await address_is_live(seen.get("ip")):
                continue
            if not await db.set_nx(
                f"{_ALERT_PREFIX}{session_id}", "1", expire=_ALERT_REPEAT_SECONDS
            ):
                continue
            await _notify(record, int(age))
            alerted.append(session_id)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("silent-browser check of %s failed: %s", key, exc)
    return alerted


_CALL_ALERT_PREFIX = "browser:call_silent_alert:"


async def check_silent_call_protection(now: datetime | None = None) -> list[str]:
    from . import call_state

    now = now or datetime.now(UTC)
    alerted: list[str] = []
    if not call_state.enabled():
        return alerted
    limit_minutes = (2 * call_state.pulse_seconds() + call_state.REFRESH_SECONDS) / 60
    try:
        keys = await db.keys(f"{call_state.PULSE_PREFIX}*")
    except Exception as exc:  # noqa: BLE001
        _logger.debug("call-protection check: pulse scan failed: %s", exc)
        return alerted
    for key in keys or []:
        try:
            pulse = await db.get(key)
            session_id = str(key)[len(call_state.PULSE_PREFIX) :]
            if not isinstance(pulse, dict) or not session_id:
                continue
            username = str(pulse.get("username") or "")
            age = _age_minutes(pulse, now)
            if not username or age is None or age < limit_minutes:
                continue
            session = await db.get(f"browser:session:{session_id}")
            if not isinstance(session, dict) or session.get("revoked"):
                continue
            if not await _monitored(username):
                continue
            seen = await db.get(f"{_SEEN_PREFIX}{session_id}")
            if not isinstance(seen, dict) or not await address_is_live(seen.get("ip")):
                continue
            if not await db.set_nx(
                f"{_CALL_ALERT_PREFIX}{session_id}", "1", expire=_ALERT_REPEAT_SECONDS
            ):
                continue
            await _notify_call_protection(session, username, int(age))
            alerted.append(session_id)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("call-protection check of %s failed: %s", key, exc)
    return alerted


async def _notify_call_protection(
    session: dict[str, Any], username: str, minutes: int
) -> None:
    label = str(session.get("device_label") or "GADNET Browser")
    try:
        from ..infrastructure.notifications.dispatch import notify_admins

        await notify_admins(
            db,
            notification_type="call_protection_silent",
            title="Call protection stopped",
            body=(
                f"Call protection on {label} of {username} has not reported for "
                f"{minutes} min while the phone is on the home network. Calls "
                "on it are not seen until the app runs again."
            ),
            url="/admin/users",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("call-protection push for %s failed: %s", username, exc)
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="call_protection_silent",
            username=username,
            details={
                "session_id": session.get("session_id"),
                "device_label": label,
                "minutes": minutes,
            },
            severity="medium",
        )
    except Exception:  # noqa: BLE001
        _logger.debug("call-protection audit emit failed", exc_info=True)


async def _notify(record: dict[str, Any], minutes: int) -> None:
    username = str(record.get("username"))
    label = str(record.get("device_label") or "GADNET Browser")
    try:
        from ..infrastructure.notifications.dispatch import notify_admins

        await notify_admins(
            db,
            notification_type="browser_silent",
            title="GADNET Browser silent",
            body=(
                f"{label} of {username} has not checked in for {minutes} min "
                "while the device is on the home network."
            ),
            url="/admin/users",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("silent-browser push for %s failed: %s", username, exc)
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="browser_silent",
            username=username,
            details={
                "session_id": record.get("session_id"),
                "device_label": label,
                "minutes": minutes,
            },
            severity="medium",
        )
    except Exception:  # noqa: BLE001
        _logger.debug("silent-browser audit emit failed", exc_info=True)
    _logger.info("GADNET Browser of %s silent for %d min at home", username, minutes)
