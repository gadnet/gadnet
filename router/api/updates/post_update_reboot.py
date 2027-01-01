from __future__ import annotations

import asyncio
import logging
import os
import stat
from datetime import UTC, datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)

_FLAG_DEFAULT = "/run/gadnet/update-reboot-required"
_FLAG_MAX_BYTES = 512
_ROLLED_BACK = ("rolled_back", "failed_unrecoverable")
_ENGINES = ("nftables", "iptables")
_GRACE_DEFAULT = 120
_GRACE_MAX = 3600
_announced: set[str] = set()
_pending: dict[str, str] | None = None


def pending_reboot() -> dict[str, str] | None:
    return dict(_pending) if _pending else None


def _grace_seconds() -> int:
    from api.core.config import _get_system_value

    try:
        value = int(
            _get_system_value("UPDATE_REBOOT_GRACE_SECONDS", _GRACE_DEFAULT, int)
        )
    except (TypeError, ValueError):
        value = _GRACE_DEFAULT
    return max(0, min(value, _GRACE_MAX))


async def _broadcast(phase: str) -> None:
    try:
        from api.updates.checker import broadcast_state_changed

        await broadcast_state_changed(phase, reboot=pending_reboot())
    except Exception as exc:  # noqa: BLE001
        logger.debug("update reboot broadcast skipped: %s", exc)


def _flag_path() -> str:
    from api.core.config import _get_system_value

    return str(_get_system_value("UPDATE_REBOOT_FLAG_PATH", _FLAG_DEFAULT))


def read_request(path: str, *, require_valid: bool = False) -> dict[str, str] | None:
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValueError("Update reboot request is not a regular file")
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise ValueError("Update reboot request is not a regular file")
            raw = fh.read(_FLAG_MAX_BYTES + 1)
        if len(raw) > _FLAG_MAX_BYTES:
            raise ValueError("Update reboot request is oversized")
        text = raw.decode("ascii")
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        if require_valid:
            raise
        return None
    request: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip():
            request[key.strip()] = value.strip()
    if require_valid and not request.get("reason"):
        raise ValueError("Update reboot request has no reason")
    return request


def _drop(path: str) -> None:
    try:
        os.unlink(path)
    except OSError as exc:
        logger.debug("update reboot request not removed: %s", exc)


async def _announce(event_key: str, title: str, body: str) -> None:
    try:
        from api.infrastructure.notifications.dispatch import notify_admin_alert

        await notify_admin_alert(
            "update_result", event_key=event_key, title=title, body=body
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("update reboot alert not sent: %s", exc)


def _configured_engine() -> str:
    from api.core.config import _get_system_value

    return str(_get_system_value("FIREWALL_BACKEND", "")).strip().lower()


def _write_engine(engine: str) -> bool:
    from api.core.config import _set_system_value

    if engine not in _ENGINES:
        return False
    if _configured_engine() == engine:
        return True
    try:
        _set_system_value("FIREWALL_BACKEND", engine)
    except Exception as exc:  # noqa: BLE001
        logger.error("update reboot: FIREWALL_BACKEND not written: %s", exc)
        return False
    logger.info("update reboot: FIREWALL_BACKEND=%s from the next boot", engine)
    return True


async def run_post_update_reboot() -> bool:
    global _pending
    from api.core.config import get_config
    from api.updates import state as update_state

    path = _flag_path()
    request = read_request(path)
    if request is None:
        _pending = None
        return False

    updates = get_config().updates
    current = update_state.load(updates.STAGING_DIR)
    if current.phase in _ROLLED_BACK:
        logger.info("update reboot request dropped: the update ended %s", current.phase)
        _drop(path)
        _pending = None
        return False
    if current.phase != "idle":
        return False

    reason = request.get("reason", "update")
    target = current.target_version or ""
    stamp = f"{target}|{reason}"
    if not updates.AUTO_REBOOT:
        if stamp not in _announced:
            _announced.add(stamp)
            await _announce(
                f"reboot_pending:{stamp}",
                "Restart needed to finish the update",
                f"GADNET {target} installed what it needs ({reason}); restart "
                "the router to finish. Automatic restarts are off.",
            )
        return False

    now = datetime.now(UTC)
    if _pending is None or _pending.get("stamp") != stamp:
        grace = _grace_seconds()
        _pending = {
            "stamp": stamp,
            "reboot_at": (now + timedelta(seconds=grace)).isoformat(),
            "reason": reason,
            "target": target,
        }
        minutes = max(1, round(grace / 60))
        await _announce(
            f"reboot:{stamp}",
            "Router restarting to finish the update",
            f"GADNET {target} restarts the router in about {minutes} min to "
            f"finish the update ({reason}). It is back about two minutes later.",
        )
        await _broadcast(current.phase)
        if grace > 0:
            return False
    try:
        due = datetime.fromisoformat(_pending["reboot_at"])
    except (KeyError, ValueError):
        due = now
    remaining = (due - now).total_seconds()
    if remaining > 0:
        if remaining > 65:
            return False
        await asyncio.sleep(remaining)

    if read_request(path) != request:
        return False
    latest = update_state.load(updates.STAGING_DIR)
    if latest.phase != "idle" or (latest.target_version or "") != target:
        return False

    engine = request.get("firewall_backend", "")
    previous_engine = _configured_engine()
    if engine and not _write_engine(engine):
        await _announce(
            f"reboot_failed:{target}|{reason}",
            "Update not finished",
            "The router could not record the new firewall engine; it keeps "
            "running and will retry with the next update.",
        )
        _drop(path)
        _pending = None
        return False

    _drop(path)
    from api.admin.routes import system_control

    logger.warning("update reboot: restarting the router (%s)", reason)
    system_control._set_power_phase("flushing", action="reboot")
    await system_control._delayed_action("reboot", "system:update")
    if system_control._power_state.get("phase") == "aborted":
        _pending = None
        if engine and previous_engine in _ENGINES:
            _write_engine(previous_engine)
        await _announce(
            f"reboot_aborted:{target}|{reason}",
            "Update not finished",
            "The router could not restart. "
            f"Reported reason: {system_control._power_state.get('reason') or 'unknown'}.",
        )
        return False
    return True


async def run_job(*_args: Any) -> None:
    try:
        await run_post_update_reboot()
    except Exception as exc:  # noqa: BLE001
        logger.error("post-update reboot check failed: %s", exc)
