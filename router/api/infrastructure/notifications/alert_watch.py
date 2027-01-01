from __future__ import annotations

import logging
import os
import time
from typing import Any

from .dispatch import notify_admin_alert

logger = logging.getLogger(__name__)

_SEEN_PREFIX = "alert_watch:seen:"
_NO_EVENT = "none"
_FAILOPEN_MARKER_DEFAULT = "/var/run/gadnet/dns-front-failopen"

_APP_OUTCOMES: dict[str, tuple[str, str]] = {
    "committed": ("Update installed", "GADNET {target} is installed and running."),
    "idle": ("Update installed", "GADNET {target} is installed and running."),
    "rolled_back": (
        "Update rolled back",
        "GADNET {target} did not start correctly; the router went back to "
        "{previous}. {error}",
    ),
    "failed_unrecoverable": (
        "Update failed",
        "Installing GADNET {target} failed and could not be undone "
        "automatically. {error}",
    ),
}
_APK_OUTCOMES: dict[str, str] = {
    "rolled_back": "System package updates failed and were rolled back.",
    "rollback_failed": "System package updates failed and could not be rolled back.",
    "upgrade_failed": "System package updates failed.",
}


async def _is_new(
    db: Any, name: str, value: str, *, announce_first: bool = False
) -> bool:
    previous = await db.get(f"{_SEEN_PREFIX}{name}")
    if previous is None:
        if not announce_first:
            await _remember(db, name, value)
        return announce_first
    return str(previous) != value


async def _remember(db: Any, name: str, value: str) -> None:
    await db.set(f"{_SEEN_PREFIX}{name}", value)


async def _record_no_event_yet(db: Any, name: str) -> None:
    if await db.get(f"{_SEEN_PREFIX}{name}") is None:
        await _remember(db, name, _NO_EVENT)


async def _watch_update_outcome(db: Any) -> None:
    from api.core.config import get_config
    from api.updates import state as update_state

    current = update_state.load(get_config().updates.STAGING_DIR)

    if current.last_apply_at:
        phase = current.phase
        outcome = _APP_OUTCOMES.get(phase)
        kind = "installed" if phase in ("committed", "idle") else phase
        stamp = f"{current.last_apply_at}|{kind}"
        if outcome and await _is_new(db, "update_app", stamp):
            title, template = outcome
            body = template.format(
                target=current.target_version or "the new release",
                previous=current.previous_version or "the previous release",
                error=current.last_error or "",
            ).strip()
            await notify_admin_alert(
                "update_result",
                event_key=stamp,
                title=title,
                body=body,
                severity="medium" if kind == "installed" else "high",
                cooldown_seconds=0,
                url="/admin/settings",
                db=db,
            )
            await _remember(db, "update_app", stamp)
    else:
        await _record_no_event_yet(db, "update_app")

    result = current.apk_last_result
    if current.apk_last_run_at and result:
        stamp = f"{current.apk_last_run_at}|{result}"
        message = _APK_OUTCOMES.get(result)
        if await _is_new(db, "update_apk", stamp):
            if message:
                detail = f" {current.apk_last_error}" if current.apk_last_error else ""
                await notify_admin_alert(
                    "update_result",
                    event_key=stamp,
                    title="System package update problem",
                    body=(message + detail)[:600],
                    severity="high",
                    cooldown_seconds=0,
                    url="/admin/settings",
                    db=db,
                )
            await _remember(db, "update_apk", stamp)
    else:
        await _record_no_event_yet(db, "update_apk")


def dns_filter_failed_open() -> bool:
    from api.core.config import _get_system_value

    marker = _get_system_value("DNS_FRONT_FAILOPEN_MARKER", _FAILOPEN_MARKER_DEFAULT)
    return os.path.exists(str(marker))


async def _watch_dns_failopen(db: Any) -> None:
    failed_open = dns_filter_failed_open()
    state = "open" if failed_open else "closed"
    if not await _is_new(db, "dns_failopen", state, announce_first=failed_open):
        return
    if failed_open:
        title = "DNS filtering suspended"
        body = (
            "The DNS policy resolver stopped answering. Devices still resolve "
            "names, but no block list, category or person rule applies until "
            "it recovers."
        )
        severity = "high"
    else:
        title = "DNS filtering restored"
        body = "The DNS policy resolver answers again; every DNS rule applies."
        severity = "medium"
    await notify_admin_alert(
        "dns_failopen",
        event_key=state,
        title=title,
        body=body,
        severity=severity,
        cooldown_seconds=0,
        url="/admin/dns-filter",
        db=db,
    )
    await _remember(db, "dns_failopen", state)


_GUARD_STATE_DEFAULT = "/run/gadnet/service-guard.json"
_GUARD_REBOOT_LOG_DEFAULT = "/var/lib/gadnet/service-guard-reboots"
_BACKUP_STATUS_DIR_DEFAULT = "/var/lib/gadnet/backup-status"
_DOWN_ACTIONS = ("gave_up", "restart_failed")


def _read_json(path: str) -> dict[str, Any] | None:
    import json

    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


async def _watch_service_guard(db: Any) -> None:
    from api.core.config import _get_system_value

    state = _read_json(
        str(_get_system_value("SERVICE_GUARD_STATE_PATH", _GUARD_STATE_DEFAULT))
    )
    services = (state or {}).get("services") or {}
    for name, info in services.items():
        if not isinstance(info, dict):
            continue
        down = info.get("action") in _DOWN_ACTIONS
        level = "down" if down else "up"
        restart = str(info.get("last_restart") or 0)
        level_changed = await _is_new(
            db, f"guard_down:{name}", level, announce_first=down
        )
        restarted = await _is_new(db, f"guard_restart:{name}", restart)
        if level_changed:
            await notify_admin_alert(
                "service_health",
                event_key=f"{name}:{level}",
                title=(
                    f"Router service {name} is down"
                    if down
                    else f"Router service {name} recovered"
                ),
                body=(
                    f"{name} stopped and the service guard could not bring it "
                    "back within its restart limit."
                    if down
                    else f"{name} is running again."
                ),
                severity="high" if down else "medium",
                cooldown_seconds=0,
                url="/admin/settings",
                db=db,
            )
        elif restarted and info.get("action") == "restarted":
            await notify_admin_alert(
                "service_health",
                event_key=f"{name}:restart:{info.get('last_restart')}",
                title=f"Router service {name} restarted",
                body=(
                    f"{name} was {info.get('state', 'not running')}; the service "
                    f"guard restarted it ({info.get('restarts_last_hour', 1)} "
                    "time(s) in the last hour)."
                ),
                severity="medium",
                cooldown_seconds=0,
                url="/admin/settings",
                db=db,
            )
        if level_changed:
            await _remember(db, f"guard_down:{name}", level)
        if restarted:
            await _remember(db, f"guard_restart:{name}", restart)

    reboot_log = str(
        _get_system_value("SERVICE_GUARD_REBOOT_LOG", _GUARD_REBOOT_LOG_DEFAULT)
    )
    last_line = ""
    try:
        with open(reboot_log, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
        last_line = lines[-1] if lines else ""
        no_reboot_yet = not lines
    except FileNotFoundError:
        no_reboot_yet = True
    except OSError:
        no_reboot_yet = False
    if no_reboot_yet:
        await _record_no_event_yet(db, "guard_reboot")
    if last_line and await _is_new(db, "guard_reboot", last_line):
        services_named = " ".join(last_line.split()[1:]) or "a critical service"
        upcoming = (state or {}).get("reboot") == "rebooting"
        await notify_admin_alert(
            "service_health",
            event_key=f"reboot:{last_line}",
            title=(
                "Router is restarting now" if upcoming else "Router restarted itself"
            ),
            body=(
                f"{services_named} could not be recovered, so the service guard "
                + (
                    "is restarting the router. It will be back in a few minutes."
                    if upcoming
                    else "restarted the router."
                )
                + " If this repeats, check the power supply and the memory card."
            ),
            severity="high",
            cooldown_seconds=0,
            url="/admin/settings",
            db=db,
        )
        await _remember(db, "guard_reboot", last_line)


_BACKUP_JOBS: dict[str, str] = {
    "nightly": "The nightly backup",
    "restore-test": "The weekly restore test of the off-device backup",
    "offsite-ssh": "The off-device backup over SSH",
    "offsite-s3": "The off-device backup to S3",
}


def _offsite_failure_is_news(status_dir: str, job: str) -> bool:
    from api.core.config import _get_system_value

    success = _read_json(os.path.join(status_dir, f"{job}-success.json"))
    if not success or not success.get("at"):
        return True
    grace_h = _get_system_value("OFFSITE_BACKUP_ALERT_GRACE_HOURS", 3, int)
    return time.time() - float(success["at"]) > grace_h * 3600


async def _watch_backup_status(db: Any) -> None:
    from api.core.config import _get_system_value

    status_dir = str(_get_system_value("BACKUP_STATUS_DIR", _BACKUP_STATUS_DIR_DEFAULT))
    for job, label in _BACKUP_JOBS.items():
        result = _read_json(os.path.join(status_dir, f"{job}.json"))
        if not result or "ok" not in result:
            continue
        ok = bool(result.get("ok"))
        name, outcome = f"backup_result:{job}", "ok" if ok else "failed"
        if not await _is_new(db, name, outcome, announce_first=not ok):
            continue
        if (
            not ok
            and job.startswith("offsite-")
            and not _offsite_failure_is_news(status_dir, job)
        ):
            continue
        detail = str(result.get("detail") or "")[:400]
        await notify_admin_alert(
            "backup_health",
            event_key=f"{job}:{result.get('at')}:{ok}",
            title=f"{label} {'works again' if ok else 'failed'}",
            body=(
                f"{label} succeeded again."
                if ok
                else f"{label} failed. {detail}".strip()
            ),
            severity="medium" if ok else "high",
            cooldown_seconds=0,
            url="/admin/settings",
            db=db,
        )
        await _remember(db, name, outcome)


async def run_alert_watch() -> None:
    try:
        from api.core.admin_state import is_admin_configured
        from api.core.database import db

        if not await is_admin_configured():
            return
    except Exception:  # noqa: BLE001
        return
    for watch in (
        _watch_update_outcome,
        _watch_dns_failopen,
        _watch_service_guard,
        _watch_backup_status,
    ):
        try:
            await watch(db)
        except Exception:  # noqa: BLE001
            logger.debug("alert watch %s failed", watch.__name__, exc_info=True)


__all__ = ["run_alert_watch"]
