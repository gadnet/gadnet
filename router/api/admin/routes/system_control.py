#!/usr/bin/env python3

import asyncio
import os
import shutil
import subprocess
import time
from typing import IO, Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel

from api.admin.models.responses import (
    SystemControlAcceptedResponse,
    SystemControlStatusResponse,
)
from api.auth.dependencies import require_roles
from api.auth.models import User
from api.core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from api.i18n import _
from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.system.lbu_debounce import flush_lbu_commit_now
from api.infrastructure.system.privileged import (
    priv_reboot_async,
    priv_shutdown_async,
    priv_verify_persist_async,
)

system_control_router = APIRouter(tags=["System Control"])

_logger = get_module_logger(__name__)

_FLUSH_TIMEOUT_DEFAULT = 45.0
_DB_BACKUP_TIMEOUT_DEFAULT = 20.0
_REDIS_SNAPSHOT_TIMEOUT_DEFAULT = 10.0
_LBU_LOCK_TIMEOUT_DEFAULT = 3.0
_INTENT_AUDIT_TIMEOUT = 3.0
POWER_FLUSH_STEPS = ("db_backup", "redis_snapshot", "lbu_commit")


def _flush_timeout_seconds() -> float:
    return float(
        _get_system_value(
            "SYSTEM_POWER_FLUSH_TIMEOUT_SECONDS", _FLUSH_TIMEOUT_DEFAULT, float
        )
    )


def _db_backup_timeout_seconds() -> float:
    return float(
        _get_system_value(
            "SYSTEM_POWER_DB_BACKUP_TIMEOUT_SECONDS", _DB_BACKUP_TIMEOUT_DEFAULT, float
        )
    )


def _redis_snapshot_timeout_seconds() -> float:
    return float(
        _get_system_value(
            "SYSTEM_POWER_REDIS_SNAPSHOT_TIMEOUT_SECONDS",
            _REDIS_SNAPSHOT_TIMEOUT_DEFAULT,
            float,
        )
    )


def _lbu_lock_timeout_seconds() -> float:
    return float(
        _get_system_value(
            "SYSTEM_POWER_LBU_LOCK_TIMEOUT_SECONDS", _LBU_LOCK_TIMEOUT_DEFAULT, float
        )
    )


_VERIFY_TIMEOUT_DEFAULT = 20.0


def _verify_timeout_seconds() -> float:
    return float(
        _get_system_value(
            "SYSTEM_POWER_VERIFY_TIMEOUT_SECONDS", _VERIFY_TIMEOUT_DEFAULT, float
        )
    )


_power_state: dict[str, object] = {
    "action": None,
    "phase": "idle",
    "flush": None,
    "reason": None,
    "started_monotonic": None,
}


def _set_power_phase(
    phase: str,
    *,
    action: str | None = None,
    flush: dict[str, bool] | None = None,
    reason: str | None = None,
) -> None:
    _power_state["phase"] = phase
    if action is not None:
        _power_state["action"] = action
    if flush is not None or phase == "flushing":
        _power_state["flush"] = flush
    if reason is not None:
        _power_state["reason"] = reason
    if phase == "flushing":
        _power_state["started_monotonic"] = time.monotonic()
        _power_state["reason"] = None


class SystemControlRequest(BaseModel):
    action: str


async def _flush_state_before_power_action(action: str) -> dict[str, bool]:
    from api.core.database import db

    result = dict.fromkeys(POWER_FLUSH_STEPS, False)

    try:
        from api.infrastructure.logging.audit_logger import flush_audit_queue

        await flush_audit_queue(timeout=5.0)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: pre-flush audit queue flush failed: %r", action, exc)

    try:
        result["db_backup"] = bool(
            await asyncio.wait_for(
                db.backup_to_file(), timeout=_db_backup_timeout_seconds()
            )
        )
    except TimeoutError:
        _logger.warning(
            "%s: pre-flush db backup exceeded %.0fs; proceeding",
            action,
            _db_backup_timeout_seconds(),
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: pre-flush db backup failed: %r", action, exc)

    try:
        result["redis_snapshot"] = bool(
            await asyncio.wait_for(
                db.snapshot_to_disk(), timeout=_redis_snapshot_timeout_seconds()
            )
        )
    except TimeoutError:
        _logger.warning(
            "%s: pre-flush redis snapshot exceeded %.0fs; proceeding",
            action,
            _redis_snapshot_timeout_seconds(),
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: pre-flush redis snapshot failed: %r", action, exc)

    try:
        result["lbu_commit"] = bool(
            await flush_lbu_commit_now(
                reason=f"pre-{action}",
                lock_acquire_timeout=_lbu_lock_timeout_seconds(),
            )
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: pre-flush lbu commit failed: %r", action, exc)

    return result


async def _delayed_action(action: str, username: str) -> None:
    await asyncio.sleep(2.0)
    try:
        _logger.info(
            "system:%s requested by %s — starting state flush", action, username
        )
        await _audit_power_intent(action, username)
        flush = await _run_power_flush(action, username)
        _set_power_phase("flushed", flush=flush)

        if action == "reboot" and not await _reboot_persistence_verified(
            username, flush
        ):
            return
        await _launch_power_action(action, username, flush)
    except Exception as exc:
        _set_power_phase(
            "aborted", reason=_("The power action could not be completed.")
        )
        _logger.error("system:%s — unexpected error in power task: %r", action, exc)


async def _audit_power_intent(action: str, username: str) -> None:
    try:
        await asyncio.wait_for(
            audit_logger.log_security_event(
                event_type=f"system:{action}:intent",
                username=username,
                details={"actor": "admin_panel"},
                severity="high",
            ),
            timeout=_INTENT_AUDIT_TIMEOUT,
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("system:%s — intent audit failed: %r", action, exc)


async def _run_power_flush(action: str, username: str) -> dict[str, bool]:
    flush: dict[str, bool] = {}
    timeout = _flush_timeout_seconds()
    flush_task = asyncio.ensure_future(_flush_state_before_power_action(action))
    done, _pending = await asyncio.wait({flush_task}, timeout=timeout)
    if flush_task in done and not flush_task.cancelled():
        flush_exc = flush_task.exception()
        if flush_exc is None:
            flush = flush_task.result()
            _logger.info("system:%s — state flush done: %r", action, flush)
            await _audit_degraded_power_flush(action, username, flush)
        else:
            _logger.warning("system:%s — state flush failed: %r", action, flush_exc)
    else:
        _logger.warning(
            "system:%s — state flush exceeded %.0fs budget; proceeding anyway",
            action,
            timeout,
        )
    return flush


async def _audit_degraded_power_flush(
    action: str, username: str, flush: dict[str, bool]
) -> None:
    degraded_steps = sorted(name for name, saved in flush.items() if not saved)
    if degraded_steps:
        if "lbu_commit" in degraded_steps:
            hint = "check SD/boot-media health"
        else:
            hint = (
                "the apkovl itself committed; see the step's own "
                "log line above for the cause (timeout / Redis ACL)"
            )
        _logger.error(
            "system:%s — DEGRADED pre-power flush: %s did NOT persist; "
            "state committed to the apkovl may be behind the last edits "
            "(%s)",
            action,
            ", ".join(degraded_steps),
            hint,
        )
        try:
            await asyncio.wait_for(
                audit_logger.log_security_event(
                    event_type="system:power_flush_degraded",
                    username=username,
                    details={
                        "actor": "admin_panel",
                        "action": action,
                        "flush": flush,
                        "degraded_steps": degraded_steps,
                    },
                    severity="high",
                ),
                timeout=_INTENT_AUDIT_TIMEOUT,
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning("system:%s — degraded-flush audit failed: %r", action, exc)


async def _reboot_persistence_verified(username: str, flush: dict[str, bool]) -> bool:
    timeout = _verify_timeout_seconds()
    try:
        ok, reason = await asyncio.wait_for(
            priv_verify_persist_async(), timeout=timeout
        )
    except TimeoutError:
        ok, reason = (
            False,
            f"persistence verify exceeded {timeout:.0f}s " "(FAT media may be failing)",
        )
    except Exception as exc:  # noqa: BLE001
        ok, reason = (False, f"persistence verify errored: {exc!r}")
    if not ok:
        _logger.error(
            "system:reboot — ABORTED, config not safely persisted: %s",
            reason,
        )
        _set_power_phase("aborted", flush=flush, reason=reason)
        try:
            await audit_logger.log_security_event(
                event_type="system:reboot:aborted",
                username=username,
                details={"actor": "admin_panel", "reason": reason},
                severity="high",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning("system:reboot:aborted — audit emit failed: %r", exc)
        return False
    return True


async def _launch_power_action(
    action: str, username: str, flush: dict[str, bool]
) -> None:
    try:
        if action == "reboot":
            _logger.info("system:reboot — invoking privileged reboot")
            await priv_reboot_async()
        elif action == "shutdown":
            _logger.info("system:shutdown — invoking privileged poweroff")
            await priv_shutdown_async()
        _set_power_phase("powering_off", flush=flush)
        _logger.info("system:%s — privileged power command returned", action)
    except Exception as exc:  # noqa: BLE001
        _logger.error("system:%s — privileged power command failed: %r", action, exc)
        _set_power_phase(
            "aborted", flush=flush, reason=_("The power command was not accepted.")
        )
        return

    try:
        await audit_logger.log_security_event(
            event_type=f"system:{action}",
            username=username,
            details={"actor": "admin_panel", "state_flush": flush},
            severity="high",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("system:%s — audit emit failed: %r", action, exc)


@system_control_router.post(
    "/system/control",
    status_code=202,
    responses={202: {"model": SystemControlAcceptedResponse}},
)
async def system_control(
    request: SystemControlRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_roles(["admin"])),
):
    if request.action not in ("reboot", "shutdown"):
        raise HTTPException(
            status_code=400, detail=_("Invalid action. Must be 'reboot' or 'shutdown'.")
        )

    username = current_user.username
    _set_power_phase("flushing", action=request.action, flush=None)
    background_tasks.add_task(_delayed_action, request.action, username)
    return {"status": "accepted", "action": request.action}


@system_control_router.get(
    "/system/control/status",
    responses={200: {"model": SystemControlStatusResponse}},
)
async def system_control_status(
    current_user: User = Depends(require_roles(["admin"])),
):
    return read_power_action_status()


def read_power_action_status() -> dict[str, Any]:
    phase = _power_state["phase"]
    recorded = _power_state["flush"]
    flush = dict(recorded) if isinstance(recorded, dict) else None
    degraded_steps = (
        sorted(step for step in POWER_FLUSH_STEPS if flush.get(step) is not True)
        if flush is not None
        else []
    )
    return {
        "action": _power_state["action"],
        "phase": phase,
        "ready_to_power_off": phase == "powering_off",
        "aborted": phase == "aborted",
        "reason": _power_state["reason"],
        "flush": flush,
        "persist_degraded": bool(degraded_steps),
        "degraded_steps": degraded_steps,
    }


_APP_RESTART_SCRIPT = "/opt/gadnet/scripts/service/gadnet-restart.sh"
_APP_RESTART_DELAY = "3"


def _spawn_app_restart() -> tuple[int | None, str | None]:
    doas_path = shutil.which("doas") or "/usr/bin/doas"
    setsid_path = shutil.which("setsid") or "/usr/bin/setsid"
    if not os.path.exists(_APP_RESTART_SCRIPT):
        return None, f"Restart script not found: {_APP_RESTART_SCRIPT}"
    if not os.access(_APP_RESTART_SCRIPT, os.X_OK):
        return None, f"Restart script not executable: {_APP_RESTART_SCRIPT}"
    restart_log = "/var/log/gadnet/restart.log"
    try:
        os.makedirs("/var/log/gadnet", exist_ok=True)
    except Exception:  # noqa: BLE001
        pass
    cmd = [doas_path, setsid_path, "-f", _APP_RESTART_SCRIPT, _APP_RESTART_DELAY]
    try:
        with open_restart_log(restart_log) as log_file:
            proc = subprocess.Popen(  # noqa: S603
                cmd,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        return proc.pid, None
    except Exception as exc:  # noqa: BLE001
        return None, f"{exc!r}"


def open_restart_log(path: str) -> IO[Any]:
    try:
        return open(path, "a")
    except OSError as exc:
        _logger.warning("restart.log not writable (%r); spawn output discarded", exc)
        return open(os.devnull, "w")


RESTART_STATUS_URL = "/api/restart-status"


async def schedule_detached_app_restart(reason: str) -> str | None:
    if IS_WINDOWS or IS_DEVELOPMENT:
        _logger.info("%s: restart skipped on dev host", reason)
        return None
    try:
        from api.infrastructure.logging.audit_logger import flush_audit_queue

        await flush_audit_queue(timeout=5.0)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("%s: audit queue flush failed: %r", reason, exc)
    pid, err = _spawn_app_restart()
    if err:
        _logger.error("%s: restart spawn failed: %s", reason, err)
        return err
    _logger.info("%s: detached service restart spawned (pid=%s)", reason, pid)
    return None


@system_control_router.post("/system/control/restart-app", status_code=202)
async def system_control_restart_app(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict:
    username = current_user.username

    try:
        await asyncio.wait_for(
            audit_logger.log_security_event(
                event_type="system:restart_app:intent",
                username=username,
                details={"actor": "admin_panel"},
                severity="high",
            ),
            timeout=_INTENT_AUDIT_TIMEOUT,
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("system:restart_app — intent audit failed: %r", exc)

    if IS_WINDOWS or IS_DEVELOPMENT:
        _logger.info("system:restart_app — skipped on dev host")
        return {"status": "accepted", "action": "restart_app", "dev_noop": True}

    try:
        from api.infrastructure.logging.audit_logger import flush_audit_queue

        await flush_audit_queue(timeout=5.0)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("system:restart_app — audit queue flush failed: %r", exc)

    pid, err = _spawn_app_restart()
    if err:
        _logger.error("system:restart_app — spawn failed: %s", err)
        raise HTTPException(
            status_code=500, detail=_("Restart failed: %(err)s") % {"err": err}
        )

    _logger.info(
        "system:restart_app — service restart spawned (pid=%s) by %s", pid, username
    )
    return {"status": "accepted", "action": "restart_app"}
