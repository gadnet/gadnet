from __future__ import annotations

import asyncio
import glob
import json
import os
import socket
import subprocess
import time
from datetime import UTC
from pathlib import Path
from typing import Any

from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ...auth import require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.models import User
from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ...i18n import _
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from .backup_config import scheduled_backup_configuration

logger = get_module_logger(__name__)

maintenance_router = APIRouter(
    prefix="/maintenance",
    tags=["Maintenance"],
    dependencies=[Depends(require_admin)],
)


_WATCHDOG_DEVICE = "/dev/watchdog"
_PROC_CMDLINE_GLOB = "/proc/[0-9]*/cmdline"
_MEDIA_ROOT = "/media"
_BOOT_ROOT = "/boot"
_backup_task: asyncio.Task[None] | None = None
_backup_error: str | None = None


async def _run_backup() -> None:
    global _backup_error
    try:
        result = await asyncio.to_thread(
            subprocess.run,
            ["doas", "/opt/gadnet/scripts/security/gadnet-priv.sh", "nightly_backup"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=1810,
            check=False,
        )
        if result.returncode:
            _backup_error = (
                _("A backup is already running. Try again after it finishes.")
                if result.returncode == 75
                else _("Backup failed. See the last backup result and service logs.")
            )
    except (OSError, subprocess.TimeoutExpired):
        logger.exception("Manual nightly backup could not complete")
        _backup_error = _("Could not complete the backup. Check the service logs.")


@maintenance_router.post(
    "/backup/run",
    status_code=202,
    dependencies=[Depends(verify_csrf_token_state_changing)],
    responses=ADMIN_RESPONSES,
)
async def run_nightly_backup(
    current_user: User = Depends(require_admin),
) -> dict[str, bool]:
    global _backup_task, _backup_error
    if IS_WINDOWS or IS_DEVELOPMENT:
        raise HTTPException(503, _("System backup is only available on the router"))
    if _backups()["running"]:
        raise HTTPException(409, _("A backup is already running"))
    _backup_error = None
    _backup_task = asyncio.create_task(_run_backup())
    try:
        await asyncio.wait_for(
            audit_logger.log_security_event(
                event_type="manual_backup_requested",
                username=current_user.username,
                severity="medium",
                details={"job": "nightly"},
            ),
            timeout=3,
        )
    except Exception:  # noqa: BLE001
        logger.warning("Could not audit manual backup request", exc_info=True)
    return {"running": True}


class MaintenanceStatusResponse(BaseModel):

    generated_at: int = Field(..., description="Unix time of this snapshot")
    service_guard: dict[str, Any]
    watchdog: dict[str, Any]
    hardware: dict[str, Any]
    backups: dict[str, Any]
    database: dict[str, Any]
    certificates: dict[str, Any]
    persistence: dict[str, Any]


def _read_json(path: str, *, strict: bool = False) -> dict[str, Any] | None:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        if strict:
            raise
        return None
    if isinstance(data, dict):
        return data
    if strict:
        raise ValueError("Invalid maintenance status record")
    return None


def _service_guard() -> dict[str, Any]:
    enabled = str(_get_system_value("SERVICE_GUARD_ENABLED", "true")).lower() == "true"
    state = _read_json(
        str(
            _get_system_value(
                "SERVICE_GUARD_STATE_PATH", "/run/gadnet/service-guard.json"
            )
        )
    )
    reboots: list[dict[str, Any]] = []
    reboot_log_available = False
    try:
        with open(
            str(
                _get_system_value(
                    "SERVICE_GUARD_REBOOT_LOG", "/var/lib/gadnet/service-guard-reboots"
                )
            ),
            encoding="utf-8",
        ) as fh:
            for line in [ln.split() for ln in fh if ln.strip()][-5:]:
                if (
                    line
                    and len(line[0]) <= 12
                    and line[0].isascii()
                    and line[0].isdigit()
                ):
                    reboots.append({"at": int(line[0]), "services": line[1:]})
        reboot_log_available = True
    except (OSError, UnicodeError):
        pass
    return {
        "available": state is not None,
        "enabled": enabled,
        "reboot_enabled": str(
            _get_system_value("SERVICE_GUARD_REBOOT_ENABLED", "true")
        ).lower()
        == "true",
        "checked_at": (state or {}).get("checked_at"),
        "services": (state or {}).get("services") or {},
        "reboot_state": (state or {}).get("reboot"),
        "reboot_log_available": reboot_log_available,
        "reboots": reboots,
    }


def _watchdog() -> dict[str, Any]:
    enabled = str(_get_system_value("WATCHDOG_ENABLED", "true")).lower() == "true"
    if not os.path.exists(_WATCHDOG_DEVICE):
        return {"available": False, "enabled": enabled, "armed": False}
    armed = False
    for cmdline in glob.glob(_PROC_CMDLINE_GLOB):
        try:
            with open(cmdline, "rb") as fh:
                argv = [a.decode("ascii", "replace") for a in fh.read().split(b"\0")]
        except OSError:
            continue
        names = [os.path.basename(a) for a in argv[:2]]
        if names[:1] == ["watchdog"] or names == ["busybox", "watchdog"]:
            armed = True
            break
    return {
        "available": True,
        "enabled": enabled,
        "armed": armed,
        "timeout_sec": _get_system_value("WATCHDOG_TIMEOUT_SEC", 15, int),
    }


async def _hardware() -> dict[str, Any]:
    from ...monitoring.hardware_health import hardware_snapshot, read_cpu_temperature

    snap = await hardware_snapshot(await asyncio.to_thread(read_cpu_temperature))
    snap["available"] = (
        snap["temperature_c"] is not None or snap["throttle"] is not None
    )
    return snap


def _backup_status_directory() -> str:
    return str(_get_system_value("BACKUP_STATUS_DIR", "/var/lib/gadnet/backup-status"))


def offsite_backup_status() -> dict[str, Any]:
    directory = _backup_status_directory()
    destinations = {}
    for channel, active in scheduled_backup_configuration().items():
        row: dict[str, Any] = {"configured": active}
        if active:
            row["attempt"] = _read_json(
                os.path.join(directory, f"offsite-{channel}.json")
            )
            row["success"] = _read_json(
                os.path.join(directory, f"offsite-{channel}-success.json")
            )
        destinations[channel] = row
    return destinations


def restore_rehearsal_status() -> dict[str, Any]:
    directory = _backup_status_directory()
    records: dict[str, Any] = {"s3_configured": scheduled_backup_configuration()["s3"]}
    unavailable = []
    for key, filename in (
        ("latest", "restore-test.json"),
        ("verified", "restore-test-verified.json"),
    ):
        try:
            records[key] = _read_json(os.path.join(directory, filename), strict=True)
        except (OSError, ValueError):
            records[key] = None
            unavailable.append(key)
    records["unavailable_records"] = unavailable
    return records


def _backups() -> dict[str, Any]:
    status_dir = _backup_status_directory()
    nightly = _read_json(os.path.join(status_dir, "nightly.json"))
    restore = _read_json(os.path.join(status_dir, "restore-test.json"))
    progress = _read_json(os.path.join(status_dir, "nightly-progress.json"))
    progress_running = False
    interrupted = False
    if progress and progress.get("running") is True:
        try:
            pid = int(progress.get("pid", 0))
            if pid <= 1:
                raise ValueError("invalid backup pid")
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
                boot_id = stream.read().strip()
            with open(f"/proc/{pid}/cmdline", "rb") as stream:
                args = stream.read(4096).split(b"\0")
            progress_running = progress.get("boot_id") == boot_id and any(
                arg
                in (
                    b"/opt/gadnet/scripts/deployment/maintenance/gadnet-backup.sh",
                    b"/opt/gadnet/scripts/maintenance/gadnet-backup.sh",
                )
                for arg in args
            )
        except (OSError, ValueError, TypeError):
            pass
        interrupted = not progress_running
    offsite = offsite_backup_status()
    local_running = _backup_task is not None and not _backup_task.done()
    return {
        "available": nightly is not None or restore is not None or progress is not None,
        "nightly": nightly,
        "running": local_running or progress_running,
        "progress": None if interrupted else progress,
        "run_error": _backup_error
        or (
            _("The last backup was interrupted before completion.")
            if interrupted and not local_running
            else None
        ),
        "restore_test": restore,
        "offsite_configured": any(
            row["configured"] is True for row in offsite.values()
        ),
        "offsite": offsite,
        "restore_test_expected": offsite["s3"]["configured"] is True,
    }


@maintenance_router.get("/backup/status", responses=ADMIN_RESPONSES)
async def backup_status() -> dict[str, Any]:
    return await asyncio.to_thread(_backups)


async def _database() -> dict[str, Any]:
    from ...core.database import get_db
    from ...monitoring.redis_memory import redis_memory_snapshot

    client = getattr(getattr(get_db(), "redis_backend", None), "client", None)
    if client is None:
        return {"available": False}
    try:
        snap = await redis_memory_snapshot(client)
    except Exception:  # noqa: BLE001
        return {"available": False}
    snap["available"] = snap["used_bytes"] is not None
    snap["alert_percent"] = _get_system_value("REDIS_MEMORY_ALERT_PERCENT", 85, float)
    return snap


def _read_pem_certificate(path: str | Path) -> x509.Certificate | None:
    try:
        with open(path, "rb") as fh:
            return x509.load_pem_x509_certificate(fh.read())
    except (OSError, ValueError):
        return None


def _cert_expiry(path: str) -> int | None:
    cert = _read_pem_certificate(path)
    if cert is None:
        return None
    return int(cert.not_valid_after_utc.astimezone(UTC).timestamp())


def listener_certificate_status() -> dict[str, Any]:
    from ...certificates.household_cert import household_cert_paths
    from ...certificates.manager import certificate_manager

    items = {
        "server": _cert_expiry(str(certificate_manager.cert_path)),
        "household": _cert_expiry(household_cert_paths()[0]),
    }
    return {"available": any(v is not None for v in items.values()), "expires": items}


def internal_ca_expiry() -> dict[str, int | None]:
    from ...certificates.internal_ca import get_internal_ca_manager

    ca = get_internal_ca_manager()
    return {
        "root": _cert_expiry(str(ca.root_ca_cert)),
        "intermediate": _cert_expiry(str(ca.intermediate_ca_cert)),
    }


def captive_portal_root_matches_signing_ca() -> bool | None:
    from ...certificates.internal_ca import get_internal_ca_manager
    from ...network.captive_portal.http_app import CA_PATH

    signing_path = get_internal_ca_manager().root_ca_cert
    signing_root = _read_pem_certificate(signing_path)
    if signing_root is None:
        return None
    if signing_path == CA_PATH:
        return True
    portal_root = _read_pem_certificate(CA_PATH)
    return signing_root == portal_root if portal_root is not None else None


def pq_certificate_expiry() -> dict[str, int | None]:
    from ...certificates.internal_ca import get_internal_ca_manager

    ca = get_internal_ca_manager()
    return {
        "root": _cert_expiry(str(ca.pq_root_ca_cert)),
        "intermediate": _cert_expiry(str(ca.pq_intermediate_ca_cert)),
        "server": _cert_expiry(str(ca.pq_server_cert)),
    }


def _persistence() -> dict[str, Any]:
    host = socket.gethostname()
    matches = glob.glob(os.path.join(_MEDIA_ROOT, "*", f"{host}.apkovl.tar.gz"))
    boot_media = str(_get_system_value("BOOT_MEDIA_PATH", "/media/mmcblk0p1"))
    matches.extend(glob.glob(os.path.join(boot_media, f"{host}.apkovl.tar.gz")))
    if not matches:
        matches = glob.glob(os.path.join(boot_media, "*.apkovl.tar.gz"))
    matches.extend(glob.glob(os.path.join(_BOOT_ROOT, "*.apkovl.tar.gz")))
    if not matches:
        return {"available": False}
    try:
        committed = int(max(os.path.getmtime(path) for path in matches))
    except OSError:
        return {"available": False}
    return {
        "available": True,
        "last_commit": committed,
        "periodic_hours": _get_system_value("LBU_PERIODIC_COMMIT_HOURS", 6, int),
    }


async def read_persistence_status() -> dict[str, Any]:
    from ...infrastructure.system.privileged import priv_boot_archive_mtime_async

    snapshot = await asyncio.to_thread(_persistence)
    if snapshot["available"]:
        return snapshot
    modified = await priv_boot_archive_mtime_async()
    if modified is None:
        return snapshot
    return {
        "available": True,
        "last_commit": modified,
        "periodic_hours": _get_system_value("LBU_PERIODIC_COMMIT_HOURS", 6, int),
    }


@maintenance_router.get(
    "/status",
    response_model=MaintenanceStatusResponse,
    responses=ADMIN_RESPONSES,
    summary="Continuity status of the router",
)
async def maintenance_status() -> MaintenanceStatusResponse:
    guard, watchdog, backups, certs, persistence = await asyncio.gather(
        asyncio.to_thread(_service_guard),
        asyncio.to_thread(_watchdog),
        asyncio.to_thread(_backups),
        asyncio.to_thread(listener_certificate_status),
        read_persistence_status(),
    )
    hardware: dict[str, Any]
    try:
        hardware = await _hardware()
    except Exception:  # noqa: BLE001
        logger.debug("maintenance: hardware block failed", exc_info=True)
        hardware = {"available": False}
    return MaintenanceStatusResponse(
        generated_at=int(time.time()),
        service_guard=guard,
        watchdog=watchdog,
        hardware=hardware,
        backups=backups,
        database=await _database(),
        certificates=certs,
        persistence=persistence,
    )
