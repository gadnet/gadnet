#!/usr/bin/env python3

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Literal

import aiofiles
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from starlette.concurrency import run_in_threadpool

from api.i18n import _

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.config import _read_system_conf
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)


_CONFIG_ENV_PATH = Path("/etc/gadnet/config.env")
_SYSTEM_CONF_PATH = Path("/etc/gadnet/system.conf")
_BACKUP_KEYS = {"ssh": "AUDIT_BACKUP_DESTINATION", "s3": "AUDIT_BACKUP_S3_REMOTE"}
_SHELL_EXPANSION = re.compile(r"[$`\\]")

_SSH_DEST_RE = re.compile(r"^[A-Za-z0-9_\-]+(?:@[A-Za-z0-9.\-]+)?:[A-Za-z0-9._/\-~]+$")
_S3_REMOTE_RE = re.compile(r"^[A-Za-z0-9_\-]+:[A-Za-z0-9._/\-]+$")


class BackupConfigureRequest(BaseModel):

    tier: Annotated[
        Literal["ssh", "s3"],
        Field(description="Backup tier — ssh for rsync, s3 for rclone"),
    ]
    destination: Annotated[
        str,
        Field(
            min_length=3,
            max_length=512,
            description=(
                "Destination string. SSH: user@host:/path. "
                "S3 (rclone): remote:bucket/path."
            ),
        ),
    ]

    @field_validator("destination")
    @classmethod
    def _validate_destination(cls, v: str, info) -> str:  # noqa: ANN001
        tier = info.data.get("tier")
        if tier == "ssh" and not _SSH_DEST_RE.match(v):
            raise ValueError("SSH destination must match user@host:/path or host:/path")
        if tier == "s3" and not _S3_REMOTE_RE.match(v):
            raise ValueError("rclone remote must match name:bucket/path")
        return v


backup_config_router = APIRouter(
    tags=["Backup Configuration"],
    dependencies=[Depends(require_admin)],
)


async def _write_backup_config_to_env(env_var: str, value: str) -> bool:
    if not _CONFIG_ENV_PATH.exists():
        _logger.warning("config.env missing — skipping %s persist", env_var)
        return False
    async with aiofiles.open(_CONFIG_ENV_PATH) as f:
        text = await f.read()
    line = f'{env_var}="{value}"'
    pattern = re.compile(rf"^{env_var}=.*$", re.MULTILINE)
    if pattern.search(text):
        new_text = pattern.sub(line, text)
    else:
        new_text = text.rstrip() + "\n" + line + "\n"
    if new_text == text:
        return False
    async with aiofiles.open(_CONFIG_ENV_PATH, "w") as f:
        await f.write(new_text)
    return True


@backup_config_router.post("/backup/configure")
async def configure_backup_destination(
    payload: BackupConfigureRequest,
    current_user: User = Depends(require_admin),
    _csrf: None = Depends(verify_csrf_token_state_changing),
) -> dict[str, str]:
    env_var = _BACKUP_KEYS[payload.tier]
    try:
        changed = await _write_backup_config_to_env(env_var, payload.destination)
    except OSError as exc:
        _logger.error("backup config write failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_("Could not write backup destination — see service logs"),
        ) from exc

    try:
        await audit_logger.log_security_event(
            event_type="backup_destination_configured",
            username=current_user.username,
            severity="medium",
            details={
                "tier": payload.tier,
                "env_var": env_var,
                "destination_tail": payload.destination[-12:],
                "changed": changed,
            },
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("backup_destination_configured audit emit failed: %s", exc)

    return {
        "status": "ok",
        "tier": payload.tier,
        "env_var": env_var,
        "changed": "true" if changed else "false",
        "note": "scheduled backups read system.conf",
    }


@backup_config_router.get("/backup/status")
async def backup_destination_status() -> dict[str, object]:
    panel = await run_in_threadpool(_read_backup_values, _CONFIG_ENV_PATH, True)
    ssh_set = bool(panel["ssh"])
    s3_set = bool(panel["s3"])
    return {
        "ssh_configured": ssh_set,
        "s3_configured": s3_set,
        "any_configured": ssh_set or s3_set,
    }


def _read_backup_values(path: Path, absent_is_empty: bool) -> dict[str, str | None]:
    try:
        settings = _read_system_conf(str(path))
    except FileNotFoundError:
        return dict.fromkeys(_BACKUP_KEYS, "" if absent_is_empty else None)
    except (OSError, ValueError):
        return dict.fromkeys(_BACKUP_KEYS)
    return {
        channel: settings.get(key, "" if absent_is_empty else None)
        for channel, key in _BACKUP_KEYS.items()
    }


def _scheduled_backup_values() -> dict[str, str | None]:
    values = _read_backup_values(_SYSTEM_CONF_PATH, False)
    return {
        channel: (
            value if value is not None and not _SHELL_EXPANSION.search(value) else None
        )
        for channel, value in values.items()
    }


def scheduled_backup_configuration() -> dict[str, bool | None]:
    return {
        channel: None if value is None else bool(value)
        for channel, value in _scheduled_backup_values().items()
    }


def read_backup_destination_evidence() -> dict[str, dict[str, bool | None]]:
    scheduled = _scheduled_backup_values()
    panel = _read_backup_values(_CONFIG_ENV_PATH, True)
    result = {}
    for channel, value in scheduled.items():
        panel_value = panel[channel]
        result[channel] = {
            "scheduled_configured": None if value is None else bool(value),
            "panel_configured": None if panel_value is None else bool(panel_value),
            "destinations_match": (
                value == panel_value if value and panel_value else None
            ),
        }
    return result
