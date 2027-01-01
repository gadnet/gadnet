from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from api.infrastructure.errors.responses import media_response

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import (
    require_key_export_proof,
    verify_csrf_token,
    verify_csrf_token_state_changing,
)
from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _data_subpath
from ...core.database import db
from ...core.exceptions import (
    HTTPBadRequestError,
    HTTPInternalError,
    HTTPRateLimitError,
)
from ...i18n import _
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import redis_rate_limiter
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...infrastructure.middleware.replay_protection import (
    require_verified_replay_headers,
)
from ..models.responses import EscrowConfirmResponse, EscrowStatusResponse

escrow_router = APIRouter(
    tags=["Escrow"],
    dependencies=[
        Depends(verify_csrf_token_state_changing),
        Depends(require_admin),
    ],
)
logger = get_module_logger(__name__)

_ESCROW_FLAG = Path(_data_subpath("escrow-completed"))
_ESCROW_HISTORY = Path(_data_subpath("escrow-history.log"))
_ESCROW_SCRIPT = "/usr/local/sbin/gadnet-key-escrow.sh"
_MIN_PASSPHRASE_LEN = 12
_BUNDLE_CONFIRM_TTL = 24 * 60 * 60
_BUNDLE_CONFIRM_PREFIX = "recovery:escrow:bundle:"


class _GenerateRequest(BaseModel):

    passphrase: str = Field(
        ...,
        min_length=_MIN_PASSPHRASE_LEN,
        pattern=r"^[^\r\n]+$",
        description=(
            "Symmetric passphrase used by GPG (AES-256). Minimum 12 chars. "
            "The server never stores or logs this value."
        ),
    )


class _ConfirmRequest(BaseModel):

    confirmed: bool = Field(
        ...,
        description=(
            "Operator confirms the recovery bundle has been stored "
            "off-device. Setting this to true touches the escrow flag and "
            "emits the backup_keys_escrowed audit event."
        ),
    )
    bundle_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


def _read_escrow_flag(*, strict: bool = False) -> str | None:
    try:
        text = _ESCROW_FLAG.read_text(encoding="utf-8").strip()
        if strict and not text:
            raise ValueError("Empty escrow confirmation")
        return text or None
    except FileNotFoundError:
        return None
    except OSError:
        if strict:
            raise
        return None


@escrow_router.get(
    "/admin/escrow/status",
    response_model=EscrowStatusResponse,
    responses=ADMIN_RESPONSES,
    summary="Recovery-bundle escrow status (F4.9 / BACKUP-CRIT-02)",
    status_code=status.HTTP_200_OK,
)
async def escrow_status(
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    completed_at = _read_escrow_flag()
    return {
        "escrowed": completed_at is not None,
        "completed_at": completed_at,
        "min_passphrase_chars": _MIN_PASSPHRASE_LEN,
        "finding": "RESOLVED" if completed_at is not None else "BACKUP-CRIT-02",
    }


@escrow_router.post(
    "/admin/escrow/generate",
    responses=ADMIN_RESPONSES
    | {500: {"model": ErrorEnvelope, "description": "Bundle generation failed."}}
    | {
        200: media_response(
            "GPG-encrypted recovery bundle.", binary=("application/pgp-encrypted",)
        )
    },
    summary="Generate a GPG-encrypted recovery bundle (F4.9 / BACKUP-CRIT-02)",
    status_code=200,
    response_class=Response,
)
async def escrow_generate(
    body: _GenerateRequest = Body(...),
    current_user: User = Depends(require_key_export_proof),
    _csrf: None = Depends(verify_csrf_token),
    _replay: None = Depends(require_verified_replay_headers),
):
    if IS_WINDOWS or IS_DEVELOPMENT:
        raise HTTPBadRequestError(
            detail=_(
                "Recovery-bundle escrow is only available on the deployed "
                "router (Linux + doas + gpg)."
            )
        )

    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"escrow_generate:{current_user.username}",
        max_requests=3,
        window_seconds=300,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before generating "
                "another recovery bundle."
            )
            % {"remaining": remaining},
        )

    bundle_name = f"recovery-bundle-{secrets.token_hex(8)}.tar.gz.gpg"

    proc = await asyncio.create_subprocess_exec(
        "doas",
        _ESCROW_SCRIPT,
        "--output",
        "-",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    bundle, _stderr = await proc.communicate(
        input=(body.passphrase + "\n").encode("utf-8")
    )
    rc = proc.returncode

    bundle_size = len(bundle)
    await audit_logger.log_security_event(
        event_type="backup_keys_escrow_generated",
        username=current_user.username,
        details={
            "exit_code": rc,
            "bundle_size_bytes": bundle_size,
            "finding": "BACKUP-CRIT-02",
        },
        severity="medium" if rc == 0 else "high",
    )

    if rc != 0 or not bundle:
        logger.error("Escrow bundle generation failed with exit code %s", rc)
        raise HTTPInternalError(detail=_("Failed to generate recovery bundle."))

    digest = hashlib.sha256(bundle).hexdigest()
    if not await db.set(
        _BUNDLE_CONFIRM_PREFIX + digest,
        current_user.username,
        expire=_BUNDLE_CONFIRM_TTL,
    ):
        raise HTTPInternalError(detail=_("Failed to register recovery bundle."))

    return Response(
        content=bundle,
        media_type="application/pgp-encrypted",
        headers={
            "Content-Disposition": f'attachment; filename="{bundle_name}"',
            "Cache-Control": "no-store, max-age=0",
            "X-Content-Type-Options": "nosniff",
        },
    )


@escrow_router.post(
    "/admin/escrow/confirm",
    response_model=EscrowConfirmResponse,
    responses=ADMIN_RESPONSES,
    summary="Confirm recovery-bundle has been stored off-device",
    status_code=status.HTTP_201_CREATED,
)
async def escrow_confirm(
    body: _ConfirmRequest = Body(...),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: None = Depends(verify_csrf_token),
) -> dict[str, Any]:
    if not body.confirmed:
        raise HTTPBadRequestError(
            detail=_("Confirmation required (set 'confirmed' to true).")
        )
    if body.bundle_sha256 is None or (
        await db.get(_BUNDLE_CONFIRM_PREFIX + body.bundle_sha256)
        != current_user.username
    ):
        raise HTTPBadRequestError(
            detail=_(
                "Select a recovery bundle generated by this account in the last 24 hours."
            )
        )

    if IS_WINDOWS or IS_DEVELOPMENT:
        _ESCROW_FLAG.parent.mkdir(parents=True, exist_ok=True)
        _ESCROW_FLAG.write_text(
            __import__("datetime").datetime.now(__import__("datetime").UTC).isoformat()
            + "\n"
        )
    else:
        proc = await asyncio.create_subprocess_exec(
            "doas",
            _ESCROW_SCRIPT,
            "--confirm",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            logger.error(
                f"escrow --confirm failed: rc={proc.returncode} stderr={stderr[-256:]!r}"
            )
            raise HTTPInternalError(detail=_("Failed to mark escrow as completed."))

    completed_at = _read_escrow_flag()
    await audit_logger.log_security_event(
        event_type="backup_keys_escrowed",
        username=current_user.username,
        details={
            "completed_at": completed_at,
            "finding": "BACKUP-CRIT-02",
        },
        severity="low",
    )
    return {"escrowed": True, "completed_at": completed_at}


__all__ = ["escrow_router"]
