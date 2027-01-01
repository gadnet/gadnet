#!/usr/bin/env python3

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, status
from pydantic import BaseModel, Field

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token, verify_csrf_token_state_changing
from ...core.exceptions import (
    HTTPNotFoundError,
    HTTPServiceUnavailableError,
    StorageError,
)
from ...i18n import _
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.gdpr.dsar import (
    DSARError,
    EraseMode,
    erase_subject,
    export_subject,
    record_audit,
    resolve_subject,
)
from ...infrastructure.logging.logger_factory import get_module_logger
from ..models.responses import GDPREraseResponse, GDPRExportResponse

gdpr_router = APIRouter(
    tags=["GDPR"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)
logger = get_module_logger(__name__)


class _SubjectRequest(BaseModel):

    mac: str | None = None
    device_uuid: str | None = None
    user: str | None = None
    email: str | None = None
    cert_serial: str | None = None


class EraseRequest(_SubjectRequest):
    mode: EraseMode = Field(default=EraseMode.delete)


@gdpr_router.post(
    "/gdpr/export",
    response_model=GDPRExportResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Subject not found."},
        503: {
            "model": ErrorEnvelope,
            "description": "Export data could not be verified.",
        },
    },
    summary="Art. 15 GDPR — export all data about a data subject",
    status_code=status.HTTP_200_OK,
)
async def gdpr_export(
    body: _SubjectRequest = Body(...),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: None = Depends(verify_csrf_token),
) -> dict:
    try:
        subject = await resolve_subject(
            mac=body.mac,
            device_uuid=body.device_uuid,
            username=body.user,
            email=body.email,
            cert_serial=body.cert_serial,
        )
        payload = await export_subject(subject)
    except DSARError as e:
        raise HTTPNotFoundError(detail=_(str(e))) from e
    except StorageError as e:
        raise HTTPServiceUnavailableError(
            detail=_("An error occurred. Please try again.")
        ) from e

    from ...infrastructure.logging.audit_logger import audit_logger

    await record_audit(
        "dsar.export.executed",
        {
            "subject": subject.as_label(),
            "records": len(payload["records"]),
            "hmac_sha256": payload["integrity"]["hmac_sha256"],
            "source": "admin_api",
            "admin": current_user.username,
        },
    )
    await audit_logger.log_security_event(
        event_type="dsar_export",
        username=current_user.username,
        details={
            "subject": subject.as_label(),
            "records": len(payload["records"]),
            "hmac_sha256": payload["integrity"]["hmac_sha256"],
        },
        severity="high",
    )
    return payload


@gdpr_router.post(
    "/gdpr/erase",
    response_model=GDPREraseResponse,
    responses=ADMIN_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Subject not found."}},
    summary="Art. 17 GDPR — erase or pseudonymize all data about a subject",
    status_code=status.HTTP_201_CREATED,
)
async def gdpr_erase(
    body: EraseRequest = Body(...),
    current_user: User = Depends(require_roles(["admin"])),
    _csrf: None = Depends(verify_csrf_token),
) -> dict:
    try:
        subject = await resolve_subject(
            mac=body.mac,
            device_uuid=body.device_uuid,
            username=body.user,
            email=body.email,
            cert_serial=body.cert_serial,
        )
    except DSARError as e:
        raise HTTPNotFoundError(detail=_(str(e))) from e

    manifest = await erase_subject(subject, mode=body.mode)
    from ...infrastructure.logging.audit_logger import audit_logger

    legal_basis = (
        "Art. 17(1) GDPR — full erasure"
        if body.mode == EraseMode.delete
        else "Art. 17(1) + Art. 4(5) GDPR — pseudonymisation (data preserved for "
        "Art. 17(3)(b) controller obligations: security audit trail retained per "
        "RetentionPolicy.SECURITY_EVENTS = 1 year)"
    )
    manifest["legal_basis"] = legal_basis
    manifest["retained_categories"] = [
        "security_event:*",
        "auth_attempt:*",
        "gdpr_audit:*",
    ]

    await record_audit(
        "dsar.erase.executed",
        {
            "subject": subject.as_label(),
            "mode": manifest["mode"],
            "deleted": len(manifest["deleted"]),
            "pseudonymized": len(manifest["pseudonymized"]),
            "failed": len(manifest["failed"]),
            "complete": manifest["complete"],
            "legal_basis": legal_basis,
            "source": "admin_api",
            "admin": current_user.username,
        },
    )
    await audit_logger.log_security_event(
        event_type="dsar_erase",
        username=current_user.username,
        details={
            "subject": subject.as_label(),
            "mode": manifest["mode"],
            "deleted": len(manifest["deleted"]),
            "pseudonymized": len(manifest["pseudonymized"]),
            "failed": len(manifest["failed"]),
            "complete": manifest["complete"],
            "legal_basis": legal_basis,
        },
        severity="high",
    )
    return manifest
