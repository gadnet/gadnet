#!/usr/bin/env python3

from __future__ import annotations

from typing import Any, Literal, NoReturn

from fastapi import APIRouter, Body, Depends, Path, Query, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, guardian, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.roles.store import schedule_dns_reapply
from ...core.exceptions import HTTPNotFoundError, HTTPValidationError
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger

guardian_router = APIRouter(
    tags=["Guardian"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_ID = Path(..., pattern=r"^[0-9a-f]{16}$")


def _raise(exc: guardian.GuardianError) -> NoReturn:
    if exc.code == "not_found":
        raise HTTPNotFoundError(detail=_("Request not found or expired")) from exc
    raise HTTPValidationError(detail=str(exc)) from exc


@guardian_router.get(
    "/guardian/requests",
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List household unlock requests",
)
async def list_unlock_requests(
    request_status: Literal["pending", "approved", "denied", "all"] | None = Query(
        "pending", alias="status"
    ),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    reqs = await guardian.list_requests(
        status=None if request_status == "all" else request_status
    )
    return {
        "success": True,
        "requests": [
            {**guardian.request_view(r), "active": await guardian.grant_is_active(r)}
            for r in reqs
        ],
        "max_grant_minutes": guardian.max_grant_minutes(),
    }


@guardian_router.post(
    "/guardian/requests/{request_id}/approve",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Approve an unlock request for a number of minutes",
)
async def approve_unlock_request(
    request_id: str = _ID,
    body: dict = Body(default_factory=dict),
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    raw = body.get("minutes")
    try:
        minutes = None if raw is None else int(raw)
    except (TypeError, ValueError):
        minutes = 0
    try:
        req = await guardian.decide(
            request_id, True, current_user.username, minutes=minutes
        )
    except guardian.GuardianError as exc:
        _raise(exc)
    if req.target_type == "domain":
        schedule_dns_reapply(f"guardian-grant:{req.username}")
    else:
        from ...browser.events import notify_browser_policy_dirty

        notify_browser_policy_dirty([req.username], reason="guardian-entry-grant")
    await audit_logger.log_security_event(
        event_type="guardian_unlock_approved",
        username=current_user.username,
        details={
            "request_id": req.request_id,
            "target_username": req.username,
            "domain": req.domain,
            "target_type": req.target_type,
            "target": req.target,
            "minutes": minutes,
            "granted_until": (
                req.granted_until.isoformat() if req.granted_until else None
            ),
        },
        severity="medium",
    )
    return {"success": True, "request": guardian.request_view(req)}


class ExtendGrantRequest(BaseModel):
    minutes: int = Field(strict=True, ge=1, le=7 * 1440)


async def _changed_grant(
    request_id: str, current_user: User, minutes: int | None
) -> dict[str, Any]:
    try:
        req = await guardian.change_grant(
            request_id, current_user.username, extra_minutes=minutes
        )
    except guardian.GuardianError as exc:
        _raise(exc)
    if req.target_type == "domain":
        schedule_dns_reapply(f"guardian-grant-changed:{req.username}")
    else:
        from ...browser.events import notify_browser_policy_dirty

        notify_browser_policy_dirty(
            [req.username], reason="guardian-entry-grant-changed"
        )
    await audit_logger.log_security_event(
        event_type=(
            "guardian_unlock_extended"
            if minutes is not None
            else "guardian_unlock_revoked"
        ),
        username=current_user.username,
        details={
            "request_id": req.request_id,
            "target_username": req.username,
            "domain": req.domain,
            "target_type": req.target_type,
            "target": req.target,
            "minutes": minutes,
            "granted_until": (
                req.granted_until.isoformat() if req.granted_until else None
            ),
        },
        severity="medium",
    )
    return {"success": True, "request": guardian.request_view(req)}


@guardian_router.post(
    "/guardian/requests/{request_id}/extend", responses=WRITE_RESPONSES
)
async def extend_unlock_grant(
    body: ExtendGrantRequest,
    request_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    return await _changed_grant(request_id, current_user, body.minutes)


@guardian_router.post(
    "/guardian/requests/{request_id}/revoke", responses=WRITE_RESPONSES
)
async def revoke_unlock_grant(
    request_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    return await _changed_grant(request_id, current_user, None)


@guardian_router.post(
    "/guardian/requests/{request_id}/deny",
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Deny an unlock request",
)
async def deny_unlock_request(
    request_id: str = _ID,
    current_user: User = Depends(require_roles(["admin"])),
) -> dict[str, Any]:
    try:
        req = await guardian.decide(request_id, False, current_user.username)
    except guardian.GuardianError as exc:
        _raise(exc)
    await audit_logger.log_security_event(
        event_type="guardian_unlock_denied",
        username=current_user.username,
        details={
            "request_id": req.request_id,
            "target_username": req.username,
            "domain": req.domain,
        },
        severity="low",
    )
    return {"success": True, "request": guardian.request_view(req)}


__all__ = ["guardian_router"]
