from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...auth.fresh_proof import has_fresh_proof
from ...core.admin_state import household_surface_active
from ...i18n import _
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import ADMIN_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from . import service

logger = get_module_logger(__name__)

ssh_router = APIRouter(
    tags=["SSH access"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)

_STEP_UP_WINDOW_SECONDS = 300
_CHANGE_RESPONSES: dict[int | str, dict[str, Any]] = ADMIN_RESPONSES | {
    401: {"model": ErrorEnvelope, "description": "Fresh proof required."},
    409: {"model": ErrorEnvelope, "description": "The change is refused."},
    502: {"model": ErrorEnvelope, "description": "The router could not apply it."},
}

Account = Literal["admin", "root"]


class SshStatusResponse(BaseModel):

    enabled: bool
    allow_root: bool
    admin_doas: bool
    running: bool
    host: str
    host_key_alias: str
    host_key: dict[str, str] | None = None
    persistence_pending: bool = False
    listen: list[str]
    admin_zone_known: bool
    caller_in_admin_zone: bool
    keys: list[dict[str, Any]]
    sessions: list[dict[str, Any]]
    keys_max: int
    session_max_minutes: int
    session_default_minutes: int


class SshEnabledRequest(BaseModel):
    enabled: bool
    allow_root: bool = False


class SshEnabledResponse(BaseModel):
    enabled: bool
    allow_root: bool
    admin_doas: bool
    detail: str


class SshKeyRequest(BaseModel):
    account: Account = "admin"
    public_key: str = Field(min_length=16, max_length=4096)
    comment: str = Field(default="", max_length=64)
    source: Literal["generated", "uploaded"] = "uploaded"
    verify_required: bool = False


class SshKeyResponse(BaseModel):
    key: dict[str, Any]


class SshSessionRequest(BaseModel):
    account: Account = "admin"
    minutes: int = Field(ge=5, le=1440)
    public_key: str = Field(min_length=16, max_length=1024)


class SshSessionResponse(BaseModel):
    serial: int
    account: str
    username: str
    issued_to: str
    source_address: str
    key_id: str
    valid_after: int
    valid_before: int
    created_at: int
    certificate: str
    host: str
    host_key_alias: str
    known_hosts: str
    host_key_fingerprint: str
    port: int


class SshPasswordResponse(BaseModel):
    password: str
    username: str = "admin"


class SshOkResponse(BaseModel):
    ok: bool = True


def _error(exc: service.SshAccessError) -> HTTPException:
    return HTTPException(
        status_code=exc.status,
        detail={"code": f"ssh.error.{exc.code}", "message": exc.message},
    )


async def _require_fresh_proof(request: Request, username: str) -> None:
    if not household_surface_active():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "ssh.error.setup",
                "message": _("Finish the router setup first."),
            },
        )
    if await has_fresh_proof(request, username, _STEP_UP_WINDOW_SECONDS):
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={
            "message": _(
                "Confirm it is you (passkey sign-in within the last 5 minutes, "
                "or the admin certificate) before changing SSH access."
            ),
            "step_up_required": True,
            "return_to": "/admin/settings#security",
            "username": username,
        },
    )


async def _changed(
    request: Request, user: User, event: str, details: dict[str, Any], *, alert: str
) -> None:
    ip = get_client_ip(request)
    try:
        await audit_logger.log_security_event(
            event_type=event,
            username=user.username,
            ip_address=ip,
            details={**details, "target_username": user.username},
            severity="high",
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("SSH audit event %s not written: %s", event, exc)
    try:
        from ...infrastructure.notifications.dispatch import notify_admin_alert

        await notify_admin_alert(
            "ssh_access_changed",
            event_key=f"{event}:{details.get('id') or details.get('serial') or ''}",
            title=_("SSH access changed"),
            body=alert,
            severity="high",
            url="/admin/settings#security",
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("SSH alert not sent: %s", exc)


async def _refused(
    exc: service.SshAccessError, user: User, request: Request, action: str
) -> HTTPException:
    try:
        await audit_logger.log_event(
            "ssh_access_change_refused",
            username=user.username,
            details={
                "action": action,
                "code": exc.code,
                "status": exc.status,
                "ip": get_client_ip(request),
            },
            severity="WARNING",
        )
    except Exception:  # noqa: BLE001
        pass
    return _error(exc)


@ssh_router.get(
    "/ssh",
    response_model=SshStatusResponse,
    responses=ADMIN_RESPONSES,
    summary="SSH access: switches, host key, keys and sessions",
)
async def get_ssh_status(
    request: Request, current_user: User = Depends(require_roles(["admin"]))
) -> SshStatusResponse:
    return SshStatusResponse(**await service.status(get_client_ip(request)))


@ssh_router.put(
    "/ssh/enabled",
    response_model=SshEnabledResponse,
    responses=_CHANGE_RESPONSES,
    summary="Turn SSH access (and root login) on or off",
)
async def put_ssh_enabled(
    body: SshEnabledRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshEnabledResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        result = await service.set_enabled(
            enabled=body.enabled, allow_root=body.allow_root
        )
    except service.SshAccessError as exc:
        raise await _refused(exc, current_user, request, "enabled") from exc
    await _changed(
        request,
        current_user,
        "ssh_access_enabled" if result["enabled"] else "ssh_access_disabled",
        {"enabled": result["enabled"], "allow_root": result["allow_root"]},
        alert=(
            _("SSH access was turned on by {user}.")
            if result["enabled"]
            else _("SSH access was turned off by {user}.")
        ).format(user=current_user.username),
    )
    return SshEnabledResponse(**result)


@ssh_router.post(
    "/ssh/keys",
    response_model=SshKeyResponse,
    responses=_CHANGE_RESPONSES
    | {422: {"model": ErrorEnvelope, "description": "Bad key."}},
    summary="Add a permanent public key",
)
async def post_ssh_key(
    body: SshKeyRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshKeyResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        row = await service.add_key(
            account=body.account,
            public_key=body.public_key,
            comment=body.comment,
            source=body.source,
            verify_required=body.verify_required,
            actor=current_user.username,
        )
    except service.SshAccessError as exc:
        raise await _refused(exc, current_user, request, "add_key") from exc
    await _changed(
        request,
        current_user,
        "ssh_key_added",
        {
            "id": row["id"],
            "account": row["account"],
            "fingerprint": row["fingerprint"],
            "source": row["source"],
        },
        alert=_(
            "{user} added an SSH key for the {account} account ({fingerprint})."
        ).format(
            user=current_user.username,
            account=row["account"],
            fingerprint=row["fingerprint"],
        ),
    )
    return SshKeyResponse(key=row)


@ssh_router.delete(
    "/ssh/keys/{key_id}",
    response_model=SshKeyResponse,
    responses=_CHANGE_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "No such key."}},
    summary="Delete a permanent public key",
)
async def delete_ssh_key(
    key_id: str,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshKeyResponse:
    await _require_fresh_proof(request, current_user.username)
    if not key_id.isalnum() or len(key_id) != 16:
        raise _error(service.SshAccessError(404, "not_found", "No such key."))
    try:
        row = await service.delete_key(key_id)
    except service.SshAccessError as exc:
        raise await _refused(exc, current_user, request, "delete_key") from exc
    await _changed(
        request,
        current_user,
        "ssh_key_deleted",
        {"id": row["id"], "account": row["account"], "fingerprint": row["fingerprint"]},
        alert=_("{user} deleted an SSH key ({fingerprint}).").format(
            user=current_user.username, fingerprint=row["fingerprint"]
        ),
    )
    return SshKeyResponse(key=row)


@ssh_router.post(
    "/ssh/sessions",
    response_model=SshSessionResponse,
    responses=_CHANGE_RESPONSES
    | {
        403: {"model": ErrorEnvelope, "description": "Not from the admin zone."},
        422: {"model": ErrorEnvelope, "description": "Bad key or duration."},
    },
    summary="Sign a temporary session certificate",
)
async def post_ssh_session(
    body: SshSessionRequest,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshSessionResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        issued = await service.issue_session(
            account=body.account,
            minutes=body.minutes,
            public_key=body.public_key,
            client_ip=get_client_ip(request),
            actor=current_user.username,
        )
    except service.SshAccessError as exc:
        raise await _refused(exc, current_user, request, "session") from exc
    await _changed(
        request,
        current_user,
        "ssh_session_issued",
        {
            "serial": issued["serial"],
            "account": issued["account"],
            "source_address": issued["source_address"],
            "valid_before": issued["valid_before"],
        },
        alert=_(
            "{user} prepared a temporary SSH session for the {account} account "
            "from {address}."
        ).format(
            user=current_user.username,
            account=issued["account"],
            address=issued["source_address"],
        ),
    )
    return SshSessionResponse(**issued)


@ssh_router.delete(
    "/ssh/sessions/{serial}",
    response_model=SshOkResponse,
    responses=_CHANGE_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "No such session."}},
    summary="Revoke a temporary session",
)
async def delete_ssh_session(
    serial: int,
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshOkResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        record = await service.revoke_session(serial)
    except service.SshAccessError as exc:
        raise await _refused(exc, current_user, request, "revoke_session") from exc
    await _changed(
        request,
        current_user,
        "ssh_session_revoked",
        {"serial": serial, "account": record.get("account")},
        alert=_("{user} revoked a temporary SSH session.").format(
            user=current_user.username
        ),
    )
    return SshOkResponse()


@ssh_router.post(
    "/ssh/admin-password",
    response_model=SshPasswordResponse,
    responses=_CHANGE_RESPONSES,
    summary="Set a new doas password for the admin account",
)
async def post_ssh_admin_password(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshPasswordResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        password = await service.set_admin_password()
    except service.SshAccessError as exc:
        raise await _refused(exc, current_user, request, "admin_password") from exc
    await _changed(
        request,
        current_user,
        "ssh_admin_password_set",
        {"account": "admin"},
        alert=_("{user} set a new doas password for the SSH admin account.").format(
            user=current_user.username
        ),
    )
    return SshPasswordResponse(password=password)


@ssh_router.delete(
    "/ssh/admin-password",
    response_model=SshOkResponse,
    responses=_CHANGE_RESPONSES,
    summary="Take doas away from the admin account",
)
async def delete_ssh_admin_password(
    request: Request,
    current_user: User = Depends(require_roles(["admin"])),
) -> SshOkResponse:
    await _require_fresh_proof(request, current_user.username)
    try:
        await service.clear_admin_password()
    except service.SshAccessError as exc:
        raise await _refused(
            exc, current_user, request, "admin_password_clear"
        ) from exc
    await _changed(
        request,
        current_user,
        "ssh_admin_password_cleared",
        {"account": "admin"},
        alert=_(
            "{user} took root rights (doas) away from the SSH admin account."
        ).format(user=current_user.username),
    )
    return SshOkResponse()


__all__ = ["ssh_router"]
