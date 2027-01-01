#!/usr/bin/env python3

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, get_current_user_from_request, require_roles
from ...auth.dependencies import (
    require_admin,
    require_key_export_proof,
    verify_csrf_token_state_changing,
)
from ...auth.recovery import admin_recovery_manager
from ...core.database import db
from ...core.exceptions import (
    HTTPAuthenticationError,
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, AUTH_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import redis_rate_limiter
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...infrastructure.middleware.replay_protection import (
    require_verified_replay_headers,
)
from ...network.utilities import get_client_ip
from ..models.requests import AdminRecoveryRequest, AdminSeedGenerationRequest
from ._common import crud_endpoint, standard_response

_TYPED_HTTP_ERRORS = (
    HTTPAuthenticationError,
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPRateLimitError,
    HTTPValidationError,
)

_RECOVERY_MAX_ATTEMPTS = 3
_RECOVERY_LOCKOUT_TTL = 86400

recovery_router = APIRouter(
    tags=["Recovery"],
    dependencies=[Depends(require_admin)],
)
recovery_public_router = APIRouter(tags=["Recovery (Public)"])


class EmergencyRecoveryResponse(BaseModel):

    success: bool = True
    message: str = Field(description="Human-readable confirmation")
    next_step: str = Field(description="Localized instruction for the admin")
    login_url: str = "/auth/login"
    recovery_completed: bool = True
    withdrawal_pending: list[str] = Field(default_factory=list)


class VerifyAdminAccessResponse(BaseModel):

    admin_verified: bool = True
    user_id: str
    username: str
    roles: list[str]
    verified_at: str = Field(description="ISO 8601 UTC timestamp")


class RecoverySeedData(BaseModel):
    seed_words: list[str]
    instructions: str
    warning: str


class GenerateRecoverySeedResponse(BaseModel):

    success: bool = True
    message: str
    data: RecoverySeedData


@recovery_router.post(
    "/admin/generate-recovery-seed",
    response_model=GenerateRecoverySeedResponse,
    responses=AUTH_RESPONSES
    | {
        403: {
            "model": ErrorEnvelope,
            "description": "Admin role required or cross-account generation attempted.",
        },
    },
    status_code=status.HTTP_201_CREATED,
    summary="Generate 12-word recovery seed phrase for admin account",
)
@crud_endpoint("recovery seed", "generate")
async def generate_admin_recovery_seed(
    request: AdminSeedGenerationRequest,
    response: Response,
    current_user: User = Depends(require_key_export_proof),
    csrf_valid: bool = Depends(verify_csrf_token_state_changing),
    _replay: None = Depends(require_verified_replay_headers),
):
    if not current_user.is_admin():
        raise HTTPAuthorizationError(
            detail=_("Access denied - admin role required"),
        )

    if current_user.username != request.username:
        raise HTTPAuthorizationError(
            detail=_("Can only generate seed for your own account"),
        )

    seed_words, instructions = await admin_recovery_manager.generate_admin_seed_phrase(
        request.username
    )

    response.headers["Cache-Control"] = "no-store"
    return standard_response(
        message=_("Recovery seed phrase generated successfully"),
        data={
            "seed_words": seed_words,
            "instructions": instructions,
            "warning": "SAVE THESE WORDS IN A SECURE PLACE! This phrase can only be used ONCE!",
        },
    )


@recovery_router.get(
    "/verify-admin-access",
    response_model=VerifyAdminAccessResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="SECURITY FIX: Server-side admin access verification endpoint",
)
@crud_endpoint("admin access", "verify", audit_log=False)
async def verify_admin_access(current_user: User = Depends(require_roles(["admin"]))):

    if not current_user.is_active:
        raise HTTPAuthorizationError(detail=_("Account is not active"))

    if not current_user.is_admin():
        raise HTTPAuthorizationError(detail=_("Admin privileges required"))

    get_module_logger(__name__).info(
        f"Admin access verified for user: {current_user.username}"
    )

    return {
        "admin_verified": True,
        "user_id": current_user.username,
        "username": current_user.username,
        "roles": current_user.roles,
        "verified_at": datetime.now(UTC).isoformat(),
    }


async def _revoke_all_cert_bindings() -> int:
    from ...auth.recovery.withdrawal import revoke_certificate_bindings

    count, _ = await revoke_certificate_bindings()
    return count


async def _finish_emergency_recovery(
    username: str, client_ip: str | None, attempt_count: int
) -> EmergencyRecoveryResponse:
    from ...auth.recovery.withdrawal import prepare_withdrawal, run_withdrawal
    from ...infrastructure.notifications.dispatch import notify_admin_alert

    await prepare_withdrawal(username, database=db)
    result = await run_withdrawal(username, database=db)
    await audit_logger.log_security_event(
        event_type=(
            "admin_emergency_recovery_success"
            if result.complete
            else "admin_emergency_recovery_partial"
        ),
        username=username,
        ip_address=client_ip,
        details={
            "username": username,
            "attempt_count": attempt_count,
            "cert_bindings_revoked": result.cert_bindings_revoked,
            "withdrawal_pending": result.pending_channels,
        },
        severity="critical",
    )
    body = (
        "Certificate bindings, paired browsers, SSH access and unused admin "
        "enrolment links were withdrawn."
        if result.complete
        else "Access withdrawal is incomplete and will be retried automatically. "
        "Some previously granted access may still work."
    )
    await notify_admin_alert(
        "emergency_recovery",
        event_key=username,
        title="Emergency recovery used",
        body=f"The recovery phrase of {username} was used from {client_ip}. {body}",
        severity="critical",
        url="/admin/audit-logs",
    )
    return EmergencyRecoveryResponse(
        success=result.complete,
        recovery_completed=True,
        withdrawal_pending=result.pending_channels,
        message=(
            _("Administrator account recovery completed successfully")
            if result.complete
            else _(
                "Account recovered, but access withdrawal is incomplete. "
                "Some previous access may still work. Automatic retries are pending."
            )
        ),
        next_step=_("Go to login page and configure new device"),
    )


async def _audit_recovery_rejection(
    username: str, client_ip: str | None, attempt_count: int, reason: str
) -> None:
    details: dict[str, object] = {
        "username": username,
        "attempt_count": attempt_count,
        "failure_reason": reason,
    }
    if client_ip:
        details["ip_address"] = client_ip
    await audit_logger.log_security_event(
        event_type="admin_emergency_recovery_failed",
        username=username,
        ip_address=client_ip,
        details=details,
        severity="critical",
    )


async def _check_recovery_limit(username: str, client_ip: str | None) -> int:
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin_recovery:{username}",
        max_requests=_RECOVERY_MAX_ATTEMPTS,
        window_seconds=_RECOVERY_LOCKOUT_TTL,
    )
    attempt_count = int(rate_info.get("current_count", 0))
    get_module_logger(__name__).warning(
        "Admin recovery attempt for user: %s, attempts: %s", username, attempt_count
    )
    if rate_status != RateLimitStatus.ALLOWED:
        await _audit_recovery_rejection(
            username, client_ip, attempt_count, "rate_limit"
        )
        raise HTTPRateLimitError(
            detail=_("Too many recovery attempts. Try again in 24 hours.")
        )
    return attempt_count


async def _validate_recovery_request(
    request: AdminRecoveryRequest, client_ip: str | None, attempt_count: int
) -> None:
    if not request.seed_hash or len(request.seed_hash) != 64:
        await _audit_recovery_rejection(
            request.username, client_ip, attempt_count, "invalid_hash_length"
        )
        raise HTTPValidationError(detail=_("Invalid recovery format"))
    try:
        int(request.seed_hash, 16)
    except ValueError as exc:
        await _audit_recovery_rejection(
            request.username, client_ip, attempt_count, "non_hex_hash"
        )
        raise HTTPValidationError(detail=_("Invalid recovery format")) from exc
    user_data = await db.get_user_safe(request.username)
    reason = "user_not_found" if not user_data else "not_admin"
    if not user_data or not User(**user_data).is_admin():
        await _audit_recovery_rejection(
            request.username, client_ip, attempt_count, reason
        )
        raise HTTPValidationError(detail=_("Invalid recovery request"))


@recovery_public_router.post(
    "/admin/emergency-recovery",
    response_model=EmergencyRecoveryResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Invalid recovery phrase."},
        403: {
            "model": ErrorEnvelope,
            "description": "Origin / Sec-Fetch-Site gate failed.",
        },
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid recovery format or opaque business-rule rejection.",
        },
        429: {
            "model": ErrorEnvelope,
            "description": "Rate limited — too many recovery attempts.",
        },
        500: {"model": ErrorEnvelope, "description": "Recovery subsystem error."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Emergency admin account recovery using a 12-word seed phrase",
)
async def emergency_admin_recovery(
    request: AdminRecoveryRequest,
    http_request: Request,
):
    client_ip = (
        get_client_ip(http_request) if http_request and http_request.client else None
    )
    base_details: dict[str, object] = {"username": request.username}
    if client_ip:
        base_details["ip_address"] = client_ip

    try:
        attempt_count = await _check_recovery_limit(request.username, client_ip)
        await _validate_recovery_request(request, client_ip, attempt_count)

        recovery_success = await admin_recovery_manager.process_admin_recovery_hash(
            request.username, request.seed_hash
        )

        if recovery_success:
            return await _finish_emergency_recovery(
                request.username, client_ip, attempt_count
            )
        await audit_logger.log_security_event(
            event_type="admin_emergency_recovery_failed",
            username=request.username,
            ip_address=client_ip,
            details={
                **base_details,
                "attempt_count": attempt_count,
                "failure_reason": "invalid_seed",
            },
            severity="critical",
        )
        raise HTTPAuthenticationError(detail=_("Invalid recovery phrase"))

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in emergency admin recovery: {e}", exc_info=True
        )
        await audit_logger.log_security_event(
            event_type="admin_emergency_recovery_failed",
            username=request.username,
            ip_address=client_ip,
            details={**base_details, "failure_reason": "internal_error"},
            severity="critical",
        )
        raise HTTPInternalError(detail=_("Error during account recovery")) from e
