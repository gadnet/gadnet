#!/usr/bin/env python3
# pylint: disable=no-self-argument

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPBearer
from pydantic import BaseModel, Field, field_validator

from api.i18n import _

from ...core.database import db
from ...core.exceptions import (
    HTTPAuthorizationError,
    HTTPGoneError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors import ADMIN_RESPONSES, AUTH_RESPONSES, PUBLIC_RESPONSES
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.validation.validation_utils import ValidationUtils
from ...network.utilities import get_client_ip
from ...security.emergency_access import emergency_access
from ...security.manager import security_manager
from ..dependencies import (
    require_admin,
    require_super_admin,
    verify_csrf_token,
)

_TYPED_HTTP_ERRORS = (
    HTTPAuthorizationError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)

router = APIRouter(prefix="/auth/emergency", tags=["emergency_access"])
security = HTTPBearer()


def _is_super_admin(user: Any) -> bool:
    return getattr(user, "is_super_admin", False) is True or "super_admin" in getattr(
        user, "roles", ()
    )


class EmergencyAccessRequest(BaseModel):

    admin_id: str = Field(..., min_length=3, max_length=50)
    access_type: str = Field(
        ..., pattern="^(certificate|time_window|recovery_code|console)$"
    )
    certificate_fingerprint: str | None = Field(None, min_length=32, max_length=128)
    recovery_code: str | None = Field(None, min_length=10, max_length=50)
    reason: str = Field(..., min_length=5, max_length=200)

    @field_validator("admin_id", mode="before")
    def validate_admin_id(cls, v):
        if not ValidationUtils.validate_username(v):
            raise ValueError("Invalid admin ID format")
        return v

    @field_validator("certificate_fingerprint", mode="before")
    def validate_certificate_fingerprint(cls, v):
        if v and not ValidationUtils.validate_session_token(v):
            raise ValueError("Invalid certificate fingerprint format")
        return v

    @field_validator("recovery_code", mode="before")
    def validate_recovery_code(cls, v):
        if v and (len(v) < 10 or not v.replace("-", "").isalnum()):
            raise ValueError("Invalid recovery code format")
        return v


class EmergencySessionResponse(BaseModel):

    session_id: str
    admin_id: str
    access_type: str
    expires_at: str
    time_remaining_seconds: int
    restricted_permissions: list[str]
    emergency_message: str


class EmergencyStatusResponse(BaseModel):

    admin_id: str
    daily_usage: int
    daily_limit: int
    remaining_uses: int
    time_window_available: bool
    is_locked: bool
    lock_reason: str | None
    recovery_codes_available: int
    certificates_available: int


async def get_client_info(request: Request) -> tuple[str, str]:
    client_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "Unknown")
    return client_ip, user_agent


async def audit_emergency_request(
    action: str,
    admin_id: str,
    success: bool,
    request: Request,
    details: dict[str, Any] | None = None,
) -> None:
    client_ip, user_agent = await get_client_info(request)

    audit_details = {
        "action": action,
        "admin_id": admin_id,
        "success": success,
        "client_ip": client_ip,
        "user_agent": user_agent,
        "timestamp": datetime.now(UTC).isoformat(),
    }

    if details:
        audit_details.update(details)

    severity = "high" if not success else "medium"
    await audit_logger.log_security_event(
        event_type="emergency_access_attempt",
        username=admin_id,
        ip_address=client_ip,
        details=audit_details,
        severity=severity,
    )


@router.post(
    "/request",
    response_model=EmergencySessionResponse,
    responses=PUBLIC_RESPONSES
    | {
        403: {"model": ErrorEnvelope, "description": "Admin not eligible / locked."},
        500: {"model": ErrorEnvelope, "description": "Emergency subsystem error."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Request emergency admin access",
)
async def request_emergency_access(
    request_data: EmergencyAccessRequest,
    request: Request,
    response: Response,
    csrf_valid: bool = Depends(verify_csrf_token),
) -> EmergencySessionResponse:
    del request_data, request, response, csrf_valid
    raise HTTPGoneError(
        detail=_(
            "Emergency sessions are no longer issued here. "
            "Use /auth/emergency-recovery with your recovery phrase."
        ),
    )


@router.get(
    "/status/{admin_id}",
    response_model=EmergencyStatusResponse,
    responses=AUTH_RESPONSES
    | {
        403: {
            "model": ErrorEnvelope,
            "description": "Not your status and not super admin.",
        },
        500: {"model": ErrorEnvelope, "description": "Emergency subsystem error."},
    },
    status_code=status.HTTP_200_OK,
    summary="Get emergency access status for admin",
)
async def get_emergency_status(
    admin_id: str, request: Request, current_user=Depends(require_admin)
) -> EmergencyStatusResponse:
    try:
        if current_user.username != admin_id and not _is_super_admin(current_user):
            raise HTTPAuthorizationError(
                detail=_("Insufficient permissions to check emergency status"),
            )

        status = await security_manager.get_admin_emergency_status(admin_id)

        if "error" in status:
            raise HTTPInternalError(
                detail=_("Unable to retrieve emergency status"),
            )

        try:
            user_data = await db.get_user_safe(admin_id)
            if user_data and isinstance(user_data, dict):
                recovery_codes = user_data.get("recovery_codes", [])
                recovery_codes_available = sum(
                    1 for code in recovery_codes if not code.get("used", False)
                )

                certificate_serials = user_data.get("certificate_serials", [])
                certificates_available = (
                    len(certificate_serials) if certificate_serials else 0
                )
            else:
                recovery_codes_available = 0
                certificates_available = 0
        except Exception as count_err:
            get_module_logger(__name__).warning(
                f"Error counting recovery methods: {count_err}"
            )
            recovery_codes_available = 0
            certificates_available = 0

        return EmergencyStatusResponse(
            admin_id=status["admin_id"],
            daily_usage=status["daily_usage"],
            daily_limit=status["daily_limit"],
            remaining_uses=status["remaining_uses"],
            time_window_available=status["time_window_available"],
            is_locked=status["is_locked"],
            lock_reason=status.get("lock_reason"),
            recovery_codes_available=recovery_codes_available,
            certificates_available=certificates_available,
        )

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Emergency status error: {e}")
        raise HTTPInternalError(
            detail=_("Unable to retrieve emergency status"),
        ) from e


@router.post(
    "/validate/{session_id}",
    response_model=dict,
    responses=PUBLIC_RESPONSES
    | {
        404: {"model": ErrorEnvelope, "description": "Session not found or expired."},
        500: {"model": ErrorEnvelope, "description": "Emergency subsystem error."},
    },
    status_code=status.HTTP_200_OK,
    summary="Validate emergency session",
)
async def validate_emergency_session(
    session_id: str,
    request: Request,
    csrf_valid: bool = Depends(verify_csrf_token),
) -> dict[str, Any]:
    try:
        if not ValidationUtils.validate_session_token(session_id):
            raise HTTPValidationError(detail=_("Invalid session ID format"))

        session_info = await security_manager.validate_emergency_admin_session(
            session_id
        )

        if not session_info:
            raise HTTPNotFoundError(
                detail=_("Emergency session not found or expired"),
            )

        client_ip, _user_agent = await get_client_info(request)
        await audit_logger.log_security_event(
            event_type="emergency_session_validated",
            username=session_info["admin_id"],
            ip_address=client_ip,
            details={
                "session_id_prefix": session_id[:8],
                "time_remaining": session_info["time_remaining"],
            },
            severity="LOW",
        )

        return {"valid": True, "session_info": session_info}

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Emergency session validation error: {e}")
        raise HTTPInternalError(detail=_("Session validation failed")) from e


@router.post(
    "/extend/{session_id}",
    response_model=dict,
    responses=AUTH_RESPONSES
    | {
        403: {"model": ErrorEnvelope, "description": "Not session owner."},
        422: {
            "model": ErrorEnvelope,
            "description": "Invalid session ID or extension limit reached.",
        },
        500: {"model": ErrorEnvelope, "description": "Emergency subsystem error."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Extend emergency session",
)
async def extend_emergency_session(
    session_id: str,
    request: Request,
    current_user=Depends(require_admin),
    csrf_valid: bool = Depends(verify_csrf_token),
) -> dict[str, Any]:
    try:
        if not ValidationUtils.validate_session_token(session_id):
            raise HTTPValidationError(detail=_("Invalid session ID format"))

        session_info = await security_manager.validate_emergency_admin_session(
            session_id
        )
        if not session_info or session_info["admin_id"] != current_user.username:
            raise HTTPAuthorizationError(
                detail=_("Permission denied: Not session owner"),
            )

        success = await emergency_access.extend_emergency_session(session_id, 15)

        if not success:
            raise HTTPValidationError(
                detail=_(
                    "Unable to extend session: Maximum extensions reached or session expired"
                ),
            )

        client_ip, _user_agent = await get_client_info(request)
        await audit_logger.log_security_event(
            event_type="emergency_session_extended",
            username=current_user.username,
            ip_address=client_ip,
            details={"session_id_prefix": session_id[:8]},
            severity="MEDIUM",
        )

        return {
            "success": True,
            "message": "Emergency session extended by 15 minutes",
            "new_expires_at": (datetime.now(UTC).isoformat()),
        }

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Emergency session extension error: {e}")
        raise HTTPInternalError(detail=_("Session extension failed")) from e


@router.post(
    "/terminate/{session_id}",
    response_model=dict,
    responses=AUTH_RESPONSES
    | {
        403: {
            "model": ErrorEnvelope,
            "description": "Cannot terminate: not owner and not super admin.",
        },
        422: {"model": ErrorEnvelope, "description": "Invalid session ID format."},
        500: {"model": ErrorEnvelope, "description": "Emergency subsystem error."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Terminate emergency session",
)
async def terminate_emergency_session(
    session_id: str,
    request: Request,
    current_user=Depends(require_admin),
    csrf_valid: bool = Depends(verify_csrf_token),
) -> dict[str, Any]:
    try:
        if not ValidationUtils.validate_session_token(session_id):
            raise HTTPValidationError(detail=_("Invalid session ID format"))

        session_info = await security_manager.validate_emergency_admin_session(
            session_id
        )
        if session_info:
            if current_user.username != session_info[
                "admin_id"
            ] and not _is_super_admin(current_user):
                raise HTTPAuthorizationError(
                    detail=_("Permission denied: Cannot terminate this session"),
                )

        success = await emergency_access.terminate_emergency_session(
            session_id, f"terminated_by_{current_user.username}"
        )

        client_ip, _user_agent = await get_client_info(request)
        await audit_logger.log_security_event(
            event_type="emergency_session_terminated",
            username=current_user.username,
            ip_address=client_ip,
            details={
                "session_id_prefix": session_id[:8],
                "terminated_by": current_user.username,
            },
            severity="LOW",
        )

        return {"success": success, "message": "Emergency session terminated"}

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Emergency session termination error: {e}")
        raise HTTPInternalError(detail=_("Session termination failed")) from e


@router.post(
    "/generate-recovery-codes/{admin_id}",
    response_model=dict,
    responses=ADMIN_RESPONSES
    | {
        404: {
            "model": ErrorEnvelope,
            "description": "Target admin not found or inactive.",
        },
        500: {
            "model": ErrorEnvelope,
            "description": "Failed to generate recovery codes.",
        },
    },
    status_code=status.HTTP_201_CREATED,
    summary="Generate new recovery codes for admin",
)
async def generate_recovery_codes(
    admin_id: str,
    request: Request,
    current_user=Depends(require_super_admin),
    csrf_valid: bool = Depends(verify_csrf_token),
) -> dict[str, Any]:
    try:
        if not _is_super_admin(current_user):
            raise HTTPAuthorizationError(
                detail=_("Insufficient permissions: Super admin required"),
            )

        admin_valid = await security_manager._verify_admin_status(admin_id)
        if not admin_valid:
            raise HTTPNotFoundError(detail=_("Admin not found or inactive"))

        recovery_codes = await emergency_access.generate_recovery_codes(admin_id, 10)

        if not recovery_codes:
            raise HTTPInternalError(
                detail=_("Failed to generate recovery codes"),
            )

        client_ip, _user_agent = await get_client_info(request)
        await audit_logger.log_security_event(
            event_type="recovery_codes_generated",
            username=current_user.username,
            ip_address=client_ip,
            details={
                "target_admin": admin_id,
                "codes_count": len(recovery_codes),
                "generated_by": current_user.username,
            },
            severity="high",
        )

        return {
            "success": True,
            "admin_id": admin_id,
            "recovery_codes": recovery_codes,
            "expires_in_days": 30,
            "warning": "Store these codes securely. They will not be shown again.",
        }

    except (HTTPException, *_TYPED_HTTP_ERRORS):
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Recovery codes generation error: {e}")
        raise HTTPInternalError(
            detail=_("Recovery codes generation failed"),
        ) from e
