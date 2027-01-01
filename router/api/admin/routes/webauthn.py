#!/usr/bin/env python3

import time
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from api.i18n import _

from ...auth import User, get_current_user_from_request, webauthn_manager
from ...auth.credentials import credential_manager
from ...auth.dependencies import (
    require_admin,
    require_new_passkey_proof,
    verify_csrf_token_state_changing,
)
from ...auth.fresh_proof import has_fresh_proof
from ...auth.services import member_enrolment
from ...auth.webauthn import WebAuthnRegistrationResponse
from ...core.exceptions import (
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from ...infrastructure.errors.envelope import ErrorEnvelope
from ...infrastructure.errors.responses import AUTH_RESPONSES
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ...infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ...network.utilities import get_client_ip
from ..models.requests import AdminPasskeyClientErrorRequest, WebAuthnSetupRequest
from ..models.responses import (
    SimpleSuccessResponse,
    WebAuthnCredentialsListResponse,
    WebAuthnRegisterBeginResponse,
    WebAuthnRegisterCompleteResponse,
)
from ._common import crud_endpoint, standard_response

webauthn_router = APIRouter(
    tags=["WebAuthn"],
    dependencies=[Depends(require_admin)],
)


@webauthn_router.post(
    "/webauthn/client-error",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=AUTH_RESPONSES,
    summary="Record a passkey ceremony that failed in the browser",
)
async def report_webauthn_client_error(
    report: AdminPasskeyClientErrorRequest,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> Response:
    try:
        get_module_logger(__name__).warning(
            f"Admin passkey client failure for {current_user.username}: "
            f"phase={report.phase} name={report.error_name} "
            f"message={report.error_message!r} host={report.page_host!r} "
            f"rp_id={report.rp_id!r} elapsed_ms={report.elapsed_ms} "
            f"capabilities={report.client_capabilities} platform={report.platform!r}"
        )
        await audit_logger.log_security_event(
            event_type="admin_passkey_client_failure",
            username=current_user.username,
            details={"success": False, **report.model_dump()},
            severity="medium",
        )
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"passkey client-error report failed: {exc}")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@webauthn_router.post(
    "/webauthn/register/begin",
    response_model=WebAuthnRegisterBeginResponse,
    responses=AUTH_RESPONSES,
    summary="Begin WebAuthn credential registration",
    status_code=status.HTTP_201_CREATED,
)
@crud_endpoint("WebAuthn registration", "begin")
async def begin_webauthn_registration(
    request: WebAuthnSetupRequest,
    current_user: User = Depends(require_new_passkey_proof),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    options = await webauthn_manager.generate_registration_options(current_user)

    await audit_logger.log_security_event(
        event_type="passkey_registration_started",
        username=current_user.username,
        details={"credential_name": request.credential_name},
        severity="low",
    )

    return standard_response(options=options, credential_name=request.credential_name)


@webauthn_router.post(
    "/webauthn/register/complete",
    response_model=WebAuthnRegisterCompleteResponse,
    responses=AUTH_RESPONSES
    | {
        422: {
            "model": ErrorEnvelope,
            "description": "Registration response failed schema validation.",
        }
    },
    summary="Complete WebAuthn credential registration",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("WebAuthn registration", "complete")
async def complete_webauthn_registration(
    http_request: Request,
    registration_response: dict = Body(...),
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    rate_status, rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"webauthn_register_complete:{current_user.username}",
        max_requests=10,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        remaining = max(1, int(rate_info.get("reset_at", 0) - time.time()))
        raise HTTPRateLimitError(
            detail=_(
                "Rate limited. Please wait %(remaining)ss before retrying registration."
            )
            % {"remaining": remaining},
        )

    _log = get_module_logger(__name__)
    try:
        response = WebAuthnRegistrationResponse(**registration_response)
    except Exception as e:
        _log.error(
            f"WebAuthn registration response parsing failed: {e}. "
            f"Keys received: {list(registration_response.keys())}",
            exc_info=True,
        )
        await audit_logger.log_security_event(
            event_type="passkey_registration_failed",
            username=current_user.username,
            details={"reason": "schema_validation", "error": str(e)},
            severity="medium",
        )
        raise HTTPValidationError(
            detail=_("Invalid registration response: %(e)s") % {"e": e},
        ) from e
    credential_name = registration_response.get(
        "credential_name", "Biometric Authenticator"
    )
    device_name = registration_response.get("device_name", credential_name)
    device_type = registration_response.get("device_type", "desktop")

    credential = await webauthn_manager.verify_registration(
        current_user,
        response,
        credential_name,
        device_name=device_name,
        device_type=device_type,
        device_mac=await _caller_mac(http_request),
    )

    try:
        await credential_manager.sync_registered_credential(
            username=current_user.username,
            credential=credential,
        )
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Failed to sync credential to credential_manager: {e}", exc_info=True
        )

    await audit_logger.log_security_event(
        event_type="passkey_registered",
        username=current_user.username,
        details={
            "credential_id": credential.credential_id,
            "credential_name": credential.name,
            "device_name": credential.device_name,
            "device_type": credential.device_type,
            "aaguid": getattr(credential, "aaguid", None),
            "authenticator_attachment": getattr(
                credential, "authenticator_attachment", None
            ),
            "transports": getattr(credential, "transports", None),
        },
        severity="high",
    )

    return standard_response(
        message=_("Biometric authentication setup successful"),
        credential={
            "id": credential.credential_id,
            "name": credential.name,
            "device_name": credential.device_name,
            "device_type": credential.device_type,
            "created_at": credential.created_at.isoformat(),
        },
    )


@webauthn_router.get(
    "/webauthn/credentials",
    response_model=WebAuthnCredentialsListResponse,
    responses=AUTH_RESPONSES,
    summary="List caller's WebAuthn credentials",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("WebAuthn credentials", "list", audit_log=False)
async def list_webauthn_credentials(
    current_user: User = Depends(get_current_user_from_request),
):
    credentials = await webauthn_manager.list_user_credentials(current_user)

    return {"credentials": credentials, "count": len(credentials)}


@webauthn_router.delete(
    "/webauthn/credentials/{credential_id}",
    response_model=SimpleSuccessResponse,
    responses=AUTH_RESPONSES
    | {404: {"model": ErrorEnvelope, "description": "Credential not found."}},
    summary="Revoke a WebAuthn credential",
    status_code=status.HTTP_200_OK,
)
@crud_endpoint("WebAuthn credential", "revoke")
async def revoke_webauthn_credential(
    credential_id: str,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
):
    success = await webauthn_manager.revoke_credential(current_user, credential_id)

    if not success:
        await audit_logger.log_security_event(
            event_type="passkey_revocation_failed",
            username=current_user.username,
            details={"credential_id": credential_id, "reason": "not_found"},
            severity="medium",
        )
        raise HTTPNotFoundError(detail=_("Credential not found"))

    await audit_logger.log_security_event(
        event_type="passkey_revoked",
        username=current_user.username,
        details={"credential_id": credential_id},
        severity="high",
    )

    return standard_response(message=_("Credential revoked successfully"))


async def _caller_mac(request: Request) -> str | None:
    from ...network.infrastructure.lease_lookup import resolve_mac_from_ip

    try:
        return await resolve_mac_from_ip(get_client_ip(request))
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(f"caller MAC lookup failed: {exc}")
        return None


_DEVICE_LINK_LIMIT = (10, 3600)


class EnrolDevice(BaseModel):

    mac: str
    name: str
    zone: str | None = None
    zone_name: str | None = None
    online: bool = False
    icon: str | None = None
    eligible: bool
    reason: str | None = Field(
        default=None,
        description="not_admin_zone | offline | this_device when not eligible.",
    )


class EnrolDevicesResponse(BaseModel):

    devices: list[EnrolDevice] = Field(default_factory=list)
    ttl_seconds: int


class DeviceEnrolLinkRequest(BaseModel):

    mac: str = Field(min_length=11, max_length=17)


class DeviceEnrolLinkResponse(BaseModel):

    enrol_url: str
    enrol_guided_url: str
    expires_at: str
    device_name: str


def _device_view(device: dict[str, Any], caller_ip: str) -> EnrolDevice:
    reason = None
    if device.get("zone") != member_enrolment.ADMIN_ZONE_ID:
        reason = "not_admin_zone"
    elif not device.get("ip"):
        reason = "offline"
    elif device.get("ip") == caller_ip:
        reason = "this_device"
    return EnrolDevice(
        mac=str(device.get("mac")),
        name=str(device.get("name") or device.get("mac")),
        zone=device.get("zone"),
        zone_name=device.get("zone_name"),
        online=bool(device.get("online")),
        icon=device.get("icon"),
        eligible=reason is None,
        reason=reason,
    )


@webauthn_router.get(
    "/webauthn/enrol-devices",
    response_model=EnrolDevicesResponse,
    responses=AUTH_RESPONSES,
    summary="The caller's own devices that can take a passkey from a setup code",
)
async def list_enrol_devices(
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
) -> EnrolDevicesResponse:
    caller_ip = get_client_ip(request)
    devices = await member_enrolment.admin_device_facts(
        current_user.username, caller_ip
    )
    views = [_device_view(d, caller_ip) for d in devices]
    views.sort(key=lambda v: (not v.eligible, v.name.lower()))
    return EnrolDevicesResponse(
        devices=views, ttl_seconds=member_enrolment.admin_device_enrol_ttl_seconds()
    )


@webauthn_router.post(
    "/webauthn/device-enrol-link",
    response_model=DeviceEnrolLinkResponse,
    responses=AUTH_RESPONSES
    | {
        409: {
            "model": ErrorEnvelope,
            "description": "The device is not yours, not in the admin zone or offline.",
        }
    },
    summary="Setup code that puts a passkey of the caller on one of their devices",
    status_code=status.HTTP_201_CREATED,
)
async def create_device_enrol_link(
    request: Request,
    body: DeviceEnrolLinkRequest,
    current_user: User = Depends(get_current_user_from_request),
    _csrf: bool = Depends(verify_csrf_token_state_changing),
) -> DeviceEnrolLinkResponse:
    username = current_user.username
    if not await has_fresh_proof(request, username):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "message": _(
                    "Confirm it is you (passkey sign-in within the last 5 minutes, "
                    "or the admin certificate) before adding a passkey on another "
                    "device."
                ),
                "step_up_required": True,
                "return_to": "/admin/credentials",
                "username": username,
            },
        )
    rate_status, _info = await redis_rate_limiter.check_rate_limit(
        identifier=f"admin_device_enrol_link:{username}",
        max_requests=_DEVICE_LINK_LIMIT[0],
        window_seconds=_DEVICE_LINK_LIMIT[1],
    )
    if rate_status != RateLimitStatus.ALLOWED:
        raise HTTPRateLimitError(detail=_("Too many setup codes. Try again later."))

    caller_ip = get_client_ip(request)
    wanted = member_enrolment.normalise_mac(body.mac)
    devices = await member_enrolment.admin_device_facts(username, caller_ip)
    device = next((d for d in devices if wanted and d.get("mac") == wanted), None)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": _("This device is not one of yours."),
                "reason": "not_owned",
            },
        )
    view = _device_view(device, caller_ip)
    if not view.eligible:
        messages = {
            "not_admin_zone": _(
                "Move the device to the admin zone first (Devices page)."
            ),
            "offline": _("The device is not connected to the router right now."),
            "this_device": _(
                "This is the device you are using. Add the passkey here instead."
            ),
        }
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": messages.get(view.reason or "", ""),
                "reason": view.reason,
            },
        )
    try:
        token, expires_at = await member_enrolment.issue_for_admin_device(
            username, view.mac, issued_by=username, device_name=view.name
        )
    except member_enrolment.EnrolmentRefused as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": _("A setup code cannot be made now."),
                "reason": str(exc),
            },
        ) from exc

    await audit_logger.log_security_event(
        event_type="admin_device_enrol_link_issued",
        username=username,
        details={
            "device_mac": view.mac,
            "device_name": view.name,
            "expires_at": expires_at.isoformat(),
            "ip": caller_ip,
        },
        severity="high",
    )
    return DeviceEnrolLinkResponse(
        enrol_url=member_enrolment.enrol_url(token),
        enrol_guided_url=member_enrolment.guided_enrol_url(token),
        expires_at=expires_at.isoformat(),
        device_name=view.name,
    )
