#!/usr/bin/env python3

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, Form, Request, Response, status

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.exceptions import (
    HTTPAuthenticationError,
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
    ValidationError,
)
from ...devices import device_ownership_manager
from ...i18n import _
from ...infrastructure.errors.responses import (
    ADMIN_RESPONSES,
    AUTH_RESPONSES,
    PUBLIC_RESPONSES,
)
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from ...network.utilities import get_client_ip
from ..dependencies import (
    User,
    get_current_user_from_request,
    require_admin,
    verify_csrf_token_state_changing,
)
from ..models import (
    UserContextHeartbeatRequest,
    UserContextLoginRequest,
    UserContextLogoutRequest,
    UserSessionPolicy,
)
from ..schemas import (
    CreatePolicyRequest,
    CreatePolicyResponse,
    DeletePolicyResponse,
    GetPolicyResponse,
    HolidaysResponse,
    ListPoliciesResponse,
    PasskeyChallengeResponse,
    PasskeyVerifyRequest,
    ScheduleTemplatesResponse,
    UpdatePolicyResponse,
    UserContextHeartbeatResponse,
    UserContextLoginResponse,
    UserContextLogoutResponse,
    UserContextSessionInfo,
    UserContextStatusResponse,
)
from .auth import user_context_authenticator

if TYPE_CHECKING:
    from ...infrastructure.logging.audit_logger import AuditLogger

user_context_router = APIRouter(prefix="/auth/user-context", tags=["user-context-auth"])

policy_router = APIRouter(
    prefix="/admin/session-policies",
    tags=["session-policies"],
    dependencies=[
        Depends(require_admin),
        Depends(verify_csrf_token_state_changing),
    ],
)

def _session_ip(request: Request, supplied: str | None) -> str:
    client_ip = get_client_ip(request)
    if supplied and supplied != client_ip:
        get_module_logger(__name__).warning(
            "user-context login: ignoring supplied ip_address %r, using %s",
            supplied[:64],
            client_ip,
        )
    return client_ip


@user_context_router.post(
    "/login",
    response_model=UserContextLoginResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="User context login endpoint",
)
async def user_context_login(
    request: Request, login_request: UserContextLoginRequest
) -> UserContextLoginResponse:
    try:
        login_request.ip_address = _session_ip(request, login_request.ip_address)

        success, message, session = (
            await user_context_authenticator.authenticate_user_context(login_request)
        )

        if not success:
            get_module_logger(__name__).warning(
                f"User context login failed for {login_request.username}@{login_request.device_mac}: {message}"
            )
            raise HTTPAuthenticationError(detail=message)

        return UserContextLoginResponse(
            success=True,
            message=message,
            session=UserContextSessionInfo(
                session_id=session.session_id,
                username=session.username,
                zone=session.zone,
                expires_at=(
                    session.expires_at.isoformat() if session.expires_at else None
                ),
                login_time=session.login_time.isoformat(),
            ),
        )

    except HTTPAuthenticationError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in user context login: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Login error")) from e


async def _limit_certificate_login(client_ip: str) -> None:
    from ...infrastructure.middleware.rate_limiting import (
        RateLimitStatus,
        check_auth_rate_limit,
    )

    rate_status, rate_details = await check_auth_rate_limit(
        identifier=client_ip, limit=5, window_seconds=300
    )

    if rate_status == RateLimitStatus.LIMITED:
        get_module_logger(__name__).warning(
            f"Rate limit exceeded for certificate login from {client_ip}"
        )
        raise HTTPRateLimitError(
            detail=_("Too many authentication attempts. Please try again later."),
            headers={"Retry-After": str(rate_details.get("retry_after", 300))},
        )


async def _verify_certificate_login_device(device_mac: str, client_ip: str) -> None:
    pending_key = f"captive_portal:pending:{device_mac}"
    pending_data = await db.get(pending_key)

    if not pending_data:
        get_module_logger(__name__).warning(
            f"MAC {device_mac} not found in pending devices - not registered via DHCP"
        )
        raise HTTPAuthorizationError(
            detail=_(
                "Device not registered. Please connect to WiFi and wait for DHCP registration."
            ),
        )

    registered_ip = pending_data.get("ip_address")
    if registered_ip != client_ip:
        get_module_logger(__name__).warning(
            f"IP mismatch for MAC {device_mac}: registered={registered_ip}, request={client_ip}"
        )
        raise HTTPAuthorizationError(
            detail=_("IP address mismatch. Possible MAC spoofing attempt."),
        )


async def _verify_certificate_login_pin(
    cert_pem: str, cert_pin: str, client_ip: str
) -> str | None:
    from cryptography import x509

    from ..services.pin_validator import pin_validator

    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        cert_serial = str(cert.serial_number)
    except Exception as cert_error:
        get_module_logger(__name__).warning(
            f"Invalid certificate from {client_ip}: {cert_error}"
        )
        raise HTTPValidationError(
            detail=_("Invalid certificate format"),
        ) from cert_error

    result = await pin_validator.validate_certificate_pin(
        identifier=cert_serial,
        entered_pin=cert_pin,
        client_ip=client_ip,
        identifier_type="cert",
        caller_bound=False,
    )
    if result.is_locked:
        raise HTTPRateLimitError(
            detail=_("Too many failed PIN attempts"),
            headers={"Retry-After": str(result.remaining_seconds)},
        )
    if not result.is_valid:
        if result.error_message == "Certificate not found or PIN not configured":
            raise HTTPAuthenticationError(
                detail=_("Certificate not registered or PIN not set")
            )
        raise HTTPAuthenticationError(detail=_("Invalid certificate PIN"))
    return result.username


@user_context_router.post(
    "/login-certificate",
    response_model=UserContextLoginResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="User context login with X.509 client certificate + PIN (2FA)",
)
async def user_context_login_certificate(
    request: Request,
    cert_pem: str = Form(..., description="Client certificate in PEM format"),
    cert_pin: str = Form(
        ...,
        min_length=4,
        max_length=8,
        pattern=r"^\d{4,8}$",
        description="Certificate PIN (4-8 digits)",
    ),
    device_mac: str = Form(..., pattern=r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$"),
    ip_address: str | None = Form(None),
) -> UserContextLoginResponse:
    try:
        client_ip = get_client_ip(request)
        await _limit_certificate_login(client_ip)
        ip_address = _session_ip(request, ip_address)
        await _verify_certificate_login_device(device_mac, client_ip)
        username = await _verify_certificate_login_pin(cert_pem, cert_pin, client_ip)

        success, message, session = (
            await user_context_authenticator.authenticate_with_certificate(
                cert_pem=cert_pem, device_mac=device_mac, ip_address=ip_address
            )
        )

        if not success:
            get_module_logger(__name__).warning(
                f"Certificate login failed for MAC {device_mac}: {message}"
            )
            raise HTTPAuthenticationError(detail=message)

        get_module_logger(__name__).info(
            f"Certificate + PIN login successful for {username} from {client_ip}"
        )

        return UserContextLoginResponse(
            success=True,
            message=message,
            session=UserContextSessionInfo(
                session_id=session.session_id,
                username=session.username,
                zone=session.zone,
                expires_at=(
                    session.expires_at.isoformat() if session.expires_at else None
                ),
                login_time=session.login_time.isoformat(),
            ),
        )

    except (
        HTTPRateLimitError,
        HTTPAuthorizationError,
        HTTPValidationError,
        HTTPAuthenticationError,
    ):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in certificate login: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Certificate login error")) from e


@user_context_router.post(
    "/passkey-challenge",
    response_model=PasskeyChallengeResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Generate WebAuthn challenge for user-context passkey login",
)
async def user_context_passkey_challenge(request: Request, response: Response):
    try:
        from ..webauthn.manager import webauthn_manager

        from ..webauthn.utils import issue_ceremony_cookie

        options = await webauthn_manager.generate_authentication_options(
            username=None, ceremony_binding=issue_ceremony_cookie(response)
        )

        return options

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error generating passkey challenge: {e}", exc_info=True
        )
        raise HTTPInternalError(
            detail=_("Failed to generate authentication challenge"),
        ) from e


@user_context_router.post(
    "/passkey-verify",
    response_model=UserContextLoginResponse,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Verify WebAuthn passkey assertion and create user session",
)
async def user_context_passkey_verify(
    request: Request, verify_request: PasskeyVerifyRequest
) -> UserContextLoginResponse:
    try:
        from ..schemas import WebAuthnAuthenticationResponse
        from ..webauthn.manager import webauthn_manager

        client_ip = get_client_ip(request)
        ip_address = _session_ip(request, verify_request.ip_address)

        pending_key = f"captive_portal:pending:{verify_request.device_mac}"
        pending_data = await db.get(pending_key)

        if not pending_data:
            get_module_logger(__name__).warning(
                f"MAC {verify_request.device_mac} not found in pending devices"
            )
            raise HTTPAuthorizationError(
                detail=_("Device not registered."),
            )

        registered_ip = (
            pending_data.get("ip_address") if isinstance(pending_data, dict) else None
        )
        if registered_ip != client_ip:
            get_module_logger(__name__).warning(
                f"IP mismatch for MAC {verify_request.device_mac}: "
                f"registered={registered_ip}, request={client_ip}"
            )
            raise HTTPAuthorizationError(
                detail=_("IP address mismatch. Possible MAC spoofing attempt."),
            )

        from ...infrastructure.logging.audit_logger import audit_logger

        try:
            auth_response = WebAuthnAuthenticationResponse(**verify_request.credential)
            from ..webauthn.utils import read_ceremony_cookie

            credential, user = await webauthn_manager.verify_authentication(
                auth_response,
                username=None,
                ceremony_binding=read_ceremony_cookie(request),
            )
        except Exception as verify_error:
            await _log_context_passkey_attempt(
                audit_logger,
                "unknown",
                ip_address,
                verify_request.device_mac,
                failure_reason="passkey_verification_failed",
            )
            get_module_logger(__name__).warning(
                f"Passkey verification failed for {verify_request.device_mac}: {verify_error}"
            )
            raise HTTPAuthenticationError(
                detail=_("Passkey verification failed"),
            ) from verify_error

        success, message, session = (
            await user_context_authenticator.authenticate_with_passkey(
                username=user.username,
                device_mac=verify_request.device_mac,
                ip_address=ip_address,
            )
        )

        if not success:
            await _log_context_passkey_attempt(
                audit_logger,
                getattr(user, "username", None) or "unknown",
                ip_address,
                verify_request.device_mac,
                failure_reason="session_creation_failed",
            )
            get_module_logger(__name__).warning(
                f"Passkey session creation failed for {user.username}: {message}"
            )
            raise HTTPAuthenticationError(detail=message)

        await _log_context_passkey_attempt(
            audit_logger, user.username, ip_address, verify_request.device_mac
        )

        get_module_logger(__name__).info(
            f"Passkey login successful for {user.username} from {client_ip}"
        )

        return UserContextLoginResponse(
            success=True,
            message=message,
            session=UserContextSessionInfo(
                session_id=session.session_id,
                username=session.username,
                zone=session.zone,
                expires_at=(
                    session.expires_at.isoformat() if session.expires_at else None
                ),
                login_time=session.login_time.isoformat(),
            ),
        )

    except (HTTPAuthorizationError, HTTPAuthenticationError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in passkey verification: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Passkey verification error")) from e


async def _log_context_passkey_attempt(
    audit_logger: "AuditLogger",
    username: str,
    ip_address: str,
    device_mac: str,
    *,
    failure_reason: str | None = None,
) -> None:
    try:
        extra = {"failure_reason": failure_reason} if failure_reason else {}
        await audit_logger.log_auth_attempt(
            username=username,
            success=failure_reason is None,
            ip_address=ip_address,
            method="webauthn_user_context",
            additional_context={"device_mac": device_mac},
            **extra,
        )
    except Exception as exc:
        _audit_silent_logger.debug(
            "Could not log user-context passkey auth attempt", exc_info=exc
        )


@user_context_router.post(
    "/heartbeat",
    response_model=UserContextHeartbeatResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_201_CREATED,
    summary="Heartbeat endpoint to keep session alive",
)
async def user_context_heartbeat(
    heartbeat_request: UserContextHeartbeatRequest,
) -> UserContextHeartbeatResponse:
    try:
        success, message = await user_context_authenticator.process_heartbeat(
            heartbeat_request
        )

        if not success:
            raise HTTPAuthenticationError(detail=message)

        return UserContextHeartbeatResponse(
            success=True,
            message=message,
            timestamp=datetime.now(UTC).isoformat(),
        )

    except HTTPAuthenticationError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error processing heartbeat: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Heartbeat error")) from e


@user_context_router.post(
    "/logout",
    response_model=UserContextLogoutResponse,
    responses=AUTH_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Logout endpoint to terminate user context session",
)
async def user_context_logout(
    logout_request: UserContextLogoutRequest,
) -> UserContextLogoutResponse:
    try:
        success, message = await user_context_authenticator.logout_user_context(
            logout_request
        )

        return UserContextLogoutResponse(success=success, message=message)

    except Exception as e:
        get_module_logger(__name__).error(f"Error in logout: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Logout error")) from e


@user_context_router.get(
    "/status/{device_mac}",
    response_model=UserContextStatusResponse,
    responses=AUTH_RESPONSES
    | {
        404: {
            "description": "No active session found for the given device_mac.",
        }
    },
    status_code=status.HTTP_200_OK,
    summary="Get current user-context session status for a device",
)
async def get_session_status(
    device_mac: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        await device_ownership_manager.validate_device_access(
            mac_address=device_mac, current_user=current_user, operation="view"
        )

        status_info = await user_context_authenticator.check_session_status(device_mac)

        if not status_info:
            raise HTTPNotFoundError(detail=_("No active session found"))

        return status_info

    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting session status: {e}", exc_info=True
        )
        raise HTTPInternalError(detail=_("Status check error")) from e


async def _audit_policy(
    event_type: str, actor: User, policy: UserSessionPolicy
) -> None:
    from ...infrastructure.logging.audit_logger import audit_logger

    await audit_logger.log_security_event(
        event_type=event_type,
        username=actor.username,
        details={
            "policy_id": policy.policy_id,
            "target_user": policy.username,
            "device_mac": policy.device_mac,
            "session_mode": str(policy.session_mode),
            "timeout_minutes": policy.timeout_minutes,
            "allowed_zones": policy.allowed_zones,
        },
        severity="medium",
    )


@policy_router.post(
    "",
    response_model=CreatePolicyResponse,
    responses=ADMIN_RESPONSES
    | {
        409: {"description": "A policy already covers this user and device."},
        422: {"description": "Schedule or calendar restrictions failed validation."},
    },
    status_code=status.HTTP_201_CREATED,
    summary="Create a new user session policy",
)
async def create_session_policy(
    policy_request: CreatePolicyRequest,
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        policy = UserSessionPolicy(
            username=policy_request.username,
            device_mac=policy_request.device_mac,
            device_name=policy_request.device_name,
            session_mode=policy_request.session_mode,
            timeout_minutes=policy_request.timeout_minutes,
            require_reauthentication=policy_request.require_reauthentication,
            allowed_zones=policy_request.allowed_zones,
            schedule=policy_request.schedule,
            calendar_restrictions=policy_request.calendar_restrictions,
            unauthorized_action=policy_request.unauthorized_action,
            created_by=current_user.username,
        )

        from ...scheduling.calendar_manager import CalendarManager
        from ...scheduling.schedule_validator import ScheduleValidator

        if policy.schedule:
            is_valid, error = ScheduleValidator.validate_schedule(policy.schedule)
            if not is_valid:
                raise ValidationError(f"Invalid schedule: {error}")

        if policy.calendar_restrictions:
            is_valid, error = CalendarManager.validate_restrictions(
                policy.calendar_restrictions
            )
            if not is_valid:
                raise ValidationError(f"Invalid calendar restrictions: {error}")

        policy_key = DatabaseKeys.user_session_policy_key(
            policy.username, policy.device_mac
        )
        if await db.get(policy_key):
            raise HTTPConflictError(
                detail=_(
                    "A policy already exists for this user and device. "
                    "Delete it first, or give this one a MAC address."
                )
            )

        await db.set(policy_key, policy.model_dump())

        await db.sadd(f"user_policies:{policy.username}", policy.policy_id)

        get_module_logger(__name__).info(
            f"Created session policy {policy.policy_id} for {policy.username}@{policy.device_name}"
        )
        await _audit_policy("session_policy_created", current_user, policy)

        return {
            "success": True,
            "policy_id": policy.policy_id,
            "policy": policy.model_dump(),
        }

    except HTTPConflictError:
        raise
    except ValidationError as e:
        raise HTTPValidationError(detail=str(e)) from e
    except Exception as e:
        get_module_logger(__name__).error(f"Error creating policy: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Policy creation error")) from e


async def _scan_session_policies(match: str) -> list[tuple[str, dict]]:
    results: list[tuple[str, dict]] = []
    cursor = 0
    while True:
        cursor, partial_keys = await db.scan(cursor=cursor, match=match, count=100)
        if partial_keys:
            data_list = await db.mget(partial_keys)
            for key, data in zip(partial_keys, data_list):
                if data:
                    results.append((key, data))
        if cursor == 0:
            break
    return results


@policy_router.get(
    "/list",
    response_model=ListPoliciesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="List all session policies (optionally filtered by username)",
)
async def list_session_policies(
    username: str | None = None,
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        if username:
            policy_ids = set(await db.smembers(f"user_policies:{username}") or [])
            policies = []
            for _key, policy_data in await _scan_session_policies(
                DatabaseKeys.user_session_policy_pattern(username)
            ):
                policy = UserSessionPolicy(**policy_data)
                if policy.policy_id in policy_ids:
                    policies.append(policy.model_dump())
            return {"policies": policies}
        policies = [
            UserSessionPolicy(**policy_data).model_dump()
            for _key, policy_data in await _scan_session_policies(
                DatabaseKeys.user_session_policy_pattern()
            )
        ]
        return {"policies": policies}

    except Exception as e:
        get_module_logger(__name__).error(f"Error listing policies: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Policy listing error")) from e


@policy_router.get(
    "/templates/schedules",
    response_model=ScheduleTemplatesResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get predefined schedule templates",
)
async def get_schedule_templates():
    from ..models import TimeRange, WeeklySchedule

    templates = {
        "business_hours": WeeklySchedule(
            monday=[TimeRange(start="08:00", end="18:00")],
            tuesday=[TimeRange(start="08:00", end="18:00")],
            wednesday=[TimeRange(start="08:00", end="18:00")],
            thursday=[TimeRange(start="08:00", end="18:00")],
            friday=[TimeRange(start="08:00", end="18:00")],
            timezone="Europe/Warsaw",
        ),
        "weekends": WeeklySchedule(
            saturday=[TimeRange(start="00:00", end="23:59")],
            sunday=[TimeRange(start="00:00", end="23:59")],
            timezone="Europe/Warsaw",
        ),
        "24_7": WeeklySchedule(
            monday=[TimeRange(start="00:00", end="23:59")],
            tuesday=[TimeRange(start="00:00", end="23:59")],
            wednesday=[TimeRange(start="00:00", end="23:59")],
            thursday=[TimeRange(start="00:00", end="23:59")],
            friday=[TimeRange(start="00:00", end="23:59")],
            saturday=[TimeRange(start="00:00", end="23:59")],
            sunday=[TimeRange(start="00:00", end="23:59")],
            timezone="Europe/Warsaw",
        ),
    }

    return {
        "templates": {
            name: schedule.model_dump() for name, schedule in templates.items()
        }
    }


@policy_router.get(
    "/calendar/holidays",
    response_model=HolidaysResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get public holidays for a country and year",
)
async def get_holidays(country: str = "PL", year: int | None = None):
    from ...scheduling.calendar_manager import CalendarManager

    if year is None:
        year = datetime.now(UTC).year

    holidays_list = CalendarManager.get_holidays(country, year)

    if holidays_list is None:
        raise HTTPValidationError(
            detail=_("Unsupported country or year: %(country)s %(year)s")
            % {"country": country, "year": year},
        )

    holidays_data = [
        {"date": str(date), "name": name} for date, name in holidays_list.items()
    ]

    return {"country": country, "year": year, "holidays": holidays_data}


@policy_router.get(
    "/{policy_id}",
    response_model=GetPolicyResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Policy not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Get a session policy by ID",
)
async def get_session_policy(
    policy_id: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        for _key, policy_data in await _scan_session_policies(
            DatabaseKeys.user_session_policy_pattern()
        ):
            policy = UserSessionPolicy(**policy_data)
            if policy.policy_id == policy_id:
                return policy.model_dump()

        raise HTTPNotFoundError(detail=_("Policy not found"))

    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Error getting policy: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Policy retrieval error")) from e


@policy_router.put(
    "/{policy_id}",
    response_model=UpdatePolicyResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Policy not found."},
        409: {"description": "Another policy already covers this user and device."},
        422: {"description": "Schedule or calendar restrictions failed validation."},
    },
    status_code=status.HTTP_200_OK,
    summary="Update an existing session policy",
)
async def update_session_policy(
    policy_id: str,
    policy_request: CreatePolicyRequest,
    current_user: User = Depends(get_current_user_from_request),
):
    try:
        existing_policy = None
        existing_key = None

        for key, policy_data in await _scan_session_policies(
            DatabaseKeys.user_session_policy_pattern()
        ):
            policy = UserSessionPolicy(**policy_data)
            if policy.policy_id == policy_id:
                existing_policy = policy
                existing_key = key
                break

        if not existing_policy:
            raise HTTPNotFoundError(detail=_("Policy not found"))

        if policy_request.username != existing_policy.username:
            raise ValidationError("The owner of an existing policy cannot be changed")

        existing_policy.device_name = policy_request.device_name
        existing_policy.device_mac = policy_request.device_mac
        existing_policy.session_mode = policy_request.session_mode
        existing_policy.timeout_minutes = policy_request.timeout_minutes
        existing_policy.require_reauthentication = (
            policy_request.require_reauthentication
        )
        existing_policy.allowed_zones = policy_request.allowed_zones
        existing_policy.schedule = policy_request.schedule
        existing_policy.calendar_restrictions = policy_request.calendar_restrictions
        existing_policy.unauthorized_action = policy_request.unauthorized_action
        existing_policy.updated_at = datetime.now(UTC)

        from ...scheduling.calendar_manager import CalendarManager
        from ...scheduling.schedule_validator import ScheduleValidator

        if existing_policy.schedule:
            is_valid, error = ScheduleValidator.validate_schedule(
                existing_policy.schedule
            )
            if not is_valid:
                raise ValidationError(f"Invalid schedule: {error}")

        if existing_policy.calendar_restrictions:
            is_valid, error = CalendarManager.validate_restrictions(
                existing_policy.calendar_restrictions
            )
            if not is_valid:
                raise ValidationError(f"Invalid calendar restrictions: {error}")

        canonical_key = DatabaseKeys.user_session_policy_key(
            existing_policy.username, existing_policy.device_mac
        )
        if canonical_key != existing_key and await db.get(canonical_key):
            raise HTTPConflictError(
                detail=_("Another policy already covers this user and device.")
            )

        await db.set(canonical_key, existing_policy.model_dump())
        if canonical_key != existing_key:
            await db.delete(existing_key)

        get_module_logger(__name__).info(f"Updated session policy {policy_id}")
        await _audit_policy("session_policy_updated", current_user, existing_policy)

        return {"success": True, "policy": existing_policy.model_dump()}

    except (HTTPNotFoundError, HTTPConflictError, ValidationError):
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Error updating policy: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Policy update error")) from e


@policy_router.delete(
    "/{policy_id}",
    response_model=DeletePolicyResponse,
    responses=ADMIN_RESPONSES
    | {
        404: {"description": "Policy not found."},
    },
    status_code=status.HTTP_200_OK,
    summary="Delete a session policy by ID",
)
async def delete_session_policy(
    policy_id: str, current_user: User = Depends(get_current_user_from_request)
):
    try:
        for key, policy_data in await _scan_session_policies(
            DatabaseKeys.user_session_policy_pattern()
        ):
            policy = UserSessionPolicy(**policy_data)
            if policy.policy_id == policy_id:
                await db.delete(key)

                await db.srem(f"user_policies:{policy.username}", policy_id)

                get_module_logger(__name__).info(f"Deleted session policy {policy_id}")
                await _audit_policy("session_policy_deleted", current_user, policy)

                return {"success": True, "message": "Policy deleted"}

        raise HTTPNotFoundError(detail=_("Policy not found"))

    except HTTPNotFoundError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Error deleting policy: {e}", exc_info=True)
        raise HTTPInternalError(detail=_("Policy deletion error")) from e
