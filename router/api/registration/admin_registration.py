#!/usr/bin/env python3

import re
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import AfterValidator, BaseModel, Field, field_validator

from api.i18n import _

from ..auth.security_lock import account_lock

from ..auth.services import (
    admin_user_factory,
    session_validator,
)
from ..auth.services.user_factory import rollback_passkey_admin
from ..auth.validators import validate_setup_id
from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.error_handling import APIResponseHelper
from ..infrastructure.errors import PUBLIC_RESPONSES
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from ..auth import User
    from ..auth.models import WebAuthnCredential
    from ..auth.webauthn import WebAuthnRegistrationResponse

_audit_silent_logger = get_module_logger(__name__)


def _validate_setup_id_format(v: str) -> str:
    if not v or not re.match(r"^[A-Za-z0-9_-]{20,50}$", v):
        raise ValueError("Invalid setup_id format")
    return v


SetupIdField = Annotated[
    str,
    Field(
        min_length=20,
        max_length=50,
        description="Setup session ID (base64url-safe, 20-50 chars)",
    ),
    AfterValidator(_validate_setup_id_format),
]

class PinValidationRequest(BaseModel):

    setup_id: SetupIdField
    pin: str = Field(
        ...,
        min_length=6,
        max_length=6,
        pattern=r"^\d{6}$",
        description="6-digit PIN from console",
    )


class WebAuthnBeginRequest(BaseModel):

    setup_id: SetupIdField
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation response",
    )


class WebAuthnCompleteRequest(BaseModel):

    setup_id: SetupIdField
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation response",
    )
    credential: dict[str, Any] = Field(
        ..., description="WebAuthn credential response from authenticator"
    )

    @field_validator("credential", mode="before")
    @classmethod
    def validate_credential_structure(cls, v: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(v, dict):
            raise ValueError("Credential must be a dictionary")

        def check_depth(obj, current_depth: int = 0, max_depth: int = 5):
            if current_depth > max_depth:
                raise ValueError(
                    f"Credential nesting exceeds maximum depth of {max_depth}"
                )
            if isinstance(obj, dict):
                for value in obj.values():
                    check_depth(value, current_depth + 1, max_depth)
            elif isinstance(obj, list):
                for item in obj:
                    check_depth(item, current_depth + 1, max_depth)

        check_depth(v)

        required_fields = ["id", "rawId", "response", "type"]
        for field in required_fields:
            if field not in v:
                raise ValueError(f"Missing required credential field: {field}")
        return v


def validate_admin_username(username: str) -> tuple[bool, str, str | None]:
    from ..infrastructure.validation.validators.unified import (
        validate_username as unified_validate_username,
    )

    normalized = unified_validate_username(username, min_length=3, max_length=50)
    if normalized is None:
        if not username or len(username) < 3:
            return False, "Admin username must be at least 3 characters", None
        if len(username) > 50:
            return False, "Admin username must not exceed 50 characters", None
        return False, "Admin username contains invalid characters", None
    return True, "", normalized


def _detect_device_name(
    user_agent: str, authenticator_attachment: str | None = None
) -> tuple[str, str]:
    ua_lower = user_agent.lower() if user_agent else ""

    if "windows" in ua_lower:
        device_name = "Windows Hello (Desktop)"
        device_type = "desktop"
    elif "macintosh" in ua_lower or "mac os" in ua_lower:
        device_name = "Touch ID (Mac)"
        device_type = "desktop"
    elif "iphone" in ua_lower or "ipad" in ua_lower:
        device_name = "Face ID / Touch ID (iOS)"
        device_type = "phone" if "iphone" in ua_lower else "tablet"
    elif "android" in ua_lower:
        device_name = "Biometric (Android)"
        device_type = "phone"
    elif "linux" in ua_lower:
        device_name = "Security Key (Linux)"
        device_type = "desktop"
    else:
        device_name = "Admin Device (Setup)"
        device_type = "platform"

    if authenticator_attachment == "cross-platform":
        device_name = (
            f"Security Key ({device_name.split('(')[-1]}"
            if "(" in device_name
            else "Security Key"
        )

    return device_name, device_type


admin_registration_router = APIRouter(
    prefix="/registration/admin", tags=["registration-admin"]
)


async def _pending_admin_setup_mac(client_ip: str) -> str | None:
    pending_keys = await db.keys("captive_portal:pending:*", user_context=None)
    if not pending_keys:
        return None
    all_devices = await db.mget(pending_keys)
    return next(
        (
            device.get("mac_address")
            for device in all_devices
            if device and device.get("ip_address") == client_ip
        ),
        None,
    )


async def _grant_admin_pin_guest_access(client_ip: str) -> None:
    try:
        device_mac = await _pending_admin_setup_mac(client_ip)
        if device_mac:
            from ..network.firewall import firewall_manager

            await firewall_manager.add_device_to_zone(
                mac_address=device_mac,
                zone="guest",
                temporary=True,
                duration_hours=2,
            )
            get_module_logger(__name__).info(
                f"Granted temporary network access to {device_mac} after PIN validation"
            )

            await audit_logger.log_security_event(
                event_type="firewall_rule_granted",
                username="system",
                ip_address=client_ip,
                details={
                    "success": True,
                    "action": "add_device_to_zone",
                    "resource": f"device:{device_mac}",
                    "zone": "guest",
                    "temporary": True,
                    "duration_hours": 2,
                },
                severity="low",
            )
        else:
            get_module_logger(__name__).warning(
                f"Could not find device MAC for IP {client_ip} - skipping firewall update"
            )

    except Exception as fw_error:
        get_module_logger(__name__).warning(
            f"Failed to update firewall after PIN validation: {fw_error}"
        )


async def _finish_admin_pin_validation(
    setup_id: str, client_ip: str, response_data: dict[str, Any]
) -> JSONResponse:
    get_module_logger(__name__).info(
        f"Admin PIN validated for setup {setup_id} from {client_ip}"
    )

    validation_session = await db.get(f"pin_validation_session:{setup_id}")
    session_token = (
        validation_session.get("session_token") if validation_session else None
    )

    if not session_token:
        get_module_logger(__name__).error(
            f"Session token not found after PIN validation for setup {setup_id}"
        )
        return APIResponseHelper.internal_error("Session initialization failed")

    response_data["session_token"] = session_token

    await audit_logger.log_security_event(
        event_type="setup_pin_validated",
        username="system",
        ip_address=client_ip,
        details={
            "success": True,
            "method": "pin",
            "setup_id": setup_id,
            "context": "admin_registration",
        },
        severity="low",
    )
    await _grant_admin_pin_guest_access(client_ip)
    return JSONResponse(content=response_data)


@admin_registration_router.post(
    "/validate-pin",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def validate_admin_pin(
    request: Request, body: PinValidationRequest
) -> JSONResponse:
    from time import perf_counter

    from ..monitoring.metrics import (
        onboarding_attempts_total,
        onboarding_step_seconds,
    )

    _step_start = perf_counter()
    outcome = "failure"
    try:
        from ..infrastructure.setup import setup_pin_manager
        from ..network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            get_module_logger(__name__).warning(
                f"Admin registration attempt blocked - admin already configured "
                f"(IP: {get_client_ip(request)})"
            )
            return APIResponseHelper.forbidden("Administrator is already configured")

        setup_id = body.setup_id
        pin = body.pin

        client_ip = get_client_ip(request)

        success, message, retry_after = await setup_pin_manager.validate_pin(
            setup_id=setup_id, entered_pin=pin, client_ip=client_ip
        )

        from ..core.config import _get_system_value

        system_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")

        redirect_url_template = f"https://setup.{system_hostname}:8443/admin/setup/{{setup_id}}?pin_validated=1"

        response_data, status_code = setup_pin_manager.build_validation_response(
            success=success,
            message=message,
            setup_id=setup_id,
            retry_after=retry_after,
            redirect_url_template=redirect_url_template,
        )

        if success:
            response = await _finish_admin_pin_validation(
                setup_id, client_ip, response_data
            )
            if response.status_code == 200:
                outcome = "success"
            return response

        await audit_logger.log_security_event(
            event_type="setup_pin_validation_failed",
            username="system",
            ip_address=client_ip,
            details={
                "success": False,
                "method": "pin",
                "setup_id": setup_id,
                "message": message,
                "context": "admin_registration",
            },
            severity="medium",
        )
        return JSONResponse(status_code=status_code, content=response_data)

    except Exception as e:
        get_module_logger(__name__).error(
            f"Admin PIN validation error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("PIN validation error")
    finally:
        onboarding_step_seconds.labels(step="pin").observe(perf_counter() - _step_start)
        onboarding_attempts_total.labels(step="pin", outcome=outcome).inc()


@admin_registration_router.post(
    "/webauthn/begin",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def begin_admin_webauthn(
    request: Request, body: WebAuthnBeginRequest
) -> JSONResponse:
    from time import perf_counter

    from ..monitoring.metrics import (
        onboarding_attempts_total,
        onboarding_step_seconds,
    )

    _step_start = perf_counter()
    outcome = "failure"
    try:
        from ..auth import User, webauthn_manager

        from ..network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            get_module_logger(__name__).warning(
                f"WebAuthn begin blocked - admin already configured "
                f"(IP: {get_client_ip(request)})"
            )
            return APIResponseHelper.forbidden("Administrator is already configured")

        setup_id = body.setup_id
        session_token = body.session_token

        client_ip = get_client_ip(request)

        session_result = await session_validator.validate_for_webauthn(
            setup_id=setup_id, session_token=session_token, client_ip=client_ip
        )

        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

        setup_data = session_result.setup_data
        if not setup_data:
            return APIResponseHelper.validation_error("Setup session expired")

        raw_username = setup_data.get("admin_username", "admin")

        is_valid, error_message, admin_username = validate_admin_username(raw_username)
        if not is_valid or admin_username is None:
            get_module_logger(__name__).warning(
                f"Invalid admin username: {raw_username} - {error_message}"
            )
            return APIResponseHelper.validation_error(error_message)

        from ..auth.constants import (
            DEFAULT_ADMIN_EMAIL_TEMPLATE,
            DEFAULT_ADMIN_FULL_NAME,
            DEFAULT_ADMIN_ROLES,
            SETUP_PENDING_PASSWORD,
        )

        temp_user = User(
            username=admin_username,
            full_name=DEFAULT_ADMIN_FULL_NAME,
            email=DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=admin_username),
            hashed_password=SETUP_PENDING_PASSWORD,
            roles=DEFAULT_ADMIN_ROLES,
            is_active=True,
        )

        options = await webauthn_manager.generate_registration_options(temp_user)

        stored = await db.set(
            f"webauthn_setup:{setup_id}",
            {
                "username": admin_username,
                "challenge": options.get("challenge"),
                "created_at": datetime.now(UTC).isoformat(),
                "user_uuid": temp_user.uuid,
            },
            expire=600,
        )

        if stored is False:
            raise RuntimeError("WebAuthn setup context write was not confirmed")

        get_module_logger(__name__).info(
            f"WebAuthn setup begun for {admin_username} from {client_ip}"
        )

        outcome = "success"
        return JSONResponse(content={"success": True, "options": options})

    except Exception as e:
        get_module_logger(__name__).error(
            f"WebAuthn setup begin error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to begin WebAuthn setup")
    finally:
        onboarding_step_seconds.labels(step="webauthn_begin").observe(
            perf_counter() - _step_start
        )
        onboarding_attempts_total.labels(step="webauthn_begin", outcome=outcome).inc()


async def _admin_webauthn_context(
    request: Request, body: WebAuthnCompleteRequest
) -> tuple[str, str, dict[str, Any]] | JSONResponse:
    from ..network import setup_ap_manager

    if await setup_ap_manager.is_admin_configured():
        get_module_logger(__name__).warning(
            f"WebAuthn complete blocked - admin already configured (IP: {get_client_ip(request)})"
        )
        return APIResponseHelper.forbidden("Administrator is already configured")
    setup_id = body.setup_id
    session_token = body.session_token
    client_ip = get_client_ip(request)
    session_result = await session_validator.validate_for_webauthn(
        setup_id=setup_id, session_token=session_token, client_ip=client_ip
    )
    if not session_result.is_valid:
        return APIResponseHelper.validation_error(session_result.error_message)
    setup_context = await db.get(f"webauthn_setup:{setup_id}")
    if not setup_context:
        return APIResponseHelper.validation_error("Setup session expired or not found")
    raw_username = setup_context.get("username", "admin")
    is_valid, error_message, admin_username = validate_admin_username(raw_username)
    if not is_valid or admin_username is None:
        get_module_logger(__name__).warning(
            f"Invalid admin username in setup context: {raw_username} - {error_message}"
        )
        return APIResponseHelper.validation_error(error_message)
    return (admin_username, client_ip, setup_context)


def _admin_registration_candidate(
    setup_context: dict[str, Any], admin_username: str, credential_data: dict[str, Any]
) -> tuple["User", "WebAuthnRegistrationResponse"]:
    from ..auth import User
    from ..auth.constants import (
        DEFAULT_ADMIN_EMAIL_TEMPLATE,
        DEFAULT_ADMIN_FULL_NAME,
        DEFAULT_ADMIN_ROLES,
        WEBAUTHN_ONLY_PASSWORD,
    )
    from ..auth.webauthn import WebAuthnRegistrationResponse

    stored_uuid = setup_context.get("user_uuid")
    temp_user = User(
        uuid=stored_uuid or str(__import__("uuid").uuid4()),
        username=admin_username,
        full_name=DEFAULT_ADMIN_FULL_NAME,
        email=DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=admin_username),
        hashed_password=WEBAUTHN_ONLY_PASSWORD,
        roles=DEFAULT_ADMIN_ROLES,
        is_active=True,
    )
    response = WebAuthnRegistrationResponse(**credential_data)
    return (temp_user, response)


async def _admin_registration_conflict(
    setup_id: str, admin_username: str, client_ip: str, _step_state: dict[str, str]
) -> JSONResponse:
    existing_holder = await db.get("admin_registration:in_progress")
    if existing_holder == setup_id:
        _step_state["outcome"] = "conflict"
        return JSONResponse(
            content={
                "success": False,
                "message": _("Registration in progress, retry shortly"),
                "retry_after": 2,
            },
            status_code=202,
        )
    try:
        await audit_logger.log_security_event(
            event_type="admin_registration_concurrent_rejected",
            username=admin_username,
            ip_address=client_ip,
            severity="high",
            details={"setup_id": setup_id, "lock_holder_setup_id": existing_holder},
        )
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    _step_state["outcome"] = "conflict"
    return JSONResponse(
        content={
            "success": False,
            "error": "another_admin_registration_in_progress",
            "message": _("Another administrator registration is already in progress"),
        },
        status_code=409,
    )


async def _verify_and_save_admin_passkey(
    request: Request,
    temp_user: "User",
    response: "WebAuthnRegistrationResponse",
    credential_data: dict[str, Any],
    admin_username: str,
    client_ip: str,
) -> "WebAuthnCredential | JSONResponse":
    from ..auth import webauthn_manager

    authenticator_attachment = credential_data.get(
        "authenticator_attachment", "cross-platform"
    )
    user_agent = request.headers.get("user-agent", "")
    detected_device_name, detected_device_type = _detect_device_name(
        user_agent, authenticator_attachment
    )
    credential = await webauthn_manager.verify_registration_no_persist(
        temp_user,
        response,
        "Admin Device (Setup)",
        authenticator_attachment=authenticator_attachment,
        device_name=detected_device_name,
        device_type=detected_device_type,
    )
    async with account_lock(admin_username):
        user_result = await admin_user_factory.create_admin_user(
            username=admin_username,
            auth_method="webauthn",
            two_fa_method="passkey",
            client_ip=client_ip,
            user_uuid=temp_user.uuid,
        )
        if not user_result.success:
            return APIResponseHelper.forbidden(user_result.error_message)
        if not user_result.created_account(temp_user.uuid):
            return APIResponseHelper.forbidden("Administrator is already configured")

        try:
            await webauthn_manager.persist_credential(temp_user, credential)
        except Exception:
            await rollback_passkey_admin(
                admin_username, temp_user.uuid, client_ip, flow="Admin setup"
            )
            raise
    return credential


async def _cleanup_admin_webauthn_setup(setup_id: str, client_ip: str) -> None:
    try:
        pass
    finally:
        cleanup_keys = [f"webauthn_setup:{setup_id}", f"setup_challenge:{setup_id}"]
        for key in cleanup_keys:
            try:
                await db.delete(key)
            except Exception as cleanup_error:
                get_module_logger(__name__).debug(f"Cleanup key {key}: {cleanup_error}")
        if client_ip and client_ip != "unknown":
            try:
                device_mac = await _pending_admin_setup_mac(client_ip)
                if device_mac:
                    await db.set(
                        f"setup_authorized_mac:{device_mac}", setup_id, expire=1800
                    )
                    get_module_logger(__name__).info(
                        f"Whitelisted setup device MAC {device_mac} from isolation"
                    )
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to whitelist setup MAC: {e}"
                )


async def _admin_setup_verification_token(
    credential: "WebAuthnCredential", admin_username: str, client_ip: str
) -> str:
    verification_token = secrets.token_urlsafe(32)
    verification_data = {
        "device_uuid": credential.credential_id,
        "username": admin_username,
        "public_key_pem": credential.public_key,
        "key_storage_method": "tpm_webauthn",
        "context": "first_boot_setup",
        "created_at": datetime.now(UTC).isoformat(),
        "client_ip": client_ip,
        "verified": False,
    }
    await db.set(
        f"cert_verification:{verification_token}", verification_data, expire=3600
    )
    get_module_logger(__name__).info(
        f"Passkey registered for {admin_username}, verification token generated: {verification_token[:8]}..."
    )
    return verification_token


async def _admin_webauthn_session_response(
    request: Request,
    credential: "WebAuthnCredential",
    admin_username: str,
    verification_token: str,
    vlan_transition_data: dict[str, Any],
    connection_type: str,
    _step_state: dict[str, str],
) -> JSONResponse:
    try:
        from ..auth.models import User
        from ..auth.tokens import token_manager
        from ..core.config import get_config

        user_data = await db.get_user_safe(admin_username)
        if user_data:
            user = User(**user_data)
            tokens = await token_manager.create_tokens(
                user=user,
                request=request,
                extra_claims={
                    "auth_method": "webauthn",
                    "2fa_verified": True,
                    "credential_id": credential.credential_id[:16],
                    "setup_session": True,
                },
                access_token_ttl_minutes=1440,
            )
            json_response = JSONResponse(
                content={
                    "success": True,
                    "message": _("Passkey registered. Now verify your device access."),
                    "credential": {
                        "id": credential.credential_id,
                        "name": credential.name,
                    },
                    "verification_token": verification_token,
                    "device_uuid": credential.credential_id,
                    "vlan_transition": vlan_transition_data,
                    "connection_type": connection_type,
                }
            )
            is_secure = not get_config().debug_mode
            json_response.set_cookie(
                key="gadnet_access_token",
                value=tokens.access_token,
                max_age=1440 * 60,
                httponly=True,
                secure=is_secure,
                samesite="lax",
                path="/",
            )
            _step_state["outcome"] = "success"
            return json_response
        raise RuntimeError(f"admin row {admin_username!r} not readable")
    except Exception as token_error:
        get_module_logger(__name__).error(
            f"FLOW[SETUP]: Failed to create JWT tokens for WebAuthn admin: {token_error}"
        )
        _step_state["outcome"] = "success"
        return JSONResponse(
            content={
                "success": True,
                "message": _("Passkey registered. Please re-authenticate to continue."),
                "verification_token": verification_token,
                "device_uuid": credential.credential_id,
                "vlan_transition": vlan_transition_data,
                "connection_type": connection_type,
            }
        )


async def _publish_admin_webauthn_setup(
    request: Request,
    credential: "WebAuthnCredential",
    setup_id: str,
    admin_username: str,
    client_ip: str,
    _step_state: dict[str, str],
) -> JSONResponse:
    from ..infrastructure.setup import invalidate_pre_admin_cache

    invalidate_pre_admin_cache()
    await _cleanup_admin_webauthn_setup(setup_id, client_ip)
    verification_token = await _admin_setup_verification_token(
        credential, admin_username, client_ip
    )
    from ..network import setup_ap_manager

    if not client_ip or client_ip in ("unknown", "127.0.0.1", "::1"):
        is_setup_ap = True
    else:
        is_setup_ap = setup_ap_manager.is_client_on_setup_ap(client_ip)
    connection_type = "wifi" if is_setup_ap else "lan"
    from .certificate._helpers import handle_vlan_transition

    vlan_transition_data = await handle_vlan_transition(
        client_ip=client_ip,
        certificate_serial=credential.credential_id,
        username=admin_username,
        flow_label="ADMIN-SETUP-WEBAUTHN",
    )
    return await _admin_webauthn_session_response(
        request,
        credential,
        admin_username,
        verification_token,
        vlan_transition_data,
        connection_type,
        _step_state,
    )


async def _release_admin_registration_lock(
    _admin_lock_held: bool, _lock_setup_id: str | None
) -> None:
    if _admin_lock_held and _lock_setup_id:
        try:
            holder = await db.get("admin_registration:in_progress")
            if holder == _lock_setup_id:
                await db.delete("admin_registration:in_progress")
        except Exception as _lock_release_err:
            get_module_logger(__name__).warning(
                f"admin_registration lock release failed: {_lock_release_err}"
            )


@admin_registration_router.post(
    "/webauthn/complete", response_model=dict, responses=PUBLIC_RESPONSES
)
async def complete_admin_webauthn(
    request: Request, body: WebAuthnCompleteRequest
) -> JSONResponse:
    _admin_lock_held = False
    _lock_setup_id: str | None = None
    from time import perf_counter

    from ..monitoring.metrics import onboarding_attempts_total, onboarding_step_seconds

    _step_start = perf_counter()
    _step_state = {"outcome": "failure"}
    try:
        context = await _admin_webauthn_context(request, body)
        if isinstance(context, JSONResponse):
            return context
        admin_username, client_ip, setup_context = context
        setup_id = body.setup_id
        credential_data = body.credential
        temp_user, response = _admin_registration_candidate(
            setup_context, admin_username, credential_data
        )
        admin_reg_lock_acquired = await db.set_nx(
            "admin_registration:in_progress", setup_id, expire=300
        )
        if not admin_reg_lock_acquired:
            return await _admin_registration_conflict(
                setup_id, admin_username, client_ip, _step_state
            )
        _admin_lock_held = True
        _lock_setup_id = setup_id
        credential = await _verify_and_save_admin_passkey(
            request,
            temp_user,
            response,
            credential_data,
            admin_username,
            client_ip,
        )
        if isinstance(credential, JSONResponse):
            return credential
        return await _publish_admin_webauthn_setup(
            request, credential, setup_id, admin_username, client_ip, _step_state
        )
    except Exception as e:
        get_module_logger(__name__).error(
            f"WebAuthn setup completion error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to complete setup")
    finally:
        await _release_admin_registration_lock(_admin_lock_held, _lock_setup_id)
        try:
            onboarding_step_seconds.labels(step="webauthn_complete").observe(
                perf_counter() - _step_start
            )
            onboarding_attempts_total.labels(
                step="webauthn_complete", outcome=_step_state["outcome"]
            ).inc()
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )


@admin_registration_router.get(
    "/pin-status/{setup_id}",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def get_admin_pin_status(request: Request, setup_id: str) -> JSONResponse:
    setup_id = validate_setup_id(setup_id)

    client_ip = get_client_ip(request)
    rate_limit_key = f"pin_status_rate:{client_ip}"

    try:
        rate_data = await db.get(rate_limit_key)
        request_count = rate_data.get("count", 0) if rate_data else 0

        if request_count >= 30:
            get_module_logger(__name__).warning(
                f"Rate limit exceeded for pin-status from {client_ip}"
            )
            return APIResponseHelper.rate_limit_error(
                "Too many requests", retry_after=60
            )

        await db.set(rate_limit_key, {"count": request_count + 1}, expire=60)

    except Exception as rate_error:
        get_module_logger(__name__).warning(f"Rate limit check failed: {rate_error}")

    try:
        from ..infrastructure.setup import setup_pin_manager

        status = await setup_pin_manager.get_pin_status(setup_id)

        if status is None:
            return APIResponseHelper.not_found("No active PIN")

        return JSONResponse(
            content={
                "success": True,
                "expires_at": (
                    status.get("expires_at").isoformat()
                    if status.get("expires_at")
                    else None
                ),
                "remaining_seconds": status.get("remaining_seconds", 0),
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting admin PIN status: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Error getting PIN status")


@admin_registration_router.get(
    "/session-status/{setup_id}",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def get_session_status(request: Request, setup_id: str) -> JSONResponse:
    setup_id = validate_setup_id(setup_id)

    try:
        session = await db.get(f"pin_validation_session:{setup_id}")

        webauthn_setup = await db.get(f"webauthn_setup:{setup_id}")

        pin_validated = session is not None and session.get("validated", False)
        webauthn_started = webauthn_setup is not None

        return JSONResponse(
            content={
                "success": True,
                "pin_validated": pin_validated,
                "webauthn_started": webauthn_started,
                "can_resume": pin_validated,
            }
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error getting session status: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Error getting session status")


_templates_dir = Path(__file__).parent.parent / "templates"
_templates = Jinja2Templates(directory=str(_templates_dir))
from api.i18n import register_asset_version as _register_asset_version
from api.i18n import register_jinja_globals as _register_jinja_globals

from ..network.utilities import get_client_ip

_register_jinja_globals(_templates)
_register_asset_version(_templates)


@admin_registration_router.get(
    "/install-ca",
    response_class=HTMLResponse,
    responses=PUBLIC_RESPONSES,
)
async def serve_install_ca_page(
    request: Request,
    setup_id: str = Query(
        ..., min_length=20, max_length=50, pattern=r"^[A-Za-z0-9_-]{20,50}$"
    ),
    token: str = Query(..., min_length=32, max_length=64),
):
    try:
        from ..core.config import get_config

        client_ip = get_client_ip(request)

        session_result = await session_validator.validate_for_webauthn(
            setup_id=setup_id,
            session_token=token,
            client_ip=client_ip,
        )

        if not session_result.is_valid:
            get_module_logger(__name__).warning(
                f"Install CA: Session validation failed for setup {setup_id}: "
                f"{session_result.error_message}"
            )
            return HTMLResponse(
                content="""
                <html>
                <head><title>Session Expired</title></head>
                <body>
                    <h1>Session Expired</h1>
                    <p>Your setup session has expired or is invalid. Please start the setup process again.</p>
                    <a href="/">Return to portal</a>
                </body>
                </html>
                """,
                status_code=403,
            )

        csp_nonce = getattr(request.state, "csp_nonce", None)

        from ..routes.pki import compute_root_ca_fingerprint

        ca_fingerprint = compute_root_ca_fingerprint()

        return _templates.TemplateResponse(
            request=request,
            name="install_ca.html",
            context={
                "request": request,
                "setup_id": setup_id,
                "token": token,
                "csp_nonce": csp_nonce,
                "config": {
                    "domain": "GADNET",
                    "setup_host": (
                        f"setup.{_get_system_value('GADNET_HOSTNAME', 'gadnet.lan')}"
                        f":{_get_system_value('GADNET_PORT', '8443')}"
                    ),
                },
                "version": get_config().pwa.APP_VERSION,
                "current_year": datetime.now(UTC).year,
                "debug_mode": get_config().frontend_debug_mode,
                "ca_fingerprint": ca_fingerprint,
            },
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error serving install CA page: {e}", exc_info=True
        )
        return HTMLResponse(
            content="""
            <html>
            <head><title>Error</title></head>
            <body>
                <h1>Error</h1>
                <p>An error occurred while loading the page. Please try again.</p>
                <a href="/">Return to portal</a>
            </body>
            </html>
            """,
            status_code=500,
        )
