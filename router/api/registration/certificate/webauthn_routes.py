#!/usr/bin/env python3

import re
import secrets
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictBool, field_validator

from api.i18n import _
from api.infrastructure.logging.audit_logger import audit_logger

from ...auth.constants import (
    DEFAULT_ADMIN_EMAIL_TEMPLATE,
    DEFAULT_ADMIN_FULL_NAME,
    DEFAULT_ADMIN_ROLES,
    WEBAUTHN_ONLY_PASSWORD,
)
from ...auth.models import User, WebAuthnCredential
from ...auth.schemas import WebAuthnRegistrationResponse
from ...auth.security_lock import account_lock

from ...auth.services import admin_user_factory
from ...auth.services.session_validator import session_validator
from ...auth.services.user_factory import UserCreationResult, rollback_passkey_admin
from ...auth.webauthn import WebAuthnManager
from ...core.config import get_config
from ...core.database import db
from ...core.exceptions import WebAuthnError
from ...infrastructure.error_handling.error_responses import APIResponseHelper
from ...infrastructure.errors import PUBLIC_RESPONSES, SetupReadyResponse
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.setup import setup_pin_manager
from ...network.utilities import get_client_ip
from ._helpers.token_utils import verified_certificate_account

_audit_silent_logger = get_module_logger(__name__)

_CAPABILITY_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,47}$")


def _build_admin_url(path: str) -> str:
    config = get_config()
    admin_domain = f"admin.{config.pwa.RP_ID}"
    port = config.network.GADNET_PORT
    return f"https://{admin_domain}:{port}{path}"


async def _enrol_first_admin_credential(
    *,
    webauthn_manager: WebAuthnManager,
    temp_user: User,
    response: WebAuthnRegistrationResponse,
    credential_name: str,
    authenticator_attachment: str,
    device_type: str,
    admin_username: str,
    client_ip: str,
    flow: str,
    expected_challenge: str | None = None,
) -> tuple[WebAuthnCredential | None, UserCreationResult | None, JSONResponse | None]:
    logger = get_module_logger(__name__)

    try:
        credential = await webauthn_manager.verify_registration_no_persist(
            temp_user,
            response,
            credential_name,
            authenticator_attachment=authenticator_attachment,
            device_name="Admin Device (Initial Setup)",
            device_type=device_type,
            expected_challenge=expected_challenge,
        )
    except Exception as error:
        error_details = (
            (error.details or {}) if isinstance(error, WebAuthnError) else {}
        )
        reason = error_details.get("reason")
        if error_details.get("client_fault") and reason:
            logger.warning(
                f"{flow} passkey enrolment refused for {admin_username} "
                f"from {client_ip}: {reason}"
            )
            return None, None, APIResponseHelper.validation_error(str(reason))
        logger.error("%s passkey verification failed (%s)", flow, type(error).__name__)
        return (
            None,
            None,
            APIResponseHelper.internal_error("WebAuthn verification failed"),
        )

    if not credential:
        logger.warning(
            f"{flow} passkey verify returned a falsy credential for "
            f"{admin_username} from {client_ip}"
        )
        return (
            None,
            None,
            APIResponseHelper.validation_error("WebAuthn verification failed"),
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
            logger.error(
                f"{flow} passkey user creation failed: {user_result.error_message}"
            )
            return (
                None,
                None,
                APIResponseHelper.internal_error("Failed to create admin user"),
            )
        if not user_result.created_account(temp_user.uuid):
            return (
                None,
                None,
                APIResponseHelper.forbidden("Administrator is already configured"),
            )

        try:
            await webauthn_manager.persist_credential(temp_user, credential)
        except Exception as error:
            logger.error(
                "%s passkey persistence failed (%s)", flow, type(error).__name__
            )
            await rollback_passkey_admin(
                admin_username, temp_user.uuid, client_ip, flow=flow
            )
            return (
                None,
                None,
                APIResponseHelper.internal_error("WebAuthn verification failed"),
            )

    return credential, user_result, None


class DirectPasskeyRequest(BaseModel):

    setup_id: str = Field(
        ...,
        min_length=20,
        max_length=50,
        pattern=r"^[A-Za-z0-9_-]{20,50}$",
        description="Setup session ID",
    )
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation",
    )


class DirectPasskeyClientErrorRequest(DirectPasskeyRequest):

    phase: str = Field(
        default="create",
        max_length=32,
        pattern=r"^[A-Za-z0-9_-]{1,32}$",
        description="Ceremony phase that failed (e.g. 'create')",
    )
    error_name: str = Field(
        default="UnknownError",
        max_length=64,
        pattern=r"^[A-Za-z0-9_.-]{1,64}$",
        description="DOMException name reported by the browser",
    )
    error_message: str = Field(
        default="",
        max_length=256,
        description="Browser error message, truncated",
    )
    elapsed_ms: int | None = Field(
        default=None,
        ge=0,
        le=600_000,
        description="Milliseconds from navigator.credentials.create() to the failure",
    )
    client_capabilities: dict[str, StrictBool] | None = Field(
        default=None,
        description="PublicKeyCredential.getClientCapabilities() booleans (relatedOrigins, ...)",
    )
    platform: str | None = Field(
        default=None,
        max_length=64,
        pattern=r"^[A-Za-z0-9 ._-]{1,64}$",
        description="UA-CH platform and platformVersion, e.g. 'Android 12.0.0'",
    )

    @field_validator("client_capabilities")
    @classmethod
    def _bounded_capabilities(
        cls, value: dict[str, bool] | None
    ) -> dict[str, bool] | None:
        if value is None:
            return None
        if len(value) > 8:
            raise ValueError("client_capabilities: at most 8 entries")
        for key, flag in value.items():
            if not _CAPABILITY_KEY_RE.fullmatch(key):
                raise ValueError(f"client_capabilities: invalid key {key!r}")
            if not isinstance(flag, bool):
                raise ValueError(f"client_capabilities[{key!r}] must be a boolean")
        return value


class DirectPasskeyVerifyRequest(BaseModel):

    setup_id: str = Field(..., min_length=20, max_length=50)
    session_token: str = Field(..., min_length=32, max_length=64)
    credential: dict[str, Any] = Field(..., description="WebAuthn credential response")


class MobileWebAuthnVerifyRequest(BaseModel):

    credential: dict[str, Any] = Field(
        ..., description="WebAuthn credential response from authenticator"
    )

    @field_validator("credential", mode="before")
    @classmethod
    def validate_credential_structure(cls, v: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(v, dict):
            raise ValueError("Credential must be a dictionary")

        required_fields = ["id", "rawId", "response", "type"]
        for field in required_fields:
            if field not in v:
                raise ValueError(f"Missing required credential field: {field}")
        return v


router = APIRouter()


@router.get(
    "/setup-ready",
    response_model=SetupReadyResponse,
    responses=PUBLIC_RESPONSES,
    summary="Aggregated setup-ready probe (zones + DNS + certs + health).",
    tags=["Setup"],
)
async def check_setup_ready() -> JSONResponse:
    from ...core.config import _get_system_value
    from ...monitoring.health_check import (
        _check_certificate_files,
        _check_dns_resolution,
        _get_health_status_level,
    )

    _logger = get_module_logger(__name__)

    zones_blocker = await _setup_zones_blocker_response()
    if zones_blocker is not None:
        return zones_blocker

    hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
    router_ip = str(_get_system_value("ROUTER_IP", "192.168.1.1"))
    admin_domain = f"admin.{hostname}"
    dns_ready = await _check_dns_resolution(admin_domain, router_ip)

    certs_ready = _check_certificate_files()

    health_status = await _get_health_status_level()

    health_ok = health_status in ("healthy", "degraded", "unknown")

    all_ready = dns_ready and certs_ready and health_ok

    if not all_ready:
        waiting = []
        if not dns_ready:
            waiting.append("DNS")
        if not certs_ready:
            waiting.append("certificates")
        if not health_ok:
            waiting.append(f"services ({health_status})")
        message = f"Waiting for: {', '.join(waiting)}"
        if not dns_ready:
            blocker = "dns_pending"
        elif not certs_ready:
            blocker = "certs_pending"
        else:
            blocker = "health_pending"
    else:
        message = "All services ready"
        blocker = None

    body = {
        "ready": all_ready,
        "zones_ready": True,
        "dns_ready": dns_ready,
        "certs_ready": certs_ready,
        "health_status": health_status,
        "admin_domain": admin_domain,
        "message": message,
        "blocker": blocker,
    }
    _logger.info(
        f"setup-ready: ready={all_ready} dns={dns_ready} certs={certs_ready} "
        f"health={health_status}"
    )
    return JSONResponse(content=body)


async def _setup_zones_blocker_response() -> JSONResponse | None:
    zones_failed_data = await db.get("setup:zones_failed")
    if zones_failed_data:
        body = {
            "ready": False,
            "zones_ready": False,
            "blocker": "zones_failed",
            "error": (zones_failed_data.get("error") or "")[:300],
            "correlation_id": zones_failed_data.get("correlation_id"),
            "retry_after_seconds": 0,
            "message": (
                _(
                    "Zone creation failed. Click Retry to try again, or check "
                    "audit logs with the correlation id."
                )
            ),
        }
        get_module_logger(__name__).warning(
            f"setup-ready: blocker=zones_failed body={body}"
        )
        return JSONResponse(content=body, status_code=503)

    if not await db.get("setup:zones_ready"):
        zones_creating = await db.get("setup:zones_creating")
        blocker = "zones_pending" if zones_creating else "zones_not_started"
        body = {
            "ready": False,
            "zones_ready": False,
            "blocker": blocker,
            "retry_after_seconds": 5,
            "message": _("Waiting for: zones"),
        }
        get_module_logger(__name__).info(f"setup-ready: {body}")
        return JSONResponse(content=body)
    return None


@router.post(
    "/mobile/{mobile_setup_id}/webauthn/register-options",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def mobile_webauthn_register_options(
    mobile_setup_id: str, request: Request
) -> JSONResponse:
    try:
        from ...network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            get_module_logger(__name__).warning(
                f"Mobile WebAuthn options blocked - admin already configured "
                f"(IP: {get_client_ip(request)})"
            )
            return APIResponseHelper.forbidden("Administrator is already configured")

        mobile_session = await db.get(f"mobile_setup:{mobile_setup_id}")

        if not mobile_session:
            return APIResponseHelper.validation_error("Session expired")

        parent_setup_id = mobile_session.get("parent_setup_id")
        setup_data = await db.get(f"setup_challenge:{parent_setup_id}")
        admin_username = (
            setup_data.get("admin_username", "admin") if setup_data else "admin"
        )

        temp_user = User(
            username=admin_username,
            full_name=DEFAULT_ADMIN_FULL_NAME,
            email=DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=admin_username),
            hashed_password=WEBAUTHN_ONLY_PASSWORD,
            roles=DEFAULT_ADMIN_ROLES,
            is_active=True,
        )

        webauthn_manager = WebAuthnManager()
        options = await webauthn_manager.generate_registration_options(temp_user)

        mobile_session["temp_user_uuid"] = temp_user.uuid
        await db.set(f"mobile_setup:{mobile_setup_id}", mobile_session, expire=600)

        get_module_logger(__name__).debug(
            f"Mobile WebAuthn options generated for {admin_username}"
        )
        return JSONResponse(content=options)

    except Exception as e:
        get_module_logger(__name__).error(f"WebAuthn options error: {e}", exc_info=True)
        return APIResponseHelper.internal_error(
            "Failed to generate registration options"
        )


@router.post(
    "/mobile/{mobile_setup_id}/webauthn/verify",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def mobile_webauthn_verify(
    mobile_setup_id: str, request: Request, body: MobileWebAuthnVerifyRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)

        from ...network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            get_module_logger(__name__).warning(
                f"Mobile WebAuthn verify blocked - admin already configured (IP: {client_ip})"
            )
            return APIResponseHelper.forbidden("Administrator is already configured")

        mobile_session = await db.get(f"mobile_setup:{mobile_setup_id}")

        if not mobile_session:
            return APIResponseHelper.validation_error("Session expired")

        challenge_expires = mobile_session.get("webauthn_challenge_expires")
        if challenge_expires:
            try:
                expires = datetime.fromisoformat(challenge_expires)
                if datetime.now(UTC) > expires:
                    return APIResponseHelper.validation_error("Challenge expired")
            except (ValueError, TypeError) as date_error:
                get_module_logger(__name__).warning(
                    f"Invalid challenge expiration format for mobile_setup:{mobile_setup_id}: {date_error}"
                )
                return APIResponseHelper.validation_error("Invalid challenge data")

        parent_setup_id = mobile_session.get("parent_setup_id")
        setup_data = await db.get(f"setup_challenge:{parent_setup_id}")
        admin_username = (
            setup_data.get("admin_username", "admin") if setup_data else "admin"
        )

        webauthn_manager = WebAuthnManager()

        temp_user = User(
            username=admin_username,
            full_name=DEFAULT_ADMIN_FULL_NAME,
            email=DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=admin_username),
            hashed_password=WEBAUTHN_ONLY_PASSWORD,
            roles=DEFAULT_ADMIN_ROLES,
            is_active=True,
            uuid=(
                mobile_session["temp_user_uuid"]
                if "temp_user_uuid" in mobile_session
                else str(uuid.uuid4())
            ),
        )

        response = WebAuthnRegistrationResponse(**body.credential)

        credential, _user_result, error_response = await _enrol_first_admin_credential(
            webauthn_manager=webauthn_manager,
            temp_user=temp_user,
            response=response,
            credential_name="Admin Device (Mobile Setup)",
            authenticator_attachment="cross-platform",
            device_type="phone",
            admin_username=admin_username,
            client_ip=client_ip,
            flow="Mobile",
        )
        if error_response is not None:
            return error_response
        return await _publish_mobile_webauthn_result(
            mobile_setup_id, mobile_session, temp_user, credential, client_ip
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"WebAuthn verification error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("WebAuthn verification failed")


def _passkey_setup_metadata(
    user: User, credential_id: str, client_ip: str, created_at: str
) -> dict[str, Any]:
    return {
        "two_fa_method": "passkey",
        "username": user.username,
        "user_uuid": user.uuid,
        "device_uuid": credential_id,
        "certificate_serial": credential_id,
        "created_at": created_at,
        "created_ip": client_ip,
    }


async def _store_mobile_passkey_verification(
    user: User, credential: WebAuthnCredential, client_ip: str
) -> str:
    credential_id = credential.credential_id
    pin_data = _passkey_setup_metadata(
        user, credential_id, client_ip, datetime.now(UTC).isoformat()
    )
    for key in (f"cert_pin:{credential_id}", f"cert_pin:device:{credential_id}"):
        await db.set(key, pin_data)

    verification_token = secrets.token_urlsafe(32)
    verification_data = {
        "device_uuid": credential.credential_id,
        "username": user.username,
        "public_key_pem": credential.public_key,
        "key_storage_method": "tpm_webauthn",
        "context": "first_boot_setup_mobile",
        "created_at": datetime.now(UTC).isoformat(),
        "client_ip": client_ip,
        "verified": False,
    }
    await db.set(
        f"cert_verification:{verification_token}", verification_data, expire=3600
    )
    return verification_token


async def _publish_mobile_webauthn_result(
    mobile_setup_id: str,
    mobile_session: dict[str, Any],
    user: User,
    credential: WebAuthnCredential,
    client_ip: str,
) -> JSONResponse:
    admin_username = user.username
    verification_token = await _store_mobile_passkey_verification(
        user, credential, client_ip
    )
    from ._helpers import handle_vlan_transition

    vlan_transition_data = await handle_vlan_transition(
        client_ip=client_ip,
        certificate_serial=credential.credential_id,
        username=admin_username,
        flow_label="MOBILE-SETUP-WEBAUTHN",
    )

    published = {
        **mobile_session,
        "completed": True,
        "auth_method": "passkey",
        "completed_at": datetime.now(UTC).isoformat(),
        "verification_token": verification_token,
        "device_uuid": credential.credential_id,
        "vlan_transition": vlan_transition_data,
    }
    await db.set(f"mobile_setup:{mobile_setup_id}", published, expire=600)

    get_module_logger(__name__).info(
        f"Mobile passkey registered for {admin_username} from {client_ip}. Flow ready for laptop transition."
    )

    await audit_logger.log_security_event(
        event_type="mobile_passkey_registered",
        username=admin_username,
        ip_address=client_ip,
        details={
            "success": True,
            "method": "webauthn",
            "mobile_setup_id": mobile_setup_id,
        },
        severity="low",
    )

    return JSONResponse(
        content={
            "success": True,
            "message": _(
                "Passkey registered successfully. Return to your laptop to continue."
            ),
            "verification_token": verification_token,
            "device_uuid": credential.credential_id,
        }
    )


@router.post(
    "/direct-passkey/register-options",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
)
async def direct_passkey_register_options(
    request: Request, body: DirectPasskeyRequest
) -> JSONResponse:
    try:
        client_ip = get_client_ip(request)

        from ...network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            get_module_logger(__name__).warning(
                f"Direct passkey options blocked - admin already configured (IP: {client_ip})"
            )
            return APIResponseHelper.forbidden("Administrator is already configured")

        session_result = await session_validator.validate_for_webauthn(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )
        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

        setup_data = session_result.setup_data
        admin_username = (
            setup_data.get("admin_username", "admin") if setup_data else "admin"
        )

        temp_user = User(
            username=admin_username,
            full_name=DEFAULT_ADMIN_FULL_NAME,
            email=DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=admin_username),
            hashed_password=WEBAUTHN_ONLY_PASSWORD,
            roles=DEFAULT_ADMIN_ROLES,
            is_active=True,
        )

        webauthn_manager = WebAuthnManager()
        options = await webauthn_manager.generate_registration_options(
            temp_user, allow_platform=True
        )

        saved = await db.set(
            f"direct_passkey_challenge:{body.setup_id}",
            {
                "admin_username": admin_username,
                "temp_user_uuid": temp_user.uuid,
                "challenge": options["challenge"],
            },
            expire=300,
        )
        if not saved:
            raise RuntimeError("Direct passkey setup challenge was not stored")

        get_module_logger(__name__).info(
            f"Direct passkey options generated for {admin_username} from {client_ip}"
        )

        return JSONResponse(content=options)

    except Exception as e:
        get_module_logger(__name__).error(
            f"Direct passkey options error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error(
            "Failed to generate registration options"
        )


@router.post(
    "/direct-passkey/client-error",
    status_code=204,
    responses=PUBLIC_RESPONSES,
)
async def direct_passkey_client_error(
    request: Request, body: DirectPasskeyClientErrorRequest
) -> Response:
    client_ip = get_client_ip(request)

    try:
        from ...network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            return Response(status_code=204)

        session_result = await session_validator.validate_for_webauthn(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )
        if not session_result.is_valid:
            return Response(status_code=204)

        setup_data = session_result.setup_data
        admin_username = (
            setup_data.get("admin_username", "admin") if setup_data else "admin"
        )

        get_module_logger(__name__).warning(
            f"Direct passkey client failure from {client_ip}: "
            f"phase={body.phase} name={body.error_name} message={body.error_message!r} "
            f"elapsed_ms={body.elapsed_ms} capabilities={body.client_capabilities} "
            f"platform={body.platform!r}"
        )

        await audit_logger.log_security_event(
            event_type="setup_passkey_client_failure",
            username=admin_username,
            ip_address=client_ip,
            details={
                "success": False,
                "method": "webauthn",
                "phase": body.phase,
                "error_name": body.error_name,
                "error_message": body.error_message,
                "elapsed_ms": body.elapsed_ms,
                "client_capabilities": body.client_capabilities,
                "platform": body.platform,
            },
            severity="medium",
        )
    except Exception as e:  # noqa: BLE001
        _audit_silent_logger.error(
            f"Direct passkey client-error report failed: {e}", exc_info=True
        )

    return Response(status_code=204)


async def _publish_direct_passkey_verification(
    user: User, credential: WebAuthnCredential, client_ip: str
) -> str:
    credential_id = credential.credential_id
    created_at = datetime.now(UTC).isoformat()
    pin_data = _passkey_setup_metadata(user, credential_id, client_ip, created_at)
    for key in (f"cert_pin:{credential_id}", f"cert_pin:device:{credential_id}"):
        if not await db.set(key, pin_data):
            raise RuntimeError("Direct passkey metadata storage was not confirmed")

    verification_token = secrets.token_urlsafe(32)
    verification_data = {
        "device_uuid": credential_id,
        "username": user.username,
        "user_uuid": user.uuid,
        "public_key_pem": credential.public_key,
        "key_storage_method": "tpm_webauthn",
        "context": "first_boot_setup_tpm",
        "created_at": created_at,
        "client_ip": client_ip,
        "verified": False,
    }
    if not await db.set(
        f"cert_verification:{verification_token}", verification_data, expire=3600
    ):
        raise RuntimeError("Direct passkey verification storage was not confirmed")
    return verification_token


async def _cleanup_direct_passkey_setup(setup_id: str) -> None:
    try:
        await setup_pin_manager.cleanup(setup_id)
    except Exception as error:
        _audit_silent_logger.warning(
            "Direct passkey PIN cleanup failed (%s)", type(error).__name__
        )

    for prefix in (
        "pin_validation_session",
        "setup_challenge",
        "direct_passkey_challenge",
    ):
        try:
            await db.delete(f"{prefix}:{setup_id}")
        except Exception as error:
            _audit_silent_logger.warning(
                "Direct passkey setup cleanup failed (%s)", type(error).__name__
            )


async def _publish_direct_passkey_proof(
    user: User, credential_id: str, client_ip: str
) -> None:
    try:
        saved = await db.set(
            f"setup_verified_key:{client_ip}",
            {
                "username": user.username,
                "user_uuid": user.uuid,
                "device_uuid": credential_id,
                "auth_method": "webauthn",
                "verified_at": datetime.now(UTC).isoformat(),
                "client_ip": client_ip,
                "context": "first_boot_setup_webauthn",
            },
            expire=600,
        )
        if not saved:
            raise RuntimeError("Setup proof storage was not confirmed")
    except Exception as error:
        _audit_silent_logger.warning(
            "Direct passkey setup proof unavailable (%s)", type(error).__name__
        )


async def _direct_passkey_session_response(
    request: Request,
    enrolled_user: User,
    credential: WebAuthnCredential,
    client_ip: str,
    result: dict[str, Any],
) -> JSONResponse:
    from ...auth.tokens import token_manager
    from ._helpers import handle_vlan_transition, set_auth_cookie

    credential_id = credential.credential_id
    try:
        async with verified_certificate_account(
            enrolled_user.username, require_admin=True, expected_uuid=enrolled_user.uuid
        ) as user:
            result["vlan_transition"] = await handle_vlan_transition(
                client_ip=client_ip,
                certificate_serial=credential_id,
                username=user.username,
                flow_label="DIRECT-SETUP-WEBAUTHN",
            )
            tokens = await token_manager.create_tokens(
                user=user,
                request=request,
                extra_claims={
                    "auth_method": "webauthn",
                    "2fa_verified": True,
                    "credential_id": credential_id[:16],
                    "setup_session": True,
                },
                access_token_ttl_minutes=1440,
            )
            response = JSONResponse(
                content={
                    **result,
                    "session_ready": True,
                    "auth_proof": "webauthn_cookie",
                    "message": _("Passkey registered. Now verify your device access."),
                    "credential": {"id": credential_id, "name": credential.name},
                }
            )
            set_auth_cookie(response, tokens)
            await _publish_direct_passkey_proof(user, credential_id, client_ip)
            return response
    except Exception as error:
        _audit_silent_logger.warning(
            "Direct passkey session unavailable (%s)", type(error).__name__
        )
        return JSONResponse(
            content={
                **result,
                "session_ready": False,
                "auth_proof": None,
                "message": _("Passkey registered. Please re-authenticate to continue."),
            }
        )


@router.post("/direct-passkey/verify", response_model=dict, responses=PUBLIC_RESPONSES)
async def direct_passkey_verify(
    request: Request, body: DirectPasskeyVerifyRequest
) -> JSONResponse:
    from ...core.config import is_setup_ap_ip
    from ...network import setup_ap_manager

    try:
        client_ip = get_client_ip(request)
        if await setup_ap_manager.is_admin_configured():
            return APIResponseHelper.forbidden("Administrator is already configured")

        session_result = await session_validator.validate_for_webauthn(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )
        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

        binding = await db.get(f"direct_passkey_challenge:{body.setup_id}")
        if not isinstance(binding, dict):
            return APIResponseHelper.validation_error("Challenge expired")
        admin_username = (session_result.setup_data or {}).get(
            "admin_username", "admin"
        )
        challenge = binding.get("challenge")
        user_uuid = binding.get("temp_user_uuid")
        if (
            binding.get("admin_username") != admin_username
            or not isinstance(challenge, str)
            or not challenge
            or not isinstance(user_uuid, str)
            or not user_uuid
        ):
            return APIResponseHelper.validation_error("Challenge expired")

        temp_user = User(
            username=admin_username,
            full_name=DEFAULT_ADMIN_FULL_NAME,
            email=DEFAULT_ADMIN_EMAIL_TEMPLATE.format(username=admin_username),
            hashed_password=WEBAUTHN_ONLY_PASSWORD,
            roles=DEFAULT_ADMIN_ROLES,
            is_active=True,
            uuid=user_uuid,
        )
        credential, _, error_response = await _enrol_first_admin_credential(
            webauthn_manager=WebAuthnManager(),
            temp_user=temp_user,
            response=WebAuthnRegistrationResponse(**body.credential),
            credential_name="Admin Device (Direct Setup)",
            authenticator_attachment="platform",
            device_type="desktop",
            admin_username=admin_username,
            client_ip=client_ip,
            flow="Direct",
            expected_challenge=challenge,
        )
        if error_response is not None:
            return error_response
        assert credential is not None

        verification_token = await _publish_direct_passkey_verification(
            temp_user, credential, client_ip
        )
        await _cleanup_direct_passkey_setup(body.setup_id)
        result = {
            "success": True,
            "verification_token": verification_token,
            "device_uuid": credential.credential_id,
            "vlan_transition": None,
            "connection_type": "wifi" if is_setup_ap_ip(client_ip) else "lan",
            "wifi_setup_required": not await setup_ap_manager.is_main_wifi_configured(),
        }
        return await _direct_passkey_session_response(
            request, temp_user, credential, client_ip, result
        )
    except Exception as error:
        _audit_silent_logger.error(
            "Direct passkey verification failed (%s)", type(error).__name__
        )
        return APIResponseHelper.internal_error("Passkey verification failed")
