#!/usr/bin/env python3

import base64
import hashlib
import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast

from api.registration.certificate.schemas import (
    TpmChallengeResponse,
    TpmIssuedCertificateResponse,
)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from api.core.config import AppConfig

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from api.i18n import _
from api.infrastructure.logging.audit_logger import audit_logger

from ...auth.services import (
    admin_user_factory,
    session_validator,
    zone_assigner,
)
from ...core.config import _get_system_value, get_config
from ...core.database import db
from ...infrastructure.error_handling.error_responses import APIResponseHelper
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.setup import setup_pin_manager
from ...network.utilities import get_client_ip
from ._helpers import sign_client_certificate
from ._helpers.webauthn_attestation_parser import (
    parse_attestation_public_key,
    parse_credential_id,
)
from .core_routes import _get_domain_host

_audit_silent_logger = get_module_logger(__name__)

_TPM_KEYGEN_CHALLENGE_TTL = 300

class TpmKeygenChallengeRequest(BaseModel):

    setup_id: str = Field(
        ...,
        min_length=20,
        max_length=50,
        pattern=r"^[A-Za-z0-9_-]{20,50}$",
        description="Setup session ID from PIN validation",
    )
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation",
    )


class DeviceFingerprintData(BaseModel):

    ua_family: str = Field(default="unknown", max_length=100)
    display_class: str = Field(
        default="unknown", pattern=r"^(small|medium|large|xlarge|unknown)$"
    )
    timezone_offset: int = Field(default=0, ge=-720, le=840)
    lang_primary: str = Field(default="unknown", max_length=10)


class TpmCertificateGenerateRequest(BaseModel):

    setup_id: str = Field(
        ...,
        min_length=20,
        max_length=50,
        pattern=r"^[A-Za-z0-9_-]{20,50}$",
        description="Setup session ID from PIN validation",
    )
    session_token: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Session token from PIN validation",
    )
    admin_username: str = Field(
        ...,
        min_length=3,
        max_length=50,
        pattern=r"^[a-zA-Z][a-zA-Z0-9_-]{2,49}$",
        description="Admin username for certificate CN",
    )
    attestation_object: str = Field(
        ...,
        min_length=50,
        max_length=65536,
        description="Base64url-encoded WebAuthn attestation object",
    )
    client_data_json: str = Field(
        ...,
        min_length=20,
        max_length=8192,
        description="Base64url-encoded WebAuthn client data JSON",
    )
    challenge: str = Field(
        ...,
        min_length=20,
        max_length=100,
        description="Original challenge from /tpm-keygen/challenge",
    )
    cert_pin_hash: str = Field(
        ...,
        min_length=64,
        max_length=128,
        description="SHA-256 hash of certificate PIN (hex encoded)",
    )
    cert_pin_salt: str = Field(
        ...,
        min_length=32,
        max_length=64,
        description="Salt used for PIN hashing (hex encoded)",
    )
    key_storage_method: str = Field(
        ...,
        pattern=r"^(tpm_webauthn|secure_enclave_webauthn)$",
        description="Hardware key storage method",
    )
    device_fingerprint: DeviceFingerprintData | None = Field(
        default=None, description="Device fingerprint for anomaly detection"
    )

    @field_validator("cert_pin_hash")
    @classmethod
    def validate_pin_hash(cls, v: str) -> str:
        if not re.match(r"^[a-fA-F0-9]{64,128}$", v):
            raise ValueError("Invalid PIN hash format: must be hex-encoded SHA-256")
        return v.lower()

    @field_validator("attestation_object")
    @classmethod
    def validate_attestation_base64url(cls, v: str) -> str:
        if not re.match(r"^[A-Za-z0-9_-]+$", v):
            raise ValueError("Invalid base64url encoding for attestation object")
        return v


async def _tpm_client_data_hash(
    body: TpmCertificateGenerateRequest, expected_challenge: str
) -> bytes:
    from api.auth.webauthn.manager import webauthn_manager

    validation = await webauthn_manager._validate_client_data_json(
        body.client_data_json, "webauthn.create"
    )
    if not validation.is_valid:
        raise ValueError(f"Invalid WebAuthn client data: {validation.error}")
    challenge = validation.data["challenge"]
    if not isinstance(challenge, str) or not secrets.compare_digest(
        challenge.encode("utf-8"), expected_challenge.encode("utf-8")
    ):
        raise ValueError("WebAuthn challenge mismatch")
    return hashlib.sha256(validation.data["raw_client_data"]).digest()


def _extract_tpm_credential_id(body: TpmCertificateGenerateRequest) -> str | None:
    try:
        credential_id_raw = parse_credential_id(body.attestation_object)
        credential_id_b64url = (
            base64.urlsafe_b64encode(credential_id_raw).rstrip(b"=").decode()
        )
        get_module_logger(__name__).info(
            f"Extracted credential ID (len={len(credential_id_raw)}) from attestation"
        )
    except Exception as cred_id_error:
        get_module_logger(__name__).warning(
            f"Could not extract credential ID from attestation: {cred_id_error}"
        )
        credential_id_b64url = None

    return credential_id_b64url


async def _sync_tpm_credential(
    body: TpmCertificateGenerateRequest,
    public_key: "ec.EllipticCurvePublicKey | rsa.RSAPublicKey",
    credential_id_b64url: str | None,
    public_key_pem_str: str,
) -> None:
    from cryptography.hazmat.primitives import serialization as crypto_serialization

    if credential_id_b64url and public_key_pem_str:
        try:
            from ...auth.models import WebAuthnCredential
            from ...auth.webauthn.manager import WebAuthnManager

            public_key_der_b64 = base64.b64encode(
                public_key.public_bytes(
                    encoding=crypto_serialization.Encoding.DER,
                    format=crypto_serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).decode()

            tpm_credential = WebAuthnCredential(
                credential_id=credential_id_b64url,
                public_key=public_key_der_b64,
                algorithm=-7,
                user_id=body.admin_username,
                name="Admin Device (TPM Setup)",
                sign_count=0,
                authenticator_attachment="cross-platform",
                device_name="Admin Device (Initial Setup)",
                device_type="phone",
                is_primary=True,
            )

            wm = WebAuthnManager()
            await wm._save_user_credentials(body.admin_username, [tpm_credential])
            get_module_logger(__name__).info(
                f"TPM credential synced to WebAuthn store for {body.admin_username}"
            )
        except Exception as sync_error:
            get_module_logger(__name__).warning(
                f"Failed to sync TPM credential to WebAuthn store: {sync_error}"
            )


@dataclass(frozen=True, slots=True)
class _TpmCertificateIdentity:

    user_uuid: str
    device_uuid: str
    cert_serial: int
    credential_id_b64url: str | None
    client_ip: str


@dataclass(frozen=True, slots=True)
class _TpmCertificateOutput:

    identity: _TpmCertificateIdentity
    cert_result: dict[str, Any]
    verification_token: str


async def _store_tpm_pin(
    body: TpmCertificateGenerateRequest,
    public_key: "ec.EllipticCurvePublicKey | rsa.RSAPublicKey",
    identity: _TpmCertificateIdentity,
) -> str:
    from cryptography.hazmat.primitives import serialization as crypto_serialization

    public_key_pem_str = public_key.public_bytes(
        encoding=crypto_serialization.Encoding.PEM,
        format=crypto_serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    pin_data = {
        "pin_hash": body.cert_pin_hash,
        "pin_salt": body.cert_pin_salt,
        "username": body.admin_username,
        "user_uuid": identity.user_uuid,
        "device_uuid": identity.device_uuid,
        "certificate_serial": identity.cert_serial,
        "key_storage_method": body.key_storage_method,
        "credential_id_b64url": identity.credential_id_b64url,
        "public_key_pem": public_key_pem_str,
        "created_at": datetime.now(UTC).isoformat(),
        "created_ip": identity.client_ip,
        "attempts": 0,
        "locked_until": None,
    }
    await _store_required_tpm_record(f"cert_pin:{identity.cert_serial}", pin_data)
    await _store_required_tpm_record(
        f"cert_pin:device:{identity.device_uuid}", pin_data
    )
    return public_key_pem_str


async def _record_tpm_setup_proof(
    body: TpmCertificateGenerateRequest, identity: _TpmCertificateIdentity
) -> None:
    await _store_required_tpm_record(
        f"setup_verified_key:{identity.client_ip}",
        {
            "username": body.admin_username,
            "user_uuid": identity.user_uuid,
            "device_uuid": identity.device_uuid,
            "auth_method": "webauthn",
            "key_storage_method": body.key_storage_method,
            "verified_at": datetime.now(UTC).isoformat(),
            "client_ip": identity.client_ip,
            "context": "first_boot_setup_tpm",
        },
        expire=600,
    )


async def _create_tpm_verification_token(
    body: TpmCertificateGenerateRequest,
    identity: _TpmCertificateIdentity,
    public_key_pem_str: str,
) -> str:
    verification_token = secrets.token_urlsafe(32)
    verification_data = {
        "cert_serial": str(identity.cert_serial),
        "device_uuid": identity.device_uuid,
        "username": body.admin_username,
        "user_uuid": identity.user_uuid,
        "key_storage_method": body.key_storage_method,
        "credential_id_b64url": identity.credential_id_b64url,
        "created_at": datetime.now(UTC).isoformat(),
        "verified": False,
        "client_ip": identity.client_ip,
        "context": "first_boot_setup_tpm",
        "public_key_pem": public_key_pem_str,
    }
    await _store_required_tpm_record(
        f"cert_verification:{verification_token}", verification_data, expire=1800
    )
    return verification_token


async def _store_required_tpm_record(
    key: str, value: object, expire: int | None = None
) -> None:
    if not await db.set(key, value, expire=expire):
        raise RuntimeError("Required TPM setup storage was not confirmed")


async def _store_tpm_device_identity(
    body: TpmCertificateGenerateRequest,
    user_uuid: str,
    device_uuid: str,
    credential_id_b64url: str | None,
    client_ip: str,
) -> None:
    from ...core.database_keys import DatabaseKeys

    device_uuid_key = DatabaseKeys.device_uuid_key(device_uuid)
    await _store_required_tpm_record(
        device_uuid_key,
        {
            "device_uuid": device_uuid,
            "user_uuid": user_uuid,
            "username": body.admin_username,
            "key_storage_method": body.key_storage_method,
            "credential_id_b64url": credential_id_b64url,
            "created_at": datetime.now(UTC).isoformat(),
            "created_ip": client_ip,
        },
    )

    if credential_id_b64url:
        credential_to_device_key = DatabaseKeys.webauthn_credential_key(
            credential_id_b64url
        )
        await _store_required_tpm_record(
            credential_to_device_key,
            {
                "device_uuid": device_uuid,
                "user_uuid": user_uuid,
                "username": body.admin_username,
                "key_storage_method": body.key_storage_method,
                "created_at": datetime.now(UTC).isoformat(),
                "created_ip": client_ip,
            },
        )


async def _authorize_initial_tpm_device(
    body: TpmCertificateGenerateRequest,
    device_uuid: str,
    cert_serial: int,
    client_ip: str,
) -> None:
    device_fingerprint_hash = None
    device_info = None
    if body.device_fingerprint:
        from ...devices.fingerprinting import (
            DisplayClass,
            FingerprintFactors,
            device_fingerprint_manager,
        )

        try:
            display_class = DisplayClass(body.device_fingerprint.display_class)
        except ValueError:
            display_class = DisplayClass.UNKNOWN

        factors = FingerprintFactors(
            ua_family=body.device_fingerprint.ua_family,
            display_class=display_class,
            timezone_offset=body.device_fingerprint.timezone_offset,
            lang_primary=body.device_fingerprint.lang_primary,
        )

        device_fingerprint_hash = device_fingerprint_manager._generate_fingerprint_hash(
            factors
        )
        device_info = {
            "ua_family": body.device_fingerprint.ua_family,
            "display_class": body.device_fingerprint.display_class,
        }

    pending_auth = {
        "device_uuid": device_uuid,
        "certificate_serial": str(cert_serial),
        "device_fingerprint_hash": device_fingerprint_hash,
        "device_info": device_info,
        "client_ip": client_ip,
        "requested_zone": "admin",
        "username": body.admin_username,
        "key_storage_method": body.key_storage_method,
        "status": "pending",
        "created_at": datetime.now(UTC).isoformat(),
        "expires_at": (datetime.now(UTC) + timedelta(minutes=30)).isoformat(),
    }
    await _store_required_tpm_record(
        f"device_auth_pending:{cert_serial}", pending_auth, expire=1800
    )

    from ...network import setup_ap_manager

    is_on_setup_ap = setup_ap_manager.is_client_on_setup_ap(client_ip)
    zone_result = await zone_assigner.assign_admin_device(
        device_uuid=device_uuid,
        cert_serial=str(cert_serial),
        username=body.admin_username,
        client_ip=client_ip,
        zone="admin",
        defer_ip_migration=is_on_setup_ap,
        use_current_ip=True,
    )

    if zone_result.success:
        pending_auth["status"] = "confirmed"
        pending_auth["confirmed_at"] = datetime.now(UTC).isoformat()
        pending_auth["confirmed_by"] = "initial_setup"
        await db.delete(f"device_auth_pending:{cert_serial}")
        get_module_logger(__name__).info(
            f"FLOW[TPM-CERT]: Initial admin device auto-confirmed for cert:{str(cert_serial)[:16]}..."
        )


async def _register_tpm_device_fingerprint(
    body: TpmCertificateGenerateRequest,
    device_uuid: str,
    cert_serial: int,
    client_ip: str,
) -> None:
    if body.device_fingerprint:
        try:
            from ...devices.fingerprinting import (
                DisplayClass,
                FingerprintFactors,
                device_fingerprint_manager,
            )

            try:
                display_class = DisplayClass(body.device_fingerprint.display_class)
            except ValueError:
                display_class = DisplayClass.UNKNOWN

            factors = FingerprintFactors(
                ua_family=body.device_fingerprint.ua_family,
                display_class=display_class,
                timezone_offset=body.device_fingerprint.timezone_offset,
                lang_primary=body.device_fingerprint.lang_primary,
            )

            await device_fingerprint_manager.register_fingerprint(
                device_uuid=device_uuid,
                factors=factors,
                client_ip=client_ip,
                certificate_serial=str(cert_serial),
            )
        except Exception as fp_error:
            get_module_logger(__name__).warning(
                f"FLOW[TPM-CERT]: Device fingerprint registration failed: {fp_error}"
            )


async def _cleanup_tpm_setup_session(body: TpmCertificateGenerateRequest) -> None:
    await setup_pin_manager.cleanup(body.setup_id)
    for key in [
        f"pin_validation_session:{body.setup_id}",
        f"setup_challenge:{body.setup_id}",
    ]:
        try:
            await db.delete(key)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )


async def _verify_and_claim_tpm_key(
    body: TpmCertificateGenerateRequest, expected_challenge: str
) -> "ec.EllipticCurvePublicKey | rsa.RSAPublicKey":
    client_data_hash = await _tpm_client_data_hash(body, expected_challenge)

    public_key = await parse_attestation_public_key(
        body.attestation_object, client_data_hash
    )
    if not await db.set_nx(
        f"tpm_keygen_used:{body.setup_id}:{body.challenge}",
        True,
        expire=2 * _TPM_KEYGEN_CHALLENGE_TTL,
    ):
        raise ValueError("Challenge already used or storage unavailable")
    await db.delete(f"tpm_keygen_challenge:{body.setup_id}")
    get_module_logger(__name__).info(
        f"Extracted {type(public_key).__name__} from WebAuthn attestation "
        f"(method: {body.key_storage_method})"
    )

    return public_key


async def _audit_tpm_attestation_rejection(
    body: TpmCertificateGenerateRequest, client_ip: str, parse_error: ValueError
) -> None:
    get_module_logger(__name__).warning(
        f"WebAuthn attestation parse/verify failed from {client_ip}: {parse_error}"
    )
    try:
        await audit_logger.log_security_event(
            event_type="webauthn_attestation_rejected",
            username=body.admin_username,
            ip_address=client_ip,
            details={
                "method": body.key_storage_method,
                "setup_id": body.setup_id,
                "reason": str(parse_error)[:200],
            },
            severity="high",
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "webauthn_attestation_rejected audit emit failed",
            exc_info=_audit_exc,
        )


async def _complete_tpm_first_boot(body: TpmCertificateGenerateRequest) -> None:
    from ...infrastructure.setup import invalidate_pre_admin_cache
    from ...startup.first_boot import mark_first_boot_complete

    try:
        mark_first_boot_complete()
    except OSError as marker_err:
        get_module_logger(__name__).error(
            f"TPM cert: first-boot marker write failed "
            f"(cert already issued, continuing): {marker_err}"
        )
    invalidate_pre_admin_cache()

    from ...admin.setup import setup_manager

    await setup_manager.complete_initial_admin_setup(body.admin_username)


async def _audit_tpm_certificate_issuance(
    body: TpmCertificateGenerateRequest, client_ip: str, device_uuid: str
) -> None:
    await audit_logger.log_security_event(
        event_type="admin_certificate_generated",
        username=body.admin_username,
        ip_address=client_ip,
        details={
            "success": True,
            "method": "certificate",
            "setup_id": body.setup_id,
            "device_uuid": device_uuid,
            "key_storage_method": body.key_storage_method,
            "context": "first_boot_setup_tpm",
        },
        severity="low",
    )

    get_module_logger(__name__).info(
        f"TPM-backed certificate generated for {body.admin_username} "
        f"(method: {body.key_storage_method}) from {client_ip}"
    )


async def _validate_tpm_setup_request(
    body: TpmCertificateGenerateRequest, client_ip: str
) -> dict[str, Any] | JSONResponse:
    from ...network import setup_ap_manager

    if await setup_ap_manager.is_admin_configured():
        get_module_logger(__name__).warning(
            f"TPM certificate generation blocked - admin already configured (IP: {client_ip})"
        )
        return APIResponseHelper.forbidden("Administrator is already configured")

    session_result = await session_validator.validate_for_certificate(
        setup_id=body.setup_id,
        session_token=body.session_token,
        client_ip=client_ip,
    )

    if not session_result.is_valid:
        return APIResponseHelper.validation_error(session_result.error_message)

    stored_challenge_data = await db.get(f"tpm_keygen_challenge:{body.setup_id}")
    if not stored_challenge_data:
        get_module_logger(__name__).warning(
            f"TPM keygen challenge not found or expired for setup:{body.setup_id[:8]}..."
        )
        return APIResponseHelper.validation_error(
            "Challenge expired or invalid. Please try again."
        )

    if stored_challenge_data["challenge"] != body.challenge:
        get_module_logger(__name__).warning(
            f"TPM keygen challenge mismatch for setup:{body.setup_id[:8]}..."
        )
        return APIResponseHelper.validation_error("Challenge mismatch")

    return stored_challenge_data


async def _prepare_tpm_device_identity(
    body: TpmCertificateGenerateRequest,
    client_ip: str,
    credential_id_b64url: str | None,
) -> tuple[str, str]:
    user_data = await db.get_user_safe(body.admin_username)
    if user_data and user_data.get("uuid"):
        user_uuid = user_data.get("uuid")
    else:
        user_uuid = str(uuid.uuid4())
        get_module_logger(__name__).info(
            f"FLOW[TPM-CERT]: Generated new user UUID: {user_uuid[:8]}..."
        )

    device_uuid = str(uuid.uuid4())
    get_module_logger(__name__).info(
        f"FLOW[TPM-CERT]: Generated device UUID: {device_uuid[:8]}..."
    )

    await _store_tpm_device_identity(
        body, user_uuid, device_uuid, credential_id_b64url, client_ip
    )

    return cast("str", user_uuid), device_uuid


async def _create_tpm_admin(
    body: TpmCertificateGenerateRequest, identity: _TpmCertificateIdentity
) -> JSONResponse | None:
    user_result = await admin_user_factory.create_admin_user(
        username=body.admin_username,
        auth_method="webauthn",
        certificate_serial=str(identity.cert_serial),
        two_fa_method="pin",
        client_ip=identity.client_ip,
        user_uuid=identity.user_uuid,
    )
    if not user_result.success:
        get_module_logger(__name__).error(
            f"FLOW[TPM-CERT]: User creation failed: {user_result.error_message}"
        )
        return APIResponseHelper.internal_error("Failed to create admin user")
    try:
        await _record_tpm_setup_proof(body, identity)
    except Exception as proof_err:
        get_module_logger(__name__).error(
            f"SEC-BLOCKER-01: failed to mint setup_verified_key for {identity.client_ip}: {proof_err}",
            exc_info=True,
        )
        return APIResponseHelper.internal_error("Failed to record setup verification")
    return None


def _build_tpm_certificate_response(
    body: TpmCertificateGenerateRequest,
    request: Request,
    config: "AppConfig",
    output: _TpmCertificateOutput,
) -> JSONResponse:
    request_host = _get_domain_host(
        request.headers.get(
            "host",
            f"setup.{_get_system_value('GADNET_HOSTNAME', 'gadnet.local')}:{config.network.GADNET_PORT}",
        ),
        config,
    )
    redirect_url = f"https://{request_host}/registration/certificate/service-restarting"
    return JSONResponse(
        content={
            "success": True,
            "message": _("TPM-backed certificate generated successfully"),
            "certificate_pem": output.cert_result["certificate_pem"],
            "device_uuid": output.identity.device_uuid,
            "expires_at": output.cert_result["expires_at"],
            "ca_chain_pem": output.cert_result.get("ca_chain_pem", ""),
            "verification_token": output.verification_token,
            "key_storage_method": body.key_storage_method,
            "credential_id": output.identity.credential_id_b64url,
            "redirect_url": redirect_url,
        }
    )


router = APIRouter()


@router.post(
    "/tpm-keygen/challenge",
    responses={200: {"model": TpmChallengeResponse}},
)
async def tpm_keygen_challenge(body: TpmKeygenChallengeRequest, request: Request):
    try:
        client_ip = get_client_ip(request)

        from ...network import setup_ap_manager

        if await setup_ap_manager.is_admin_configured():
            get_module_logger(__name__).warning(
                f"TPM keygen challenge blocked - admin already configured (IP: {client_ip})"
            )
            return APIResponseHelper.forbidden("Administrator is already configured")

        session_result = await session_validator.validate_for_certificate(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )

        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

        challenge = secrets.token_urlsafe(32)

        stored = await db.set(
            f"tpm_keygen_challenge:{body.setup_id}",
            {
                "challenge": challenge,
                "created_at": datetime.now(UTC).isoformat(),
                "client_ip": client_ip,
            },
            expire=_TPM_KEYGEN_CHALLENGE_TTL,
        )

        if not stored:
            raise RuntimeError("TPM keygen challenge storage was not confirmed")

        get_module_logger(__name__).info(
            f"TPM keygen challenge generated for setup:{body.setup_id[:8]}... from {client_ip}"
        )

        return JSONResponse(content={"success": True, "challenge": challenge})

    except Exception as e:
        get_module_logger(__name__).error(
            f"TPM keygen challenge error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Failed to generate challenge")


@router.post(
    "/tpm-keygen/generate",
    responses={200: {"model": TpmIssuedCertificateResponse}},
)
async def tpm_keygen_generate(body: TpmCertificateGenerateRequest, request: Request):
    try:
        client_ip = get_client_ip(request)
        config = get_config()

        stored_challenge_data = await _validate_tpm_setup_request(body, client_ip)
        if isinstance(stored_challenge_data, JSONResponse):
            return stored_challenge_data

        try:
            public_key = await _verify_and_claim_tpm_key(
                body, stored_challenge_data["challenge"]
            )
        except ValueError as parse_error:
            await _audit_tpm_attestation_rejection(body, client_ip, parse_error)
            return APIResponseHelper.validation_error(
                f"Invalid attestation: {parse_error}"
            )

        credential_id_b64url = _extract_tpm_credential_id(body)

        from api.certificates import InternalCAManager

        ca_manager = InternalCAManager()
        ca_result = await ca_manager.ensure_ca_infrastructure()

        if not ca_result.get("success"):
            get_module_logger(__name__).error(
                f"CA infrastructure not available: {ca_result.get('errors')}"
            )
            return APIResponseHelper.internal_error(
                "Certificate authority not available"
            )

        await ca_manager.ensure_ca_bundle()

        user_uuid, device_uuid = await _prepare_tpm_device_identity(
            body, client_ip, credential_id_b64url
        )

        cert_result = await sign_client_certificate(
            ca_manager=ca_manager,
            public_key=public_key,
            username=body.admin_username,
            user_uuid=user_uuid,
            device_uuid=device_uuid,
            validity_days=365,
        )

        if not cert_result.get("success"):
            get_module_logger(__name__).error(
                f"Failed to sign TPM certificate: {cert_result.get('error')}"
            )
            return APIResponseHelper.internal_error("Failed to generate certificate")

        cert_serial = cert_result["serial_number"]

        identity = _TpmCertificateIdentity(
            user_uuid, device_uuid, cert_serial, credential_id_b64url, client_ip
        )
        public_key_pem_str = await _store_tpm_pin(body, public_key, identity)

        admin_error = await _create_tpm_admin(body, identity)
        if admin_error is not None:
            return admin_error

        await _sync_tpm_credential(
            body, public_key, credential_id_b64url, public_key_pem_str
        )

        await _complete_tpm_first_boot(body)

        await _authorize_initial_tpm_device(body, device_uuid, cert_serial, client_ip)

        await _register_tpm_device_fingerprint(
            body, device_uuid, cert_serial, client_ip
        )

        await _cleanup_tpm_setup_session(body)

        verification_token = await _create_tpm_verification_token(
            body, identity, public_key_pem_str
        )

        await _audit_tpm_certificate_issuance(body, client_ip, device_uuid)

        output = _TpmCertificateOutput(identity, cert_result, verification_token)
        return _build_tpm_certificate_response(body, request, config, output)

    except Exception as e:
        get_module_logger(__name__).error(
            f"TPM certificate generation error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("TPM certificate generation failed")
