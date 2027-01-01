#!/usr/bin/env python3

import asyncio
import hashlib
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from collections.abc import Callable
    from logging import Logger

    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from prometheus_client import Histogram

    from api.certificates import InternalCAManager
    from api.core.config import AppConfig

from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator

from api.i18n import _
from api.infrastructure.logging.audit_logger import audit_logger

from ...auth.services import (
    admin_user_factory,
    session_validator,
    zone_assigner,
)
from ...core.config import _get_system_value, get_config, router_hostname
from ...core.database import db
from ...core.exceptions import HTTPAuthorizationError, HTTPConflictError
from ...infrastructure.error_handling.error_responses import APIResponseHelper
from ...infrastructure.errors import (
    PUBLIC_RESPONSES,
    SETUP_FINALIZE_RESPONSES,
    FinalizeSetupResponse,
    GenerateCertificateResponse,
    RetryZonesResponse,
)
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.setup import setup_pin_manager
from ._helpers import (
    get_csrf_token_from_request,
    parse_custom_csr,
    sign_client_certificate,
    validate_client_public_key,
)

def _get_domain_host(request_host: str, config) -> str:
    hostname = request_host.split(":", maxsplit=1)[0]
    port = (
        request_host.split(":")[1]
        if ":" in request_host
        else str(config.network.GADNET_PORT)
    )
    try:
        ipaddress.ip_address(hostname)
        gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
        hostname = f"setup.{gadnet_hostname}"
    except ValueError as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )
    return f"{hostname}:{port}"


_CERT_ISSUED_TTL_SECONDS = 1800
_CERT_ISSUE_INFLIGHT_TTL_SECONDS = 120
_REPLAY_POLL_INTERVAL_SECONDS = 0.5
_REPLAY_POLL_ATTEMPTS = 40


def _cert_issued_key(setup_id: str) -> str:
    return f"cert_issued:{setup_id}"


def _cert_issue_inflight_key(setup_id: str) -> str:
    return f"cert_issue_inflight:{setup_id}"


def _setup_token_hash(session_token: str) -> str:
    return hashlib.sha256(session_token.encode("utf-8")).hexdigest()


async def _prepare_certificate_device_identity(
    body: "CertificateGenerateRequest", client_ip: str
) -> tuple[str, str]:
    user_data = await db.get_user_safe(body.admin_username)
    if user_data and user_data.get("uuid"):
        user_uuid = user_data.get("uuid")
        get_module_logger(__name__).debug(
            f"FLOW[CERT-GEN]: Using existing user UUID: {user_uuid[:8]}..."
        )
    else:
        user_uuid = str(uuid.uuid4())
        get_module_logger(__name__).info(
            f"FLOW[CERT-GEN]: Generated new user UUID: {user_uuid[:8]}..."
        )

    device_uuid = str(uuid.uuid4())
    get_module_logger(__name__).info(
        f"FLOW[CERT-GEN]: Generated device UUID: {device_uuid[:8]}..."
    )

    from ...core.database_keys import DatabaseKeys

    device_uuid_key = DatabaseKeys.device_uuid_key(device_uuid)
    await _store_required_certificate_record(
        device_uuid_key,
        {
            "device_uuid": device_uuid,
            "user_uuid": user_uuid,
            "username": body.admin_username,
            "created_at": datetime.now(UTC).isoformat(),
            "created_ip": client_ip,
        },
    )

    return cast("str", user_uuid), device_uuid


async def _authorize_initial_certificate_device(
    body: "CertificateGenerateRequest",
    device_uuid: str,
    cert_serial: int,
    client_ip: str,
) -> None:
    device_fingerprint_hash = None
    device_info = None
    if body.device_fingerprint:
        from ...devices.fingerprinting import device_fingerprint_manager

        factors, device_info = _parse_fingerprint_factors(body.device_fingerprint)
        device_fingerprint_hash = device_fingerprint_manager._generate_fingerprint_hash(
            factors
        )

    from datetime import timedelta

    pending_auth = {
        "device_uuid": device_uuid,
        "certificate_serial": str(cert_serial),
        "device_fingerprint_hash": device_fingerprint_hash,
        "device_info": device_info,
        "client_ip": client_ip,
        "requested_zone": "admin",
        "username": body.admin_username,
        "status": "pending",
        "created_at": datetime.now(UTC).isoformat(),
        "expires_at": (datetime.now(UTC) + timedelta(minutes=30)).isoformat(),
    }
    await _store_required_certificate_record(
        f"device_auth_pending:{cert_serial}", pending_auth, expire=1800
    )
    get_module_logger(__name__).info(
        f"FLOW[CERT-GEN]: Device pending authorization saved for cert:{str(cert_serial)[:16]}..."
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
        await _store_required_certificate_record(
            f"device_auth_pending:{cert_serial}", pending_auth, expire=86400
        )
        get_module_logger(__name__).info(
            f"FLOW[CERT-GEN]: Initial admin device auto-confirmed for cert:{str(cert_serial)[:16]}..."
        )
    else:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-GEN]: Zone assignment incomplete: {zone_result.error_message}"
        )


async def _register_certificate_device_fingerprint(
    body: "CertificateGenerateRequest",
    device_uuid: str,
    cert_serial: int,
    client_ip: str,
) -> None:
    if body.device_fingerprint:
        try:
            from ...devices.fingerprinting import device_fingerprint_manager

            factors, _factor_rest = _parse_fingerprint_factors(body.device_fingerprint)

            await device_fingerprint_manager.register_fingerprint(
                device_uuid=device_uuid,
                factors=factors,
                client_ip=client_ip,
                certificate_serial=str(cert_serial),
            )
            get_module_logger(__name__).info(
                f"FLOW[CERT-GEN]: Device fingerprint registered for cert:{str(cert_serial)[:16]}..."
            )
        except Exception as fp_error:
            get_module_logger(__name__).warning(
                f"FLOW[CERT-GEN]: Device fingerprint registration failed: {fp_error}"
            )


async def _cleanup_certificate_setup_session(
    body: "CertificateGenerateRequest",
) -> None:
    await setup_pin_manager.cleanup(body.setup_id)
    cleanup_keys = [
        f"pin_validation_session:{body.setup_id}",
        f"setup_challenge:{body.setup_id}",
    ]
    for key in cleanup_keys:
        try:
            await db.delete(key)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )


@dataclass(frozen=True, slots=True)
class _CertificateIdentity:

    user_uuid: str
    device_uuid: str
    cert_serial: int
    client_ip: str


@dataclass(frozen=True, slots=True)
class _CertificateOutput:

    identity: _CertificateIdentity
    cert_result: dict[str, Any]
    verification_token: str


async def _store_certificate_pin(
    body: "CertificateGenerateRequest", identity: _CertificateIdentity
) -> None:
    pin_data = {
        "pin_hash": body.cert_pin_hash,
        "pin_salt": body.cert_pin_salt,
        "username": body.admin_username,
        "user_uuid": identity.user_uuid,
        "device_uuid": identity.device_uuid,
        "certificate_serial": identity.cert_serial,
        "created_at": datetime.now(UTC).isoformat(),
        "created_ip": identity.client_ip,
        "attempts": 0,
        "locked_until": None,
    }
    await _store_required_certificate_record(
        f"cert_pin:{identity.cert_serial}", pin_data
    )
    await _store_required_certificate_record(
        f"cert_pin:device:{identity.device_uuid}", pin_data
    )


async def _create_certificate_verification_token(
    body: "CertificateGenerateRequest",
    public_key: "ec.EllipticCurvePublicKey | rsa.RSAPublicKey",
    identity: _CertificateIdentity,
) -> tuple[str, str]:
    verification_token = secrets.token_urlsafe(32)
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    verification_data = {
        "cert_serial": str(identity.cert_serial),
        "device_uuid": identity.device_uuid,
        "username": body.admin_username,
        "user_uuid": identity.user_uuid,
        "created_at": datetime.now(UTC).isoformat(),
        "verified": False,
        "client_ip": identity.client_ip,
        "context": "first_boot_setup",
        "public_key_pem": public_key_pem,
    }
    await _store_required_certificate_record(
        f"cert_verification:{verification_token}", verification_data, expire=1800
    )
    get_module_logger(__name__).info(
        f"FLOW[CERT-GEN]: Created verification token for cert:{str(identity.cert_serial)[:16]}..."
    )
    return verification_token, public_key_pem


async def _record_issued_certificate(
    body: "CertificateGenerateRequest",
    identity: _CertificateIdentity,
    public_key_pem: str,
    response_payload: dict[str, Any],
) -> None:
    await _store_required_certificate_record(
        _cert_issued_key(body.setup_id),
        {
            "session_token_hash": _setup_token_hash(body.session_token),
            "public_key_pem": public_key_pem,
            "username": body.admin_username,
            "user_uuid": identity.user_uuid,
            "device_uuid": identity.device_uuid,
            "cert_serial": str(identity.cert_serial),
            "created_ip": identity.client_ip,
            "issued_at": datetime.now(UTC).isoformat(),
            "payload": response_payload,
        },
        expire=_CERT_ISSUED_TTL_SECONDS,
    )


async def _create_certificate_admin(
    body: "CertificateGenerateRequest", identity: _CertificateIdentity
) -> JSONResponse | None:
    from .tls_probe import mark_keystore_pending

    await mark_keystore_pending(
        str(identity.cert_serial),
        body.admin_username,
        identity.device_uuid,
        identity.user_uuid,
    )
    user_result = await admin_user_factory.create_admin_user(
        username=body.admin_username,
        auth_method="certificate",
        certificate_serial=str(identity.cert_serial),
        two_fa_method="pin",
        client_ip=identity.client_ip,
        user_uuid=identity.user_uuid,
    )
    if not user_result.success:
        get_module_logger(__name__).error(
            f"FLOW[CERT-GEN]: User creation failed: {user_result.error_message}"
        )
        return APIResponseHelper.internal_error("Failed to create admin user")
    try:
        await _mint_setup_proof(
            identity.client_ip,
            body.admin_username,
            identity.user_uuid,
            identity.device_uuid,
        )
    except Exception as proof_err:
        get_module_logger(__name__).error(
            f"SEC-BLOCKER-01: failed to mint setup_verified_key for {identity.client_ip}: {proof_err}",
            exc_info=True,
        )
        return APIResponseHelper.internal_error("Failed to record setup verification")
    return None


async def _complete_certificate_first_boot(body: "CertificateGenerateRequest") -> None:
    from ...infrastructure.setup import invalidate_pre_admin_cache
    from ...startup.first_boot import mark_first_boot_complete

    try:
        mark_first_boot_complete()
    except OSError as marker_err:
        get_module_logger(__name__).error(
            f"FLOW[CERT-GEN]: First-boot marker write failed "
            f"(cert already issued, continuing): {marker_err}"
        )
    invalidate_pre_admin_cache()

    from ...admin.setup import setup_manager

    await setup_manager.complete_initial_admin_setup(body.admin_username)


def _build_certificate_response_payload(
    body: "CertificateGenerateRequest",
    request: Request,
    config: "AppConfig",
    output: _CertificateOutput,
) -> dict[str, Any]:
    request_host = _get_domain_host(
        request.headers.get(
            "host",
            f"setup.{_get_system_value('GADNET_HOSTNAME', 'gadnet.local')}:{config.network.GADNET_PORT}",
        ),
        config,
    )
    redirect_url = f"https://{request_host}/registration/certificate/service-restarting"
    response_payload = {
        "success": True,
        "message": _("Certificate generated successfully"),
        "certificate_pem": output.cert_result["certificate_pem"],
        "device_uuid": output.identity.device_uuid,
        "expires_at": output.cert_result["expires_at"],
        "ca_chain_pem": output.cert_result.get("ca_chain_pem", ""),
        "verification_token": output.verification_token,
        "redirect_url": redirect_url,
    }
    return response_payload


async def _audit_certificate_issuance(
    body: "CertificateGenerateRequest", identity: _CertificateIdentity
) -> None:
    await audit_logger.log_security_event(
        event_type="admin_certificate_generated",
        username=body.admin_username,
        ip_address=identity.client_ip,
        details={
            "success": True,
            "method": "certificate",
            "setup_id": body.setup_id,
            "device_uuid": identity.device_uuid,
            "context": "first_boot_setup",
        },
        severity="low",
    )


async def _authorize_certificate_issuance(
    body: "CertificateGenerateRequest", client_ip: str
) -> JSONResponse | None:
    superseded = False
    if body.supersede is not None:
        supersede_error = await _supersede_previous_issuance(body, client_ip)
        if supersede_error is not None:
            return supersede_error
        superseded = True

    from ...network import setup_ap_manager

    if not superseded and await setup_ap_manager.is_admin_configured():
        get_module_logger(__name__).warning(
            f"Certificate generation blocked - admin already configured (IP: {client_ip})"
        )
        return APIResponseHelper.forbidden("Administrator is already configured")

    if not superseded:
        session_result = await session_validator.validate_for_certificate(
            setup_id=body.setup_id,
            session_token=body.session_token,
            client_ip=client_ip,
        )

        if not session_result.is_valid:
            return APIResponseHelper.validation_error(session_result.error_message)

    await _store_required_certificate_record(
        _cert_issue_inflight_key(body.setup_id),
        {
            "session_token_hash": _setup_token_hash(body.session_token),
            "started_at": datetime.now(UTC).isoformat(),
        },
        expire=_CERT_ISSUE_INFLIGHT_TTL_SECONDS,
    )

    return None


def _validate_certificate_csr(
    body: "CertificateGenerateRequest", client_ip: str
) -> "ec.EllipticCurvePublicKey | rsa.RSAPublicKey | JSONResponse":
    try:
        public_key, csr_subject, challenge, _csr_rest = parse_custom_csr(body.csr_pem)
        get_module_logger(__name__).debug(
            f"Parsed custom CSR for subject: {csr_subject}, challenge: {challenge[:20]}..."
        )
    except ValueError as csr_error:
        get_module_logger(__name__).warning(
            f"Invalid CSR from {client_ip}: {csr_error}"
        )
        return APIResponseHelper.validation_error(f"Invalid CSR: {csr_error}")
    except Exception as csr_error:
        get_module_logger(__name__).warning(
            f"CSR parsing error from {client_ip}: {csr_error}"
        )
        return APIResponseHelper.validation_error("Invalid CSR format")

    key_error = validate_client_public_key(public_key)
    if key_error:
        return APIResponseHelper.validation_error(key_error)

    return public_key


async def _prepare_certificate_ca() -> "InternalCAManager | JSONResponse":
    from api.certificates import InternalCAManager

    ca_manager = InternalCAManager()
    ca_result = await ca_manager.ensure_ca_infrastructure()

    if not ca_result.get("success"):
        get_module_logger(__name__).error(
            f"CA infrastructure not available: {ca_result.get('errors')}"
        )
        return APIResponseHelper.internal_error("Certificate authority not available")

    await ca_manager.ensure_ca_bundle()

    return ca_manager


def _observe_certificate_phase_a(
    _phase_a_start: float,
    monotonic: "Callable[[], float]",
    transition_seconds: "Histogram",
) -> None:
    try:
        transition_seconds.labels(phase="A").observe(monotonic() - _phase_a_start)
    except Exception as _metric_exc:
        _audit_silent_logger.debug(
            "transition_seconds{phase=A} emit failed",
            exc_info=_metric_exc,
        )


async def _store_required_certificate_record(
    key: str, value: object, expire: int | None = None
) -> None:
    if not await db.set(key, value, expire=expire):
        raise RuntimeError("Required certificate setup storage was not confirmed")


async def _mint_setup_proof(
    client_ip: str, username: str, user_uuid: str, device_uuid: str
) -> None:
    await _store_required_certificate_record(
        f"setup_verified_key:{client_ip}",
        {
            "username": username,
            "user_uuid": user_uuid,
            "device_uuid": device_uuid,
            "auth_method": "certificate",
            "verified_at": datetime.now(UTC).isoformat(),
            "client_ip": client_ip,
            "context": "first_boot_setup",
        },
        expire=600,
    )


_CERT_RESUME_TTL_SECONDS = 1800


def _cert_resume_key(setup_id: str) -> str:
    return f"cert_setup_resume:{setup_id}"


async def mint_certificate_resume(pending: dict[str, Any], client_ip: str) -> str:
    from urllib.parse import urlencode

    verification_token = secrets.token_urlsafe(32)
    await _store_required_certificate_record(
        f"cert_verification:{verification_token}",
        {
            "cert_serial": str(pending.get("serial") or ""),
            "device_uuid": str(pending.get("device_uuid") or ""),
            "username": str(pending.get("username") or ""),
            "user_uuid": str(pending.get("user_uuid") or ""),
            "created_at": datetime.now(UTC).isoformat(),
            "verified": False,
            "client_ip": client_ip,
            "context": "first_boot_resume",
        },
        expire=_CERT_RESUME_TTL_SECONDS,
    )
    setup_id = secrets.token_urlsafe(24)
    session_token = secrets.token_urlsafe(32)
    await _store_required_certificate_record(
        _cert_resume_key(setup_id),
        {
            "session_token_hash": _setup_token_hash(session_token),
            "username": str(pending.get("username") or ""),
            "device_uuid": str(pending.get("device_uuid") or ""),
            "verification_token": verification_token,
            "created_at": datetime.now(UTC).isoformat(),
        },
        expire=_CERT_RESUME_TTL_SECONDS,
    )
    query = urlencode({"setup_id": setup_id, "token": session_token, "resume": "1"})
    return f"/registration/certificate/setup?{query}"


async def _load_certificate_resume(
    setup_id: str, session_token: str
) -> dict[str, Any] | None:
    from .tls_probe import keystore_pending_record

    try:
        record = await db.get(_cert_resume_key(setup_id))
    except Exception:
        return None
    if not isinstance(record, dict) or not secrets.compare_digest(
        str(record.get("session_token_hash", "")), _setup_token_hash(session_token)
    ):
        return None
    pending = await keystore_pending_record()
    if not pending or pending.get("username") != record.get("username"):
        return None
    return record


async def _setup_finalized() -> bool:
    from ...network.wireless.setup_ap import _SETUP_COMPLETE_FLAG

    if os.path.exists(_SETUP_COMPLETE_FLAG):
        return True
    for key in ("restart:in_progress", "restart:heartbeat"):
        try:
            if await db.get(key):
                return True
        except Exception:
            return True
    return False


async def _detach_superseded_certificate(username: str, old_serial: str) -> None:
    from ...auth.security_lock import account_lock
    from ...core.database_keys import DatabaseKeys

    async with account_lock(username):
        user_data = await db.get_user_safe(username)
        if not user_data:
            return
        user_data = dict(user_data)
        current_serial = user_data.get("certificate_serial")
        if current_serial and str(current_serial) != old_serial:
            raise RuntimeError("The account now names a different certificate")
        user_uuid = user_data.get("uuid")
        legacy_key = f"users:{username}"
        user_key = DatabaseKeys.user_key_by_uuid(user_uuid) if user_uuid else legacy_key
        legacy_user = await db.get(legacy_key) if legacy_key != user_key else None
        legacy_serial = (
            legacy_user.get("certificate_serial")
            if isinstance(legacy_user, dict)
            else None
        )
        if legacy_serial and str(legacy_serial) != old_serial:
            raise RuntimeError("The legacy account names a different certificate")
        index_key = DatabaseKeys.username_index_key(username) if user_uuid else None
        index_value = await db.get(index_key) if index_key else None
        if index_value and str(index_value) != str(user_uuid):
            raise RuntimeError("The username index now names a different account")
        updated_at = datetime.now(UTC).isoformat()
        if current_serial or (user_uuid and not index_value):
            user_data.pop("certificate_serial", None)
            user_data["updated_at"] = updated_at
            await _store_required_certificate_record(user_key, user_data)
        if isinstance(legacy_user, dict) and legacy_serial:
            legacy_user = dict(legacy_user)
            legacy_user.pop("certificate_serial", None)
            legacy_user["updated_at"] = updated_at
            await _store_required_certificate_record(legacy_key, legacy_user)
        if index_key and not index_value:
            await _store_required_certificate_record(index_key, user_uuid)


async def _revoke_superseded_certificate(
    old_serial: str, username: str, logger: "Logger"
) -> None:
    if old_serial:
        try:
            from api.certificates import InternalCAManager

            revocation = await InternalCAManager().revoke_certificate(
                int(old_serial), reason="superseded", actor=username
            )
            if (
                not isinstance(revocation, dict)
                or revocation.get("success") is not True
                or revocation.get("enforcement_pending", False)
            ):
                raise RuntimeError(
                    "Superseded certificate revocation was not confirmed"
                )
        except Exception as revoke_err:
            logger.error(
                f"FLOW[CERT-GEN]: ledger revocation of {old_serial[:16]}... "
                f"failed ({revoke_err}); writing the deny marker directly"
            )
            await _store_required_certificate_record(
                f"cert_revoked:{old_serial}",
                {
                    "revoked_at": datetime.now(UTC).isoformat(),
                    "reason": "superseded",
                    "actor": username,
                },
            )


async def _cleanup_superseded_certificate(
    body: "CertificateGenerateRequest",
    old_serial: str,
    old_device_uuid: str,
    proof: "SupersedeProof",
    logger: "Logger",
) -> None:
    from .tls_probe import keystore_verified_key

    for key in (
        f"cert_pin:{old_serial}" if old_serial else "",
        f"cert_pin:device:{old_device_uuid}",
        f"cert_verification:{proof.verification_token}",
        f"device_auth_pending:{old_serial}" if old_serial else "",
        keystore_verified_key(old_serial) if old_serial else "",
        _cert_issued_key(body.setup_id),
    ):
        if not key:
            continue
        try:
            await db.delete(key)
        except Exception as del_err:
            logger.debug(
                f"FLOW[CERT-GEN]: supersede cleanup of {key} failed: {del_err}"
            )


async def _supersede_previous_issuance(
    body: "CertificateGenerateRequest", client_ip: str
) -> JSONResponse | None:
    logger = get_module_logger(__name__)
    proof = body.supersede
    assert proof is not None
    verification = await db.get(f"cert_verification:{proof.verification_token}")
    if not verification or not secrets.compare_digest(
        str(verification.get("device_uuid", "")), proof.device_uuid
    ):
        logger.warning(
            f"FLOW[CERT-GEN]: supersede refused from {client_ip} — unknown or "
            "mismatched verification token"
        )
        return APIResponseHelper.forbidden("Certificate supersede proof rejected")
    username = str(verification.get("username") or "")
    if not username or username != body.admin_username:
        logger.warning(
            f"FLOW[CERT-GEN]: supersede refused from {client_ip} — username "
            "does not match the previous issuance"
        )
        return APIResponseHelper.forbidden("Certificate supersede proof rejected")
    old_serial = str(verification.get("cert_serial") or "")

    from .tls_probe import keystore_pending_record

    pending = await keystore_pending_record()
    still_pending = bool(
        pending and old_serial and str(pending.get("serial")) == old_serial
    )
    if not still_pending and await _setup_finalized():
        logger.warning(
            f"FLOW[CERT-GEN]: supersede refused from {client_ip} — setup already "
            "finalized; manage certificates from the admin panel"
        )
        return APIResponseHelper.forbidden(
            "Setup is already finalized; issue a new certificate from the admin panel"
        )
    old_device_uuid = proof.device_uuid
    logger.info(
        f"FLOW[CERT-GEN]: superseding certificate {old_serial[:16]}... "
        f"(device {old_device_uuid[:8]}...) for {username} from {client_ip}"
    )

    await _revoke_superseded_certificate(old_serial, username, logger)

    try:
        from ...certificates.network import cert_ip_binding_manager

        await cert_ip_binding_manager.unbind_by_uuid(old_device_uuid)
    except Exception as unbind_err:
        logger.warning(
            f"FLOW[CERT-GEN]: unbind of superseded device {old_device_uuid[:8]}... "
            f"failed: {unbind_err}"
        )

    try:
        await _detach_superseded_certificate(username, old_serial)
    except Exception as user_err:
        logger.error(
            f"FLOW[CERT-GEN]: could not detach the superseded serial from {username}: {user_err}"
        )
        return APIResponseHelper.internal_error("Could not supersede the certificate")

    await _cleanup_superseded_certificate(
        body, old_serial, old_device_uuid, proof, logger
    )

    try:
        await audit_logger.log_security_event(
            event_type="admin_certificate_superseded",
            username=username,
            ip_address=client_ip,
            details={
                "previous_serial": old_serial,
                "previous_device_uuid": old_device_uuid,
            },
            severity="medium",
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "admin_certificate_superseded audit emit failed", exc_info=_audit_exc
        )
    return None


def _replay_csr_key_matches(
    body: "CertificateGenerateRequest", record: dict[str, Any], client_ip: str
) -> bool:
    try:
        public_key, _, _, _ = parse_custom_csr(body.csr_pem)
    except ValueError as csr_error:
        get_module_logger(__name__).warning(
            f"FLOW[CERT-GEN]: replay_rejected for setup {body.setup_id} from {client_ip}: {csr_error}"
        )
        return False
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    if not secrets.compare_digest(
        public_key_pem, str(record.get("public_key_pem", ""))
    ):
        get_module_logger(__name__).warning(
            f"FLOW[CERT-GEN]: replay_rejected for setup {body.setup_id} from {client_ip}: CSR key differs from the issued certificate"
        )
        return False
    return True


async def _replay_issued_certificate(
    body: "CertificateGenerateRequest", client_ip: str
) -> JSONResponse | None:
    issued_key = _cert_issued_key(body.setup_id)
    record = await db.get(issued_key)
    token_hash = _setup_token_hash(body.session_token)

    if not record:
        inflight = await db.get(_cert_issue_inflight_key(body.setup_id))
        if not inflight or not secrets.compare_digest(
            str(inflight.get("session_token_hash", "")), token_hash
        ):
            return None
        for _ in range(_REPLAY_POLL_ATTEMPTS):
            await asyncio.sleep(_REPLAY_POLL_INTERVAL_SECONDS)
            record = await db.get(issued_key)
            if record:
                break
        if not record:
            get_module_logger(__name__).warning(
                f"FLOW[CERT-GEN]: replay for setup {body.setup_id} from "
                f"{client_ip} gave up waiting for the in-flight issue"
            )
            return None

    if not secrets.compare_digest(
        str(record.get("session_token_hash", "")), token_hash
    ):
        get_module_logger(__name__).warning(
            f"FLOW[CERT-GEN]: replay_rejected for setup {body.setup_id} from "
            f"{client_ip}: session token mismatch"
        )
        return None

    if not _replay_csr_key_matches(body, record, client_ip):
        return None

    payload = record.get("payload")
    if not isinstance(payload, dict):
        get_module_logger(__name__).error(
            f"FLOW[CERT-GEN]: issue record for setup {body.setup_id} carries "
            f"no payload; cannot replay"
        )
        return None

    await _mint_setup_proof(
        client_ip,
        str(record.get("username", "")),
        str(record.get("user_uuid", "")),
        str(record.get("device_uuid", "")),
    )
    get_module_logger(__name__).info(
        f"FLOW[CERT-GEN]: replaying issued certificate for setup "
        f"{body.setup_id} to {client_ip} (issued to {record.get('created_ip')})"
    )
    await audit_logger.log_security_event(
        event_type="admin_certificate_replayed",
        username=record.get("username"),
        ip_address=client_ip,
        details={
            "setup_id": body.setup_id,
            "device_uuid": record.get("device_uuid"),
            "original_ip": record.get("created_ip"),
            "replay_ip": client_ip,
            "context": "first_boot_setup",
        },
        severity="low",
    )
    return JSONResponse(content=payload)


class DeviceFingerprintData(BaseModel):

    ua_family: str = Field(default="unknown", max_length=100)
    display_class: str = Field(
        default="unknown", pattern=r"^(small|medium|large|xlarge|unknown)$"
    )
    timezone_offset: int = Field(default=0, ge=-720, le=840)
    lang_primary: str = Field(default="unknown", max_length=10)


class SupersedeProof(BaseModel):

    device_uuid: str = Field(..., min_length=1, max_length=50)
    verification_token: str = Field(..., min_length=32, max_length=64)


class CertificateGenerateRequest(BaseModel):

    supersede: SupersedeProof | None = Field(
        default=None,
        description=(
            "Replace the certificate this wizard run already holds (DF22-01): "
            "the previous serial is revoked and unbound, the new one issued"
        ),
    )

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
    csr_pem: str = Field(
        ...,
        min_length=100,
        max_length=10000,
        description="Certificate Signing Request in PEM format",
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
    admin_username: str = Field(
        ...,
        min_length=3,
        max_length=50,
        pattern=r"^[a-zA-Z][a-zA-Z0-9_-]{2,49}$",
        description="Admin username for certificate CN",
    )
    device_fingerprint: DeviceFingerprintData | None = Field(
        default=None,
        description="Device fingerprint for anomaly detection (privacy-preserving)",
    )
    hardware_security: bool = Field(
        default=False,
        description="Whether certificate key is stored in hardware security module",
    )
    security_level: int = Field(
        default=1,
        ge=1,
        le=4,
        description="Security level: 4=passkey+biometrics, 3=hardware, 2=TPM, 1=software",
    )

    @field_validator("csr_pem")
    @classmethod
    def validate_csr_format(cls, v: str) -> str:
        stripped = v.strip()
        if stripped.startswith("-----BEGIN CERTIFICATE REQUEST-----"):
            if not stripped.endswith("-----END CERTIFICATE REQUEST-----"):
                raise ValueError("Invalid CSR format: must end with PEM footer")
            return stripped
        if stripped.startswith("{") and stripped.endswith("}"):
            return stripped
        raise ValueError("Invalid CSR format: must be PEM or JSON")

    @field_validator("cert_pin_hash")
    @classmethod
    def validate_pin_hash(cls, v: str) -> str:
        if not re.match(r"^[a-fA-F0-9]{64,128}$", v):
            raise ValueError("Invalid PIN hash format: must be hex-encoded SHA-256")
        return v.lower()


_templates_dir = Path(__file__).parent.parent.parent / "templates"
_templates = Jinja2Templates(directory=str(_templates_dir))
from api.i18n import register_asset_version as _register_asset_version
from api.i18n import register_jinja_globals as _register_jinja_globals

from ...network.utilities import get_client_ip

_audit_silent_logger = get_module_logger(__name__)

_register_jinja_globals(_templates)
_register_asset_version(_templates)

router = APIRouter()


def _parse_fingerprint_factors(fingerprint_data: DeviceFingerprintData):
    from ...devices.fingerprinting import DisplayClass, FingerprintFactors

    try:
        display_class = DisplayClass(fingerprint_data.display_class)
    except ValueError:
        display_class = DisplayClass.UNKNOWN

    factors = FingerprintFactors(
        ua_family=fingerprint_data.ua_family,
        display_class=display_class,
        timezone_offset=fingerprint_data.timezone_offset,
        lang_primary=fingerprint_data.lang_primary,
    )

    device_info = {
        "ua_family": fingerprint_data.ua_family,
        "display_class": fingerprint_data.display_class,
    }

    return factors, device_info


@router.get(
    "/setup",
    response_class=HTMLResponse,
    responses=PUBLIC_RESPONSES,
    summary="Render the certificate-installation step of the admin setup wizard.",
    tags=["Setup"],
)
async def serve_certificate_setup_page(
    request: Request,
    setup_id: str | None = Query(
        None, min_length=20, max_length=50, pattern=r"^[A-Za-z0-9_-]{20,50}$"
    ),
    token: str | None = Query(None, min_length=32, max_length=64),
    resume: str | None = Query(None, max_length=1),
):
    if not setup_id or not token:
        return _certificate_setup_login_redirect()

    try:
        config = get_config()
        redirect = _certificate_setup_ip_redirect(request, config)
        if redirect is not None:
            return redirect

        from ...core.admin_state import is_admin_configured

        resume_record = None
        if resume == "1":
            resume_record = await _load_certificate_resume(setup_id, token)
            if resume_record is None:
                return _certificate_setup_login_redirect()
        elif await is_admin_configured():
            from .webauthn_routes import _build_admin_url

            return RedirectResponse(
                _build_admin_url("/admin/"),
                status_code=303,
                headers=_CERTIFICATE_SETUP_HEADERS,
            )

        client_ip = get_client_ip(request)
        if resume_record is not None:
            admin_username = str(resume_record.get("username") or "admin")
        else:
            validation = await session_validator.validate_for_certificate(
                setup_id=setup_id, session_token=token, client_ip=client_ip
            )
            if not validation.is_valid:
                return _expired_certificate_setup()
            setup_data = validation.setup_data or {}
            admin_username = (
                setup_data.get("admin_username") or validation.username or "admin"
            )

        await _check_certificate_setup_csrf_transition(request, setup_id, client_ip)
        if resume_record is None:
            await _transition_certificate_setup_listener()
        return _render_certificate_setup_page(
            request, config, setup_id, token, admin_username, resume_record
        )
    except Exception as exc:  # noqa: BLE001
        return await _render_certificate_setup_error(request, exc)


_CERTIFICATE_SETUP_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
}


def _certificate_setup_login_redirect() -> RedirectResponse:
    return RedirectResponse(
        "/auth/login?reauthenticate=1",
        status_code=303,
        headers=_CERTIFICATE_SETUP_HEADERS,
    )


def _certificate_setup_ip_redirect(
    request: Request, config: "AppConfig"
) -> RedirectResponse | None:
    try:
        host = urlsplit(f"//{request.headers.get('host', '')}").hostname
        ipaddress.ip_address(host or "")
    except ValueError:
        return None
    setup_host = f"setup.{router_hostname()}:{config.network.GADNET_PORT}"
    return RedirectResponse(
        request.url.replace(scheme="https", netloc=setup_host),
        status_code=302,
        headers=_CERTIFICATE_SETUP_HEADERS,
    )


def _expired_certificate_setup() -> HTMLResponse:
    return HTMLResponse(
        content="""
        <html>
        <head><title>Setup Session Expired</title></head>
        <body>
            <h1>Setup Session Expired</h1>
            <p>Your setup session has expired before setup could finish, so no administrator was created yet. Start the setup again from the portal to continue.</p>
            <a href="/">Restart setup</a>
        </body>
        </html>
        """,
        status_code=403,
        headers=_CERTIFICATE_SETUP_HEADERS,
    )


async def _check_certificate_setup_csrf_transition(
    request: Request, setup_id: str, client_ip: str
) -> None:
    token = request.cookies.get("csrf_token")
    if not token:
        return
    from ...infrastructure.middleware.csrf.utils import CSRFTokenManager

    if not await CSRFTokenManager.is_token_valid_for_https_transition(
        token=token, client_ip=client_ip
    ):
        get_module_logger(__name__).warning(
            "CSRF transition validation failed for setup %s from %s",
            setup_id,
            client_ip,
        )


async def _transition_certificate_setup_listener() -> None:
    from ...network.captive_portal.server_manager import (
        ensure_captive_http_listener,
        stop_http_server_after_ca_install,
    )

    try:
        await stop_http_server_after_ca_install()
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).debug(
            "Setup HTTP listener stop failed: %s", type(exc).__name__
        )
    finally:
        try:
            await ensure_captive_http_listener()
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                "Setup HTTP listener check failed: %s", type(exc).__name__
            )


def _render_certificate_setup_page(
    request: Request,
    config: "AppConfig",
    setup_id: str,
    token: str,
    admin_username: str,
    resume_record: dict[str, Any] | None,
):
    from .tls_probe import PROBE_PATH, probe_port

    probe_host = request.url.hostname
    cert_probe_port = probe_port()
    if probe_host:
        if ":" in probe_host:
            probe_host = f"[{probe_host.strip('[]')}]"
        request.state.csp_connect_extra = f"https://{probe_host}:{cert_probe_port}"

    hostname = router_hostname()
    app_port = config.network.GADNET_PORT
    setup_host = _get_domain_host(
        request.headers.get("host", f"setup.{hostname}:{app_port}"), config
    )
    return _templates.TemplateResponse(
        request=request,
        name="setup_certificate.html",
        headers=_CERTIFICATE_SETUP_HEADERS,
        context={
            "request": request,
            "setup_id": setup_id,
            "session_token": token,
            "admin_username": admin_username,
            "csp_nonce": getattr(request.state, "csp_nonce", None),
            "csrf_token": get_csrf_token_from_request(request),
            "api_base_path": "/registration/certificate",
            "cert_probe_port": cert_probe_port,
            "cert_probe_path": PROBE_PATH,
            "resume": (
                {
                    "verification_token": resume_record.get("verification_token"),
                    "device_uuid": resume_record.get("device_uuid"),
                }
                if resume_record is not None
                else None
            ),
            "config": {
                "domain": config.pwa.RP_NAME or "GADNET",
                "setup_host": setup_host,
                "admin_host": f"admin.{hostname}:{app_port}",
                "router_ip": str(config.network.ROUTER_IP),
                "admin_vlan": config.network.ADMIN_VLAN,
                "admin_subnet": config.network.ADMIN_SUBNET,
                "setup_ssid": config.network.SETUP_AP_SSID,
            },
            "version": config.pwa.APP_VERSION,
            "current_year": datetime.now(UTC).year,
            "debug_mode": config.frontend_debug_mode,
        },
    )


async def _render_certificate_setup_error(
    request: Request, exc: Exception
) -> HTMLResponse:
    gad_code = f"GAD-500-S{secrets.token_hex(4).upper()}"
    get_module_logger(__name__).error(
        f"Error serving certificate setup page [{gad_code}]: {exc}", exc_info=True
    )
    try:
        await db.set(
            f"setup_error_trace:{gad_code}",
            {
                "request_id": getattr(request.state, "request_id", None),
                "correlation_id": getattr(request.state, "correlation_id", None),
                "client_ip": get_client_ip(request),
                "error": str(exc)[:500],
                "ts": datetime.now(UTC).isoformat(),
                "route": "/registration/certificate/setup",
            },
            expire=7 * 24 * 3600,
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "setup_error_trace persist failed", exc_info=_audit_exc
        )
    try:
        csp_nonce = getattr(request.state, "csp_nonce", None)
        return _templates.TemplateResponse(
            request=request,
            name="setup_error.html",
            context={
                "request": request,
                "csp_nonce": csp_nonce,
                "error_code": gad_code,
                "error_id": gad_code,
                "error_title": "Setup error",
                "error_message": (
                    _(
                        "An error occurred while loading the setup page. "
                        "Quote this reference if you contact support."
                    )
                ),
            },
            status_code=500,
            headers=_CERTIFICATE_SETUP_HEADERS,
        )
    except Exception as _render_exc:
        _audit_silent_logger.debug(
            "setup_error.html render failed; using inline fallback",
            exc_info=_render_exc,
        )
        return HTMLResponse(
            content=(
                "<html><head><title>Error</title></head><body>"
                "<h1>Error</h1>"
                "<p>An error occurred while loading the setup page. "
                "Please try again.</p>"
                f"<p>Reference: <code>{gad_code}</code></p>"
                '<a href="/">Return to portal</a>'
                "</body></html>"
            ),
            status_code=500,
            headers=_CERTIFICATE_SETUP_HEADERS,
        )


@router.post(
    "/generate",
    response_model=GenerateCertificateResponse,
    responses=PUBLIC_RESPONSES,
    summary="Sign the device CSR and return the client certificate (PEM).",
    tags=["Setup"],
)
async def generate_client_certificate(
    request: Request, body: CertificateGenerateRequest
) -> JSONResponse:
    from time import monotonic

    from ...monitoring.metrics import transition_seconds

    _phase_a_start = monotonic()
    try:
        client_ip = get_client_ip(request)
        config = get_config()

        replayed = await _replay_issued_certificate(body, client_ip)
        if replayed is not None:
            return replayed

        setup_error = await _authorize_certificate_issuance(body, client_ip)
        if setup_error is not None:
            return setup_error

        public_key = _validate_certificate_csr(body, client_ip)
        if isinstance(public_key, JSONResponse):
            return public_key

        ca_manager = await _prepare_certificate_ca()
        if isinstance(ca_manager, JSONResponse):
            return ca_manager

        user_uuid, device_uuid = await _prepare_certificate_device_identity(
            body, client_ip
        )

        cert_result = await sign_client_certificate(
            ca_manager=ca_manager,
            public_key=public_key,
            username=body.admin_username,
            user_uuid=user_uuid,
            device_uuid=device_uuid,
        )

        if not cert_result.get("success"):
            get_module_logger(__name__).error(
                f"Failed to sign certificate: {cert_result.get('error')}"
            )
            return APIResponseHelper.internal_error("Failed to generate certificate")

        cert_serial = cert_result["serial_number"]

        identity = _CertificateIdentity(user_uuid, device_uuid, cert_serial, client_ip)
        await _store_certificate_pin(body, identity)

        admin_error = await _create_certificate_admin(body, identity)
        if admin_error is not None:
            return admin_error

        await _complete_certificate_first_boot(body)

        await _authorize_initial_certificate_device(
            body, device_uuid, cert_serial, client_ip
        )

        await _register_certificate_device_fingerprint(
            body, device_uuid, cert_serial, client_ip
        )

        await _cleanup_certificate_setup_session(body)

        get_module_logger(__name__).info(
            f"Client certificate generated for {body.admin_username} from {client_ip}"
        )

        verification_token, public_key_pem = (
            await _create_certificate_verification_token(body, public_key, identity)
        )

        output = _CertificateOutput(identity, cert_result, verification_token)
        response_payload = _build_certificate_response_payload(
            body, request, config, output
        )

        await _record_issued_certificate(
            body, identity, public_key_pem, response_payload
        )

        await _audit_certificate_issuance(body, identity)

        return JSONResponse(content=response_payload)

    except Exception as e:
        get_module_logger(__name__).error(
            f"Certificate generation error: {e}", exc_info=True
        )
        return APIResponseHelper.internal_error("Certificate generation failed")
    finally:
        _observe_certificate_phase_a(_phase_a_start, monotonic, transition_seconds)


@router.get(
    "/service-restarting",
    response_class=HTMLResponse,
    responses=PUBLIC_RESPONSES,
    summary="Render the post-finalize-setup waiting screen.",
    tags=["Setup"],
)
async def service_restarting_page(request: Request):
    csp_nonce = getattr(request.state, "csp_nonce", None)
    config = get_config()
    admin_origin = f"https://admin.{config.pwa.RP_ID}:{config.network.GADNET_PORT}"
    admin_url = f"{admin_origin}/admin/"

    restart_in_progress = False
    try:
        restart_in_progress = bool(await db.get("restart:in_progress"))
    except Exception as _lock_read_err:  # pragma: no cover
        get_module_logger(__name__).debug(
            "restart:in_progress read failed (defaulting to in-progress): %s",
            _lock_read_err,
        )
        restart_in_progress = True

    from api.monitoring.health_check import STARTUP_PID

    restart_redirect_max_wait = _get_system_value(
        "RESTART_REDIRECT_MAX_WAIT_SECONDS", 300, int
    )

    return _templates.TemplateResponse(
        request=request,
        name="service_restarting.html",
        context={
            "request": request,
            "csp_nonce": csp_nonce,
            "admin_url": admin_url,
            "debug_mode": config.frontend_debug_mode,
            "old_pid": STARTUP_PID,
            "restart_redirect_max_wait": restart_redirect_max_wait,
            "restart_in_progress": restart_in_progress,
            "config": {"domain": config.pwa.RP_NAME or "GADNET"},
            "version": config.pwa.APP_VERSION,
        },
    )


async def _issue_admin_bootstrap_token(
    username: str, client_ip: str, request: Request
) -> str | None:
    logger = get_module_logger(__name__)
    config = get_config()
    ttl_minutes = config.security.BOOTSTRAP_JWT_TTL_MINUTES
    try:
        from ...auth.models import User
        from ...auth.tokens import token_manager
        from ...certificates.network import cert_ip_binding_manager
        from ...infrastructure.logging.audit_logger import audit_logger

        user_data = await db.get_user_safe(username)
        if not user_data:
            logger.warning(
                f"bootstrap-token: user {username} not found after setup, skipping"
            )
            try:
                await audit_logger.log_security_event(
                    event_type="admin_bootstrap_token_failed",
                    severity="high",
                    username=username,
                    ip_address=client_ip,
                    details={"reason": "user_not_found"},
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "admin_bootstrap_token_failed audit emit failed",
                    exc_info=_audit_exc,
                )
            return None

        user = User(**user_data)

        cert_serial: str | None = None
        try:
            identifiers = await cert_ip_binding_manager.get_identifiers_for_ip(
                client_ip
            )
            cert_serial = identifiers.get("certificate_serial")
        except Exception as exc:
            logger.debug(f"bootstrap-token: cert lookup failed: {exc}")

        extra_claims = {
            "auth_method": "certificate_2fa",
            "client_ip": client_ip,
            "2fa_verified": True,
        }
        if cert_serial:
            extra_claims["certificate_serial"] = str(cert_serial)

        token_response = await token_manager.create_tokens(
            user=user,
            request=request,
            extra_claims=extra_claims,
            access_token_ttl_minutes=ttl_minutes,
        )

        try:
            await audit_logger.log_security_event(
                event_type="admin_bootstrap_token_issued",
                severity="high",
                username=username,
                ip_address=client_ip,
                details={
                    "ttl_minutes": ttl_minutes,
                    "auth_method": "certificate_2fa",
                    "issuer": "finalize_setup",
                    "cert_serial_present": cert_serial is not None,
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "admin_bootstrap_token_issued audit emit failed",
                exc_info=_audit_exc,
            )

        return token_response.access_token
    except Exception as exc:
        logger.warning(f"bootstrap-token: failed to mint admin JWT: {exc}")
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="admin_bootstrap_token_failed",
                severity="critical",
                username=username,
                ip_address=client_ip,
                details={"reason": "exception", "error": str(exc)[:200]},
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "admin_bootstrap_token_failed audit emit failed",
                exc_info=_audit_exc,
            )
        return None


async def _certificate_serial_missing_keystore_proof(username: str) -> str | None:
    from ...auth.services.admin_authenticator import admin_authenticator_kind
    from .tls_probe import is_keystore_verified, keystore_proof_waived

    if keystore_proof_waived():
        return None
    user_data = await db.get_user_safe(username)
    if not user_data:
        return None
    if await admin_authenticator_kind(db, user_data) != "certificate":
        return None
    serial = str(user_data.get("certificate_serial") or "")
    if not serial:
        return None
    if await is_keystore_verified(serial):
        return None
    return serial


@router.post(
    "/finalize-setup",
    response_model=FinalizeSetupResponse,
    status_code=status.HTTP_200_OK,
    responses=SETUP_FINALIZE_RESPONSES,
    summary="Trigger mTLS-enabling restart and mint admin bootstrap JWT.",
    tags=["Setup"],
)
async def finalize_setup(request: Request):
    from ...infrastructure.middleware.correlation import correlation_id_var

    try:
        correlation_id = correlation_id_var.get()
    except LookupError:
        correlation_id = None

    logger = get_module_logger(__name__)
    client_ip = get_client_ip(request)

    from time import perf_counter

    _step_start = perf_counter()
    _step_state = {"outcome": "failure"}
    _restart_lock_pid: str | None = None
    try:
        logger.info(f"Finalize setup requested from {client_ip}")

        username = await _resolve_finalize_username(
            request, client_ip, correlation_id, _step_state
        )

        blocked = await _check_finalize_keystore(
            username, client_ip, correlation_id, _step_state
        )
        if blocked is not None:
            return blocked

        duplicate, _restart_lock_pid = await _claim_finalize_restart(
            username, client_ip, correlation_id, _step_state
        )
        if duplicate is not None:
            return duplicate

        from ...admin.setup import setup_manager

        logger.info(f"Completing setup for user: {username}")
        await setup_manager.complete_initial_admin_setup(username, client_ip=client_ip)

        bootstrap_access_token = await _issue_admin_bootstrap_token(
            username=username, client_ip=client_ip, request=request
        )

        await _stop_finalize_tls_probe()

        logger.info("Finalizing setup: spawning the configured listener restart")

        restart_pid, spawn_errors, spawn_cancelled = (
            await _await_finalize_restart_spawn(correlation_id)
        )
        if restart_pid:
            _restart_lock_pid = None
            logger.info(f"Server restart process spawned (PID: {restart_pid})")

        if spawn_cancelled:
            raise asyncio.CancelledError

        await _audit_finalize_restart(
            username, client_ip, correlation_id, restart_pid, spawn_errors
        )

        response = _finalize_restart_response(
            restart_pid, spawn_errors, correlation_id, bootstrap_access_token
        )
        if restart_pid:
            _step_state["outcome"] = "success"
        return response

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Finalize setup error: {e}", exc_info=True)
        return APIResponseHelper.internal_error("Failed to finalize setup")
    finally:
        await _release_finalize_restart_lock(_restart_lock_pid)
        _observe_finalize_metrics(_step_start, _step_state)


async def _stop_finalize_tls_probe() -> None:
    logger = get_module_logger(__name__)
    try:
        from .tls_probe import stop_tls_probe

        await stop_tls_probe()
    except Exception as error:
        logger.debug(f"TLS probe stop (may already be stopped): {error}")


async def _resolve_finalize_username(
    request: Request,
    client_ip: str,
    correlation_id: str | None,
    _step_state: dict[str, str],
) -> str:
    logger = get_module_logger(__name__)
    username: str | None = None
    auth_source: str | None = None
    token_present = "gadnet_access_token" in request.cookies
    token_decode_failed = False
    token_invalid = False
    token_not_admin = False
    try:
        jwt_username, jwt_reason = await _username_from_access_cookie(request)
    except Exception as _audit_exc:
        _audit_silent_logger.warning(
            f"finalize_setup: access-cookie check failed: {_audit_exc!r}"
        )
        jwt_username, jwt_reason = None, "decode_failed"
    if jwt_username:
        username = jwt_username
        auth_source = "jwt"
    elif jwt_reason == "decode_failed":
        token_decode_failed = True
    elif jwt_reason == "missing_sub":
        token_invalid = True
    elif jwt_reason == "not_admin":
        token_not_admin = True

    if username is None:
        try:
            proof = await db.get(f"setup_verified_key:{client_ip}")
        except Exception as _proof_exc:
            _audit_silent_logger.debug(
                "finalize_setup: setup_verified_key lookup failed",
                exc_info=_proof_exc,
            )
            proof = None
        if isinstance(proof, dict):
            proof_username = proof.get("username")
            if proof_username:
                username = proof_username
                auth_source = "setup_verified_key"

    if username is None:
        if token_decode_failed:
            _audit_severity = "critical"
            _audit_reason = "jwt_decode_failed"
        elif token_invalid:
            _audit_severity = "high"
            _audit_reason = "jwt_missing_sub"
        elif token_not_admin:
            _audit_severity = "high"
            _audit_reason = "jwt_not_admin"
        else:
            _audit_severity = "warning"
            _audit_reason = "no_proof_present"
        try:
            await audit_logger.log_security_event(
                event_type="finalize_setup_unauthenticated",
                username="unknown",
                ip_address=client_ip,
                severity=_audit_severity,
                details={
                    "reason": _audit_reason,
                    "token_present": token_present,
                    "correlation_id": correlation_id,
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "finalize_setup_unauthenticated audit emit failed",
                exc_info=_audit_exc,
            )
        _step_state["outcome"] = "unauthenticated"
        raise HTTPAuthorizationError(
            detail=_(
                "finalize-setup requires a valid admin token or a completed wizard verification"
            ),
        )

    logger.info(f"finalize_setup: authenticated username={username} via {auth_source}")
    return username


async def _check_finalize_keystore(
    username: str,
    client_ip: str,
    correlation_id: str | None,
    _step_state: dict[str, str],
) -> JSONResponse | None:
    logger = get_module_logger(__name__)
    try:
        unverified_serial = await _certificate_serial_missing_keystore_proof(username)
    except Exception as gate_err:
        logger.warning(
            f"finalize_setup: keystore proof lookup failed for {username}: "
            f"{gate_err} — refusing to restart on an unknown state"
        )
        unverified_serial = "unknown"
    if unverified_serial:
        logger.warning(
            f"finalize_setup: refused for {username} from {client_ip} — the "
            f"certificate {unverified_serial[:16]}... was never presented in a "
            "TLS handshake (keystore proof missing)"
        )
        try:
            await audit_logger.log_security_event(
                event_type="finalize_setup_certificate_not_verified",
                username=username,
                severity="medium",
                details={
                    "client_ip": client_ip,
                    "certificate_serial": unverified_serial,
                    "correlation_id": correlation_id,
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "finalize_setup_certificate_not_verified audit emit failed",
                exc_info=_audit_exc,
            )
        _step_state["outcome"] = "certificate_not_verified"
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "success": False,
                "error": "certificate_not_verified",
                "message": (
                    _(
                        "This device has not yet presented its certificate. "
                        "Install the .p12 on this device and run Verify "
                        "Installation before continuing."
                    )
                ),
                "detail": "certificate_not_verified",
                "correlation_id": correlation_id,
            },
        )
    return None


async def _claim_finalize_restart(
    username: str,
    client_ip: str,
    correlation_id: str | None,
    _step_state: dict[str, str],
) -> tuple[JSONResponse | None, str | None]:
    logger = get_module_logger(__name__)
    _restart_lock_pid: str | None = None
    try:
        heartbeat = await db.get("restart:heartbeat")
    except Exception:
        heartbeat = None
    if heartbeat:
        logger.info(
            "restart:heartbeat present — a restart is in flight even if "
            "the primary lock TTL expired; refusing duplicate spawn"
        )
        _step_state["outcome"] = "duplicate_heartbeat"
        duplicate_body = FinalizeSetupResponse(
            success=True,
            restart_initiated=True,
            current_pid=os.getpid(),
            restart_process_pid=None,
            message=(
                _("Server restart already in progress; please wait for it to complete.")
            ),
            correlation_id=correlation_id,
        )
        return JSONResponse(content=duplicate_body.model_dump(mode="json")), None

    restart_lock_acquired = await db.set_nx(
        "restart:in_progress",
        str(os.getpid()),
        expire=600,
    )
    if restart_lock_acquired:
        _restart_lock_pid = str(os.getpid())
    if not restart_lock_acquired:
        logger.info(
            "Restart already in progress — skipping duplicate finalize-setup call"
        )
        try:
            await audit_logger.log_security_event(
                event_type="finalize_setup_duplicate_rejected",
                username=username,
                severity="medium",
                details={
                    "client_ip": client_ip,
                    "current_pid": os.getpid(),
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "finalize_setup_duplicate_rejected audit emit failed",
                exc_info=_audit_exc,
            )
        try:
            from ...monitoring.metrics import transitions_total

            transitions_total.labels(outcome="finalize_duplicate").inc()
        except Exception as _metric_exc:
            _audit_silent_logger.debug(
                "transitions_total{outcome=finalize_duplicate} emit failed",
                exc_info=_metric_exc,
            )
        duplicate_body = FinalizeSetupResponse(
            success=True,
            restart_initiated=True,
            current_pid=os.getpid(),
            restart_process_pid=None,
            message=_("Restart already initiated, please wait..."),
            correlation_id=correlation_id,
        )
        _step_state["outcome"] = "conflict"
        return JSONResponse(content=duplicate_body.model_dump(mode="json")), None
    return None, _restart_lock_pid


async def _release_finalize_restart_lock(_restart_lock_pid: str | None) -> None:
    if _restart_lock_pid is not None:
        try:
            _holder = await db.get("restart:in_progress")
            if _holder is not None and str(_holder) == _restart_lock_pid:
                await db.delete("restart:in_progress")
        except Exception as _lock_release_err:
            _audit_silent_logger.debug(
                "restart:in_progress holder-match release failed",
                exc_info=_lock_release_err,
            )


def _observe_finalize_metrics(_step_start: float, _step_state: dict[str, str]) -> None:
    try:
        from time import perf_counter

        from ...monitoring.metrics import (
            onboarding_attempts_total,
            onboarding_step_seconds,
        )

        onboarding_step_seconds.labels(step="finalize").observe(
            perf_counter() - _step_start
        )
        onboarding_attempts_total.labels(
            step="finalize", outcome=_step_state["outcome"]
        ).inc()
    except Exception as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )


def _finalize_restart_prerequisites() -> tuple[list[str], str | None, str | None]:
    errors = []

    doas_paths = ["/usr/bin/doas", "/bin/doas", "/sbin/doas"]
    doas_path = shutil.which("doas") or next(
        (p for p in doas_paths if os.path.exists(p)), None
    )
    if not doas_path:
        errors.append("doas command not found in PATH or standard locations")

    setsid_paths = ["/usr/bin/setsid", "/bin/setsid", "/sbin/setsid"]
    setsid_path = shutil.which("setsid") or next(
        (p for p in setsid_paths if os.path.exists(p)), None
    )
    if not setsid_path:
        errors.append("setsid command not found in PATH or standard locations")

    restart_script = "/opt/gadnet/scripts/service/gadnet-restart.sh"
    if not os.path.exists(restart_script):
        errors.append(f"Restart script not found: {restart_script}")
    elif not os.access(restart_script, os.X_OK):
        errors.append(f"Restart script not executable: {restart_script}")

    return errors, doas_path, setsid_path


async def _await_finalize_restart_spawn(
    correlation_id: str | None,
) -> tuple[int | None, list[str] | None, bool]:
    from contextvars import copy_context

    context = copy_context()
    spawn = asyncio.get_running_loop().run_in_executor(
        None, context.run, _spawn_finalize_restart, correlation_id
    )
    cancelled = False
    while not spawn.done():
        try:
            await asyncio.shield(spawn)
        except asyncio.CancelledError:
            cancelled = True
    restart_pid, errors = spawn.result()
    return restart_pid, errors, cancelled


def _spawn_finalize_restart(
    correlation_id: str | None,
) -> tuple[int | None, list[str] | None]:
    logger = get_module_logger(__name__)
    from api.admin.routes.system_control import open_restart_log

    restart_pid: int | None = None
    try:
        prereq_errors, doas_path, setsid_path = _finalize_restart_prerequisites()
        if prereq_errors:
            for err in prereq_errors:
                logger.error(f"Restart prerequisite failed: {err}")
            return None, prereq_errors

        log_dir = "/var/log/gadnet"
        if not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)

        restart_log = os.path.join(log_dir, "restart.log")
        current_pid = os.getpid()

        with open_restart_log(restart_log) as f:
            f.write(f"\n{'=' * 60}\n")
            f.write(
                f"[{datetime.now().isoformat()}] Restart initiated from finalize-setup\n"
            )
            f.write(f"Current application PID: {current_pid}\n")
            f.write(f"doas path: {doas_path}\n")
            f.write(f"setsid path: {setsid_path}\n")
            f.write(f"{'=' * 60}\n")

        assert doas_path is not None and setsid_path is not None
        restart_cmd = [
            doas_path,
            setsid_path,
            "-f",
            "/opt/gadnet/scripts/service/gadnet-restart.sh",
            "3",
        ]
        logger.info(f"Restart command: {' '.join(restart_cmd)}")

        spawn_env = os.environ.copy()
        if correlation_id:
            spawn_env["GADNET_CORRELATION_ID"] = correlation_id

        with open_restart_log(restart_log) as log_file:
            process = subprocess.Popen(
                restart_cmd,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
                env=spawn_env,
            )
            restart_pid = process.pid
            logger.info(f"Restart process spawned with PID: {restart_pid}")
            return restart_pid, None
    except Exception as restart_error:
        if restart_pid is not None:
            return restart_pid, [str(restart_error)]
        logger.error(f"Service restart spawn failed: {restart_error}")
        return None, [str(restart_error)]


async def _audit_finalize_restart(
    username: str,
    client_ip: str,
    correlation_id: str | None,
    restart_pid: int | None,
    spawn_errors: list[str] | None,
) -> None:
    finalize_event_type = (
        "finalize_setup_initiated" if restart_pid else "finalize_setup_failed"
    )
    finalize_success = restart_pid is not None
    finalize_severity = "low" if finalize_success else "high"
    try:
        await audit_logger.log_security_event(
            event_type=finalize_event_type,
            username=username,
            ip_address=client_ip,
            details={
                "success": finalize_success,
                "method": "certificate",
                "action": "server_restart_for_mtls",
                "restart_pid": restart_pid,
                "spawn_errors": spawn_errors,
                "correlation_id": correlation_id,
            },
            severity=finalize_severity,
        )
    except Exception as error:
        _audit_silent_logger.warning(
            "finalize_setup restart outcome audit failed", exc_info=error
        )

    try:
        from ...startup.restart_audit import emit_restart_started

        await emit_restart_started(
            correlation_id,
            username=username,
            client_ip=client_ip,
            restart_pid=restart_pid,
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "gadnet_restart_spawned audit emit failed", exc_info=_audit_exc
        )


def _finalize_restart_response(
    restart_pid: int | None,
    spawn_errors: list[str] | None,
    correlation_id: str | None,
    bootstrap_access_token: str | None,
) -> JSONResponse:
    current_app_pid = os.getpid()
    if restart_pid:
        success_body = FinalizeSetupResponse(
            success=True,
            restart_initiated=True,
            current_pid=current_app_pid,
            restart_process_pid=restart_pid,
            message=_("Server restarting with mTLS enabled. Please wait..."),
            correlation_id=correlation_id,
        )
        response = JSONResponse(content=success_body.model_dump(mode="json"))
        if bootstrap_access_token:
            from ._helpers.token_utils import set_auth_cookie

            set_auth_cookie(response, bootstrap_access_token)
        return response
    failure_body = FinalizeSetupResponse(
        success=False,
        restart_initiated=False,
        current_pid=current_app_pid,
        restart_process_pid=None,
        message=_("Failed to initiate server restart. Manual restart required."),
        errors=spawn_errors or ["Unknown error spawning restart process"],
        correlation_id=correlation_id,
    )
    return JSONResponse(
        status_code=500,
        content=failure_body.model_dump(mode="json"),
    )


async def _username_from_access_cookie(
    request: Request,
) -> tuple[str | None, str | None]:
    token = request.cookies.get("gadnet_access_token")
    if not token:
        return None, "absent"
    from ...auth.tokens import token_manager

    try:
        payload = await token_manager.validate_token(token, "access")
    except Exception as exc:
        _audit_silent_logger.warning(
            f"setup access-cookie validation raised {type(exc).__name__}: {exc}"
        )
        payload = None
    if not isinstance(payload, dict):
        return None, "decode_failed"
    sub = payload.get("sub")
    if not sub:
        return None, "missing_sub"
    username = payload.get("username")
    try:
        user_data = await db.get_user_safe(str(sub))
    except Exception as exc:
        _audit_silent_logger.warning(
            f"setup access-cookie user lookup failed: {type(exc).__name__}: {exc}"
        )
        user_data = None
    if isinstance(user_data, dict) and user_data.get("username"):
        username = user_data["username"]
    if not username:
        return None, "missing_sub"
    if "admin" not in (payload.get("roles") or []):
        return None, "not_admin"
    return str(username), None


async def _resolve_setup_username(request: Request, client_ip: str) -> str | None:
    try:
        username, _reason = await _username_from_access_cookie(request)
        if username:
            return username
    except Exception as _audit_exc:
        _audit_silent_logger.warning(
            f"_resolve_setup_username: jwt branch failed: {_audit_exc!r}"
        )

    try:
        proof = await db.get(f"setup_verified_key:{client_ip}")
    except Exception as _proof_exc:
        _audit_silent_logger.debug(
            "_resolve_setup_username: setup_verified_key lookup failed",
            exc_info=_proof_exc,
        )
        proof = None
    if isinstance(proof, dict):
        proof_username = proof.get("username")
        if proof_username:
            return proof_username
    return None


@router.post(
    "/retry-zones",
    response_model=RetryZonesResponse,
    status_code=status.HTTP_200_OK,
    responses=SETUP_FINALIZE_RESPONSES,
    summary="Retry zone creation after _create_zones_background failure.",
    tags=["Setup"],
)
async def retry_zones(request: Request) -> JSONResponse:
    from ...infrastructure.middleware.correlation import correlation_id_var
    from ...network import setup_ap_manager

    correlation_id = correlation_id_var.get(None)
    client_ip = get_client_ip(request)
    username = await _resolve_setup_username(request, client_ip)
    if username is None:
        await _audit_retry_zones(
            "retry_zones_unauthenticated", "unknown", client_ip, correlation_id
        )
        raise HTTPAuthorizationError(
            detail=_(
                "retry-zones requires a valid admin token or a completed wizard verification"
            )
        )

    if not await db.get("setup:zones_failed"):
        if await db.get("setup:zones_ready"):
            return _zone_retry_response(
                False, _("Zones already ready — nothing to retry."), correlation_id
            )
        raise HTTPConflictError(
            detail=_(
                "No failed zone-creation attempt to retry. If setup is "
                "still in progress, wait for /setup-ready to report state."
            )
        )

    try:
        owner = await setup_ap_manager.reserve_zone_transition()
    except Exception as exc:
        get_module_logger(__name__).warning("Could not reserve zone retry: %s", exc)
        return _zone_retry_response(
            False,
            _("Could not reserve zone creation. Try again."),
            correlation_id,
            code=503,
        )
    if owner is None:
        return _zone_retry_response(
            True, _("Retry already in progress, please wait."), correlation_id
        )

    try:
        from ...admin._bg_tasks import spawn_bg
        from ...admin.setup import _BACKGROUND_TASKS

        spawn_bg(
            setup_ap_manager._create_zones_background(username, reservation=owner),
            "retry_zones_background",
            registry=_BACKGROUND_TASKS,
            module_name=__name__,
        )
    except Exception as exc:
        await setup_ap_manager.release_zone_transition(owner)
        await _audit_retry_zones(
            "zones_retry_failed", username, client_ip, correlation_id, exc
        )
        return _zone_retry_response(
            False,
            _("Failed to spawn retry: %(error)s") % {"error": str(exc)[:120]},
            correlation_id,
            code=500,
        )
    await _audit_retry_zones(
        "zones_retry_initiated", username, client_ip, correlation_id
    )
    return _zone_retry_response(
        True,
        _("Zone creation retry started. Poll /setup-ready for status."),
        correlation_id,
    )


def _zone_retry_response(
    initiated: bool, message: str, correlation_id: str | None, *, code: int = 200
) -> JSONResponse:
    return JSONResponse(
        status_code=code,
        content=RetryZonesResponse(
            success=code < 400,
            retry_initiated=initiated,
            message=message,
            correlation_id=correlation_id,
        ).model_dump(mode="json"),
    )


async def _audit_retry_zones(
    event: str,
    username: str,
    client_ip: str,
    correlation_id: str | None,
    error: Exception | None = None,
) -> None:
    details = {"correlation_id": correlation_id}
    if error is not None:
        details["error"] = str(error)[:300]
    try:
        await audit_logger.log_security_event(
            event_type=event,
            username=username,
            ip_address=client_ip,
            severity="critical" if error is not None else "high",
            details=details,
        )
    except Exception as exc:
        _audit_silent_logger.debug("Zone retry audit failed: %s", event, exc_info=exc)
