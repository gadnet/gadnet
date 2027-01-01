from __future__ import annotations

import asyncio
import base64
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from ..auth.security_lock import security_lock
from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from . import store

_logger = get_module_logger(__name__)

HOUSEHOLD_OU = "Household Browsers"
CERTIFICATE_TYPE = "household_browser"
_CERT_PREFIX = "browser:cert:"
_SESSION_CERTS_PREFIX = "browser:session_certs:"
_MAX_CSR_BYTES = 8 * 1024


class CertificateRefused(ValueError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def validity_days() -> int:
    try:
        return int(str(_get_system_value("BROWSER_CERT_VALIDITY_DAYS", "30")))
    except (TypeError, ValueError):
        return 30


def _b64url_int(value: int, length: int) -> str:
    raw = value.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def public_key_jwk(public_key: ec.EllipticCurvePublicKey) -> dict[str, str]:
    numbers = public_key.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64url_int(numbers.x, 32),
        "y": _b64url_int(numbers.y, 32),
    }


def certificate_key_thumbprint(certificate: x509.Certificate) -> str | None:
    try:
        public_key = certificate.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return None
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        return None
    return store.jwk_thumbprint(public_key_jwk(public_key))


def parse_csr_for_session(
    csr_pem: str, session: dict[str, Any]
) -> ec.EllipticCurvePublicKey:
    if not isinstance(csr_pem, str) or not csr_pem or len(csr_pem) > _MAX_CSR_BYTES:
        raise CertificateRefused("invalid_csr")
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise CertificateRefused("invalid_csr") from exc
    if not csr.is_signature_valid:
        raise CertificateRefused("invalid_csr")
    public_key = csr.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        raise CertificateRefused("unsupported_key")
    if store.jwk_thumbprint(public_key_jwk(public_key)) != session.get(
        "key_thumbprint"
    ):
        raise CertificateRefused("key_mismatch")
    return public_key


async def _require_live_certificate_session(expected: dict[str, Any]) -> None:
    session_id = expected["session_id"]
    try:
        current, marker = await db.mget_confirmed_records(
            [
                f"{store._SESSION_PREFIX}{session_id}",
                f"{store._REVOKED_MARK_PREFIX}{session_id}",
            ]
        )
        if (
            marker is not None
            or not isinstance(current, dict)
            or any(
                current.get(field) != expected.get(field)
                for field in ("session_id", "username", "user_uuid", "key_thumbprint")
            )
            or not await store.session_identity_is_active(current)
        ):
            raise CertificateRefused("session_revoked")
    except CertificateRefused:
        raise
    except Exception as error:
        raise CertificateRefused("session_unavailable") from error


async def issue_certificate(session: dict[str, Any], csr_pem: str) -> dict[str, Any]:
    if session.get("revoked"):
        raise CertificateRefused("session_revoked")
    public_key = parse_csr_for_session(csr_pem, session)
    try:
        async with security_lock(f"browser-certificate:{session['session_id']}"):
            await _require_live_certificate_session(session)
            return await _issue_certificate_locked(session, public_key)
    except (OSError, TimeoutError) as error:
        raise CertificateRefused("session_unavailable") from error


async def _issue_certificate_locked(
    session: dict[str, Any], public_key: ec.EllipticCurvePublicKey
) -> dict[str, Any]:
    from ..certificates.internal_ca import get_internal_ca_manager
    from ..registration.certificate._helpers.certificate_signer import (
        sign_client_certificate,
    )

    session_id = str(session["session_id"])
    ca = get_internal_ca_manager()
    result = await sign_client_certificate(
        ca,
        public_key,
        str(session["username"]),
        user_uuid=str(session.get("user_uuid") or "") or None,
        validity_days=validity_days(),
        organizational_unit=HOUSEHOLD_OU,
        extra_san_uris=[f"urn:gadnet:browser:{session_id}"],
        certificate_type=CERTIFICATE_TYPE,
    )
    if not result.get("success"):
        _logger.error(
            "household certificate for %s refused by the CA: %s",
            session.get("username"),
            result.get("error"),
        )
        raise CertificateRefused("ca_refused")

    serial = str(result["serial_number"])
    expires_at = str(result["expires_at"])
    try:
        saved = await db.set_durable(
            f"{_CERT_PREFIX}{serial}",
            {
                "session_id": session_id,
                "username": session["username"],
                "key_thumbprint": session["key_thumbprint"],
                "expires_at": expires_at,
            },
            expire=_seconds_until(expires_at),
        )
        if saved is not True:
            raise CertificateRefused("certificate_mapping_unavailable")
        index = f"{_SESSION_CERTS_PREFIX}{session_id}"
        added = await db.sadd(index, serial)
        if (
            type(added) is not int
            or added < 1
            or serial not in await db.smembers_confirmed(index)
        ):
            raise CertificateRefused("certificate_index_unavailable")
        await _require_live_certificate_session(session)
    except (Exception, asyncio.CancelledError) as error:
        try:
            outcome = await ca.revoke_certificate(
                int(serial), reason="cessation_of_operation", actor="system"
            )
            if not outcome.get("success") or outcome.get("enforcement_pending"):
                raise RuntimeError("CA withdrawal was not confirmed")
        except Exception as revoke_error:
            _logger.error(
                "Unpublished browser certificate %s requires revocation (%s)",
                serial,
                type(revoke_error).__name__,
            )
        if isinstance(error, (CertificateRefused, asyncio.CancelledError)):
            raise
        raise CertificateRefused("certificate_publication_failed") from error
    _logger.info(
        "household certificate %s issued to browser %s of %s",
        serial,
        session_id,
        session.get("username"),
    )
    return {
        "certificate_pem": result["certificate_pem"],
        "ca_chain_pem": result.get("ca_chain_pem", ""),
        "serial": serial,
        "expires_at": expires_at,
    }


def _seconds_until(iso: str) -> int:
    try:
        when = datetime.fromisoformat(iso)
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return max(60, int((when - datetime.now(UTC)).total_seconds()))
    except ValueError:
        return validity_days() * 86400


async def session_for_serial(
    serial: str, *, expected_thumbprint: str | None = None
) -> dict[str, Any] | None:
    if not serial or len(serial) > 64:
        return None
    mapping = await db.get(f"{_CERT_PREFIX}{serial}")
    if not isinstance(mapping, dict):
        return None
    session = await store.get_session(
        str(mapping.get("session_id") or ""), with_seen=False
    )
    if session is None:
        return None
    thumbprint = session.get("key_thumbprint")
    if expected_thumbprint is not None and expected_thumbprint != thumbprint:
        return None
    if "key_thumbprint" in mapping and mapping["key_thumbprint"] != thumbprint:
        return None
    if not await store.session_identity_is_active(session):
        return None
    return session


async def _confirmed_certificate_serials(session_id: str, index: str) -> set[str]:
    serials = {str(serial) for serial in await db.smembers_confirmed(index)}
    seen: set[str] = set()
    async for keys in db.iter_confirmed_key_batches(f"{_CERT_PREFIX}*", 100):
        for start in range(0, len(keys), 100):
            batch = list(
                dict.fromkeys(
                    key for key in keys[start : start + 100] if key not in seen
                )
            )
            if not batch:
                continue
            seen.update(batch)
            values = await db.mget_confirmed_records(batch)
            for key, record in zip(batch, values, strict=True):
                if record is None:
                    continue
                if not isinstance(record, dict) or not isinstance(
                    record.get("session_id"), str
                ):
                    raise RuntimeError("Browser certificate mapping is invalid")
                if record["session_id"] == session_id:
                    serials.add(key.removeprefix(_CERT_PREFIX))
    return serials


async def revoke_session_certs(
    session_id: str, *, reason: str = "", strict: bool = False
) -> int:
    async with security_lock(f"browser-certificate:{session_id}"):
        return await _revoke_session_certs_locked(session_id, reason, strict=strict)


async def _revoke_session_certs_locked(
    session_id: str, reason: str, *, strict: bool
) -> int:
    index = f"{_SESSION_CERTS_PREFIX}{session_id}"
    try:
        serials = (
            await _confirmed_certificate_serials(session_id, index)
            if strict
            else await db.smembers(index)
        )
    except Exception as exc:  # noqa: BLE001
        _logger.warning("certificate sweep for browser %s failed: %s", session_id, exc)
        if strict:
            raise RuntimeError("Browser certificate enumeration failed") from exc
        return 0
    if not serials:
        return 0
    from ..certificates.internal_ca import get_internal_ca_manager

    count = 0
    failed = False
    for serial in list(serials):
        try:
            key = f"{_CERT_PREFIX}{serial}"
            if strict:
                (mapping,) = await db.mget_confirmed_records([key])
                if mapping is not None and (
                    not isinstance(mapping, dict)
                    or mapping.get("session_id") != session_id
                ):
                    raise RuntimeError(
                        "Browser certificate ownership could not be confirmed"
                    )
            outcome = await get_internal_ca_manager().revoke_certificate(
                int(serial), reason="cessation_of_operation", actor="system"
            )
            if not outcome.get("success") or outcome.get("enforcement_pending"):
                raise RuntimeError("Browser certificate withdrawal not confirmed")
            if strict:
                if await db.delete_confirmed(key, file_first=True) is not True:
                    raise RuntimeError(
                        "Browser certificate mapping removal was not confirmed"
                    )
                await db.srem(index, serial, int(serial))
            else:
                await db.delete(key)
                await db.srem(index, serial)
            count += 1
        except Exception as exc:  # noqa: BLE001
            failed = True
            _logger.warning(
                "revocation of household certificate %s failed: %s", serial, exc
            )
    if strict:
        if failed or await db.smembers_confirmed(index):
            raise RuntimeError("Browser certificate withdrawal incomplete")
    elif not failed:
        await db.delete(index)
    _logger.info(
        "revoked %d household certificate(s) of browser %s (%s)",
        count,
        session_id,
        reason or "no reason given",
    )
    return count
