from __future__ import annotations

import asyncio
import base64
import re
import secrets
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

MEMBER_OU = "Household Members"
CERTIFICATE_TYPE = "household_member"
PIN_PREFIX = "member_cert_pin:"
INDEX_PREFIX = "member_certs:"

_PIN_MAX_LENGTH = 12
_PASSPHRASE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
_PASSPHRASE_LENGTH = 24
_PASSPHRASE_GROUP = 4
_P12_KDF_ROUNDS = 20000


class MemberCertificateRefused(ValueError):

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def pin_min_length() -> int:
    try:
        value = int(_get_system_value("MEMBER_CERT_PIN_MIN_LENGTH", 6, value_type=int))
    except (TypeError, ValueError):
        value = 6
    return max(4, min(_PIN_MAX_LENGTH, value))


def pin_max_length() -> int:
    return _PIN_MAX_LENGTH


def validity_days() -> int:
    try:
        return int(_get_system_value("MEMBER_CERT_VALIDITY_DAYS", 365, value_type=int))
    except (TypeError, ValueError):
        return 365


def valid_pin(pin: Any) -> bool:
    if not isinstance(pin, str):
        return False
    return bool(re.fullmatch(rf"[0-9]{{{pin_min_length()},{_PIN_MAX_LENGTH}}}", pin))


def generate_passphrase() -> str:
    chars = [secrets.choice(_PASSPHRASE_ALPHABET) for _ in range(_PASSPHRASE_LENGTH)]
    return "-".join(
        "".join(chars[i : i + _PASSPHRASE_GROUP])
        for i in range(0, _PASSPHRASE_LENGTH, _PASSPHRASE_GROUP)
    )


def build_p12(
    *,
    private_key: Any,
    leaf: x509.Certificate,
    ca_chain_pem: str,
    friendly_name: str,
    passphrase: str,
) -> bytes:
    cas = (
        x509.load_pem_x509_certificates(ca_chain_pem.encode())
        if ca_chain_pem.strip()
        else None
    )
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(_P12_KDF_ROUNDS)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(passphrase.encode("utf-8"))
    )
    return pkcs12.serialize_key_and_certificates(
        friendly_name.encode("utf-8"), private_key, leaf, cas, encryption
    )


def _seconds_until(iso: str) -> int:
    try:
        when = datetime.fromisoformat(iso)
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return max(60, int((when - datetime.now(UTC)).total_seconds()))
    except ValueError:
        return validity_days() * 86400


def _safe_filename(username: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", username)[:48] or "member"
    return f"gadnet-{cleaned}.p12"


async def issue_member_certificate(
    username: str, pin: str, *, actor: str = "system"
) -> dict[str, Any]:
    if not valid_pin(pin):
        raise MemberCertificateRefused("invalid_pin")
    row = await db.get_user_by_username(username)
    if not isinstance(row, dict):
        raise MemberCertificateRefused("user_not_found")
    if not row.get("is_active", True):
        raise MemberCertificateRefused("user_disabled")
    if "admin" in (row.get("roles") or []):
        raise MemberCertificateRefused("admin_account")
    user_uuid = str(row.get("uuid") or username)

    from ..certificates.internal_ca import get_internal_ca_manager
    from ..infrastructure.security.crypto_utils import hash_password_async
    from ..registration.certificate._helpers.certificate_signer import (
        sign_client_certificate,
    )

    private_key = await asyncio.to_thread(ec.generate_private_key, ec.SECP256R1())
    result = await sign_client_certificate(
        get_internal_ca_manager(),
        private_key.public_key(),
        username,
        user_uuid=user_uuid,
        validity_days=validity_days(),
        organizational_unit=MEMBER_OU,
        extra_san_uris=[f"urn:gadnet:member:{user_uuid}"],
        certificate_type=CERTIFICATE_TYPE,
    )
    if not result.get("success"):
        _logger.error(
            "member certificate for %s refused by the CA: %s",
            username,
            result.get("error"),
        )
        raise MemberCertificateRefused("ca_refused")

    serial = str(result["serial_number"])
    expires_at = str(result["expires_at"])
    leaf = x509.load_pem_x509_certificate(str(result["certificate_pem"]).encode())
    passphrase = generate_passphrase()
    blob = await asyncio.to_thread(
        build_p12,
        private_key=private_key,
        leaf=leaf,
        ca_chain_pem=str(result.get("ca_chain_pem") or ""),
        friendly_name=f"GADNET {username}",
        passphrase=passphrase,
    )

    previous = await _serials_of(username)
    await db.set(
        f"{PIN_PREFIX}{serial}",
        {
            "pin_hash": await hash_password_async(pin),
            "username": username,
            "user_uuid": user_uuid,
            "certificate_serial": serial,
            "created_at": datetime.now(UTC).isoformat(),
            "expires_at": expires_at,
            "issued_by": actor,
            "attempts": 0,
            "locked_until": None,
            "status": "active",
        },
        expire=_seconds_until(expires_at),
    )
    await db.sadd(f"{INDEX_PREFIX}{username}", serial)
    for old in previous:
        if old != serial:
            await _revoke_one(username, old, reason="superseded", actor=actor)
    _logger.info("member certificate %s issued to %s by %s", serial, username, actor)
    return {
        "p12_b64": base64.b64encode(blob).decode("ascii"),
        "passphrase": passphrase,
        "serial": serial,
        "expires_at": expires_at,
        "filename": _safe_filename(username),
    }


async def _serials_of(username: str, *, strict: bool = False) -> list[str]:
    key = f"{INDEX_PREFIX}{username}"
    try:
        if strict and hasattr(db, "smembers_confirmed"):
            members = await db.smembers_confirmed(key)
        else:
            members = await db.smembers(key)
    except Exception as exc:  # noqa: BLE001
        _logger.warning("member certificate index of %s unreadable: %s", username, exc)
        if strict:
            raise
        return []
    return [str(m) for m in (members or [])]


async def _revoke_one(username: str, serial: str, *, reason: str, actor: str) -> bool:
    from ..certificates.internal_ca import get_internal_ca_manager

    revoked = False
    try:
        outcome = await get_internal_ca_manager().revoke_certificate(
            int(serial), reason=reason, actor=actor
        )
        if isinstance(outcome, dict) and (
            not outcome.get("success", True) or outcome.get("enforcement_pending")
        ):
            _logger.warning(
                "revocation of member certificate %s incomplete: %s", serial, outcome
            )
        else:
            revoked = True
    except Exception as exc:  # noqa: BLE001
        _logger.warning("revocation of member certificate %s failed: %s", serial, exc)
    if not revoked:
        return False
    await db.delete(f"{PIN_PREFIX}{serial}")
    try:
        await db.srem(f"{INDEX_PREFIX}{username}", serial)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("member certificate index cleanup failed: %s", exc)
    return True


async def revoke_member_certificates(
    username: str,
    actor: str = "system",
    *,
    reason: str = "cessation_of_operation",
    strict: bool = False,
) -> int:
    serials = await _serials_of(username, strict=strict)
    count = 0
    failed: list[str] = []
    for serial in serials:
        if await _revoke_one(username, serial, reason=reason, actor=actor):
            count += 1
        else:
            failed.append(serial)
    if not failed:
        try:
            await db.delete(f"{INDEX_PREFIX}{username}")
        except Exception as exc:  # noqa: BLE001
            _logger.debug("member certificate index delete failed: %s", exc)
    elif strict:
        raise RuntimeError(
            f"member certificate revocation failed for {len(failed)} certificate(s) of {username}"
        )
    if count:
        _logger.info(
            "revoked %d member certificate(s) of %s (%s)", count, username, reason
        )
    return count


async def pin_record(serial: str) -> dict[str, Any] | None:
    if not serial or len(serial) > 64:
        return None
    record = await db.get(f"{PIN_PREFIX}{serial}")
    return record if isinstance(record, dict) else None


async def list_member_certificates(username: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for serial in await _serials_of(username):
        record = await pin_record(serial)
        if not record or record.get("username") != username:
            continue
        out.append(
            {
                "created_at": record.get("created_at"),
                "expires_at": record.get("expires_at"),
            }
        )
    out.sort(key=lambda c: str(c.get("expires_at") or ""))
    return out


def certificate_ou(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(
        x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME
    )
    return str(attrs[0].value) if attrs else None


def certificate_cn(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None
