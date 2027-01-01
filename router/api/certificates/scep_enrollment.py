from __future__ import annotations

import asyncio
import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from api.certificates import scep_cms as cms
from api.certificates.internal_ca import get_internal_ca_manager
from api.certificates.utils import _write_file_privileged
from api.core.config import _get_system_value
from api.core.database import db

_identity_lock = asyncio.Lock()
_enrollment_lock = asyncio.Lock()


def challenge_key(password: str) -> str:
    return "scep_challenge:" + hashlib.sha256(password.encode()).hexdigest()


async def identity() -> tuple[x509.Certificate, rsa.RSAPrivateKey, x509.Certificate]:
    async with _identity_lock:
        manager = get_internal_ca_manager()
        result = await manager.ensure_ca_infrastructure()
        if not result["success"]:
            raise RuntimeError("SCEP CA unavailable")
        cert_path = manager.ca_dir / "scep_ra.crt"
        key_path = manager.ca_dir / "scep_ra.key"
        issuer = x509.load_pem_x509_certificate(
            manager.intermediate_ca_cert.read_bytes()
        )
        if cert_path.exists() and key_path.exists():
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            key = await asyncio.to_thread(
                manager._load_private_key_with_migration, key_path
            )
            if not isinstance(key, rsa.RSAPrivateKey) or cert.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ) != key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ):
                raise RuntimeError("SCEP RA key mismatch")
            try:
                cert.verify_directly_issued_by(issuer)
                valid = cert.not_valid_after_utc > datetime.now(UTC) + timedelta(days=1)
            except (ValueError, InvalidSignature):
                valid = False
            if valid:
                return cert, key, issuer
        key = await asyncio.to_thread(rsa.generate_private_key, 65537, 3072)
        result = await manager._sign_external_public_key(
            public_key=key.public_key(),
            common_name="scep-ra",
            san_domains=[],
            san_ips=[],
            validity_days=47,
            certificate_type="scep_ra",
            extended_key_usages=[x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH],
            eku_critical=False,
            cn_in_san=False,
        )
        if not result["success"]:
            raise RuntimeError("SCEP RA issuance failed")
        cert = x509.load_pem_x509_certificate(result["certificate"].encode())
        password = await asyncio.to_thread(manager._get_or_create_key_passphrase)
        encrypted = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )
        await asyncio.to_thread(_write_file_privileged, str(key_path), encrypted, "640")
        await asyncio.to_thread(
            _write_file_privileged,
            str(cert_path),
            cert.public_bytes(serialization.Encoding.PEM),
            "644",
        )
        return cert, key, issuer


async def enroll(raw: bytes) -> bytes:
    request = await asyncio.to_thread(cms.parse_request, raw)
    request_id = hashlib.sha256(raw).hexdigest()
    cache_key = "scep_transaction:" + request_id
    async with _enrollment_lock:
        cached = await db.get(cache_key)
        if cached:
            return base64.b64decode(cached)
        cert, key, issuer = await identity()
        csr = await asyncio.to_thread(cms.decrypt_csr, request, cert, key)
        try:
            challenge = csr.attributes.get_attribute_for_oid(
                x509.oid.AttributeOID.CHALLENGE_PASSWORD
            ).value.decode("ascii")
        except (x509.AttributeNotFound, UnicodeError) as error:
            raise ValueError("Missing enrollment challenge") from error
        if not 16 <= len(challenge) <= 128:
            raise ValueError("Invalid enrollment challenge")
        record = await db.get(challenge_key(challenge))
        if not record:
            raise ValueError("Unknown enrollment challenge")
        from api.auth.dependencies import get_user_by_username
        from api.auth.models import User
        from api.routes.scep import SCEPChallenge

        challenge_record = SCEPChallenge.model_validate_json(record)
        user_record = await get_user_by_username(challenge_record.username)
        if not user_record:
            raise ValueError("Enrollment account unavailable")
        user = User.model_validate(user_record)
        if (
            not user.is_active
            or not user.is_admin()
            or user.uuid != challenge_record.user_uuid
            or challenge_record.expires_at <= datetime.now(UTC)
        ):
            raise ValueError("Enrollment authorization expired")
        if not await db.set_nx(
            challenge_key(challenge) + ":consumed", request_id, expire=600
        ):
            raise ValueError("Enrollment challenge already consumed")
        device_cert = challenge_record.purpose == "admin_wifi_device"
        if device_cert and not challenge_record.reservation_serial:
            raise ValueError("Enrollment authorization incomplete")
        manager = get_internal_ca_manager()
        result = await manager.sign_csr(
            csr.public_bytes(serialization.Encoding.PEM).decode(),
            validity_days=int(_get_system_value("SCEP_CERT_VALIDITY_DAYS", 47, int)),
            override_common_name=user.username,
            client_only=True,
            include_cn_san=False,
            certificate_type="admin_wifi_device" if device_cert else "scep_client",
        )
        if not result["success"]:
            raise ValueError("CSR rejected by certificate policy")
        issued = x509.load_pem_x509_certificates(result["certificate"].encode())
        if device_cert:
            from api.auth.services.admin_wifi_device import register_issued

            await register_issued(
                str(issued[0].serial_number),
                user.username,
                user.uuid,
                str(challenge_record.reservation_serial),
                issued[0].not_valid_after_utc,
            )
        reply = await asyncio.to_thread(
            cms.response, request, cert, key, issued, secrets.token_bytes(16)
        )
        await db.set(cache_key, base64.b64encode(reply).decode(), expire=600)
        return reply
