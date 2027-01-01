#!/usr/bin/env python3

import asyncio
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ....certificates.internal_ca import (
    _build_internal_cert_policies,
    _build_subject_dn_base,
    load_client_signing_material,
)
from ....core.clock_floor import certificate_validity_window
from ....infrastructure.logging.logger_factory import get_module_logger

MIN_ADMIN_CLIENT_CERT_VALIDITY_DAYS = 30
MAX_ADMIN_CLIENT_CERT_VALIDITY_DAYS = 825


def resolve_admin_client_cert_validity_days(validity_days: int | None) -> int:
    if validity_days is None:
        from ....core.config import get_config

        validity_days = get_config().security.ADMIN_CLIENT_CERT_VALIDITY_DAYS
    return max(
        MIN_ADMIN_CLIENT_CERT_VALIDITY_DAYS,
        min(MAX_ADMIN_CLIENT_CERT_VALIDITY_DAYS, int(validity_days)),
    )


async def sign_client_certificate(
    ca_manager,
    public_key: Any,
    username: str,
    user_uuid: str | None = None,
    device_uuid: str | None = None,
    validity_days: int | None = None,
    *,
    organizational_unit: str = "Administrators",
    extra_san_uris: list[str] | None = None,
    certificate_type: str = "client",
) -> dict[str, Any]:
    try:
        issuer, issuer_key, ca_chain = await asyncio.to_thread(
            load_client_signing_material, ca_manager
        )
        serial_number = await ca_manager._get_next_serial_number()
        validity_days = resolve_admin_client_cert_validity_days(validity_days)
        not_before, not_after = certificate_validity_window(validity_days)
        cert_pem = await asyncio.to_thread(
            _sign_client_leaf,
            ca_manager,
            issuer,
            issuer_key,
            public_key,
            serial_number,
            username,
            organizational_unit,
            not_before,
            not_after,
            user_uuid,
            device_uuid,
            extra_san_uris,
        )
        identifiers = {}
        if user_uuid:
            identifiers["user_uuid"] = user_uuid
        if device_uuid:
            identifiers["device_uuid"] = device_uuid
        expires_at = not_after.isoformat()
        await asyncio.to_thread(
            ca_manager._record_issued_certificate,
            serial_number,
            {
                "common_name": username,
                "issued_date": not_before.isoformat(),
                "expiry_date": expires_at,
                "certificate_type": certificate_type,
                "username": username,
                "status": "active",
                "certificate_pem": cert_pem,
                "issuer": "intermediate",
                **identifiers,
            },
        )
        get_module_logger(__name__).info(
            "Client certificate signed for %s - Serial: %s", username, serial_number
        )
        return {
            "success": True,
            "certificate_pem": cert_pem,
            "serial_number": serial_number,
            "expires_at": expires_at,
            "ca_chain_pem": ca_chain,
            **identifiers,
        }
    except Exception as exc:  # noqa: BLE001
        get_module_logger(__name__).error(
            "Failed to sign client certificate: %s", exc, exc_info=True
        )
        return {"success": False, "error": str(exc)}


def _sign_client_leaf(
    ca_manager,
    issuer: x509.Certificate,
    issuer_key: Any,
    public_key: Any,
    serial_number: int,
    username: str,
    organizational_unit: str,
    not_before: datetime,
    not_after: datetime,
    user_uuid: str | None,
    device_uuid: str | None,
    extra_san_uris: list[str] | None,
) -> str:
    subject = x509.Name(
        [
            *_build_subject_dn_base(),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
            x509.NameAttribute(NameOID.COMMON_NAME, username),
        ]
    )
    is_ec_key = isinstance(public_key, ec.EllipticCurvePublicKey)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(public_key)
        .serial_number(serial_number)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=not is_ec_key,
                key_agreement=is_ec_key,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .add_extension(
            ca_manager._get_cdp_extension("intermediate_ca.crl"), critical=False
        )
        .add_extension(
            ca_manager._get_aia_extension("intermediate_ca.crt", include_ocsp=True),
            critical=False,
        )
        .add_extension(_build_internal_cert_policies(), critical=False)
    )
    san_uris = []
    if user_uuid:
        san_uris.append(f"urn:gadnet:user:{user_uuid}")
    if device_uuid:
        san_uris.append(f"urn:gadnet:device:{device_uuid}")
    san_uris.extend(extra_san_uris or ())
    if san_uris:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(uri) for uri in san_uris]
            ),
            critical=False,
        )

    leaf = builder.sign(issuer_key, hashes.SHA256())
    return leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")
