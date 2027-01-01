#!/usr/bin/env python3

import base64
import hashlib
import secrets
from typing import TYPE_CHECKING

from ...core.config import get_config
from ...core.exceptions import WebAuthnError
from ...infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa


async def extract_public_key_from_attestation(
    attestation_object_b64: str, rp_id: str
) -> tuple[str, int]:
    try:
        import cbor2

        attestation_object_bytes = base64.urlsafe_b64decode(
            attestation_object_b64 + "=="
        )

        attestation_object = cbor2.loads(attestation_object_bytes)

        auth_data = attestation_object.get("authData")
        if not auth_data:
            raise WebAuthnError("Missing authenticator data in attestation object")

        rp_id_hash = auth_data[:32]
        flags = auth_data[32]

        expected_rp_hash = hashlib.sha256(rp_id.encode()).digest()
        if not secrets.compare_digest(rp_id_hash, expected_rp_hash):
            get_module_logger(__name__).critical(
                f"SECURITY ALERT: RP ID hash mismatch during registration! "
                f"Expected RP ID: {rp_id}. This indicates a credential from a different domain."
            )
            raise WebAuthnError(
                "RP ID verification failed during registration. "
                "This credential was not created for this Relying Party."
            )

        if not (flags & 0x40):
            raise WebAuthnError("No attested credential data present")

        offset = 37
        aaguid = auth_data[offset : offset + 16]

        _validate_attestation_aaguid(aaguid, attestation_object.get("fmt"))

        credential_length_offset = offset + 16
        credential_offset = credential_length_offset + 2
        credential_length = int.from_bytes(
            auth_data[credential_length_offset:credential_offset], byteorder="big"
        )
        public_key_cose = cbor2.loads(
            auth_data[credential_offset + credential_length :]
        )

        return await convert_cose_to_der(public_key_cose)

    except WebAuthnError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to extract public key from attestation: {e}"
        )
        raise WebAuthnError("Public key extraction failed")


def _validate_attestation_aaguid(aaguid: bytes, fmt: object) -> None:
    aaguid_hex = aaguid.hex()
    aaguid_formatted = f"{aaguid_hex[:8]}-{aaguid_hex[8:12]}-{aaguid_hex[12:16]}-{aaguid_hex[16:20]}-{aaguid_hex[20:]}"

    _anonymous_aaguid = (
        aaguid_formatted == "00000000-0000-0000-0000-000000000000"
        and str(fmt).lower() == "none"
    )

    security = get_config().security
    if (
        not _anonymous_aaguid
        and aaguid_formatted in security.WEBAUTHN_AAGUID_BLACKLIST_SET
    ):
        get_module_logger(__name__).critical(
            f"SECURITY ALERT: Blacklisted authenticator AAGUID detected: {aaguid_formatted}. "
            f"This authenticator is known to have security vulnerabilities."
        )
        raise WebAuthnError(
            "This authenticator is not allowed due to known security vulnerabilities. "
            "Please use a different security key or device."
        )

    if (
        security.WEBAUTHN_ENFORCE_AAGUID_VALIDATION
        and security.WEBAUTHN_AAGUID_WHITELIST_SET
    ):
        if aaguid_formatted not in security.WEBAUTHN_AAGUID_WHITELIST_SET:
            get_module_logger(__name__).warning(
                f"SECURITY: Authenticator AAGUID {aaguid_formatted} not in whitelist. "
                f"Rejecting registration."
            )
            raise WebAuthnError(
                "This authenticator is not approved for use. "
                "Please use an approved security key or contact your administrator."
            )

    get_module_logger(__name__).debug(f"AAGUID validation passed: {aaguid_formatted}")


async def convert_cose_to_der(cose_key: dict) -> tuple[str, int]:
    try:
        from cryptography.hazmat.primitives import serialization

        kty = cose_key.get(1)
        alg = cose_key.get(3)

        if alg is None:
            get_module_logger(__name__).error("Missing COSE algorithm identifier")
            raise WebAuthnError("Invalid COSE key: missing algorithm")

        if kty == 2:
            public_key = _decode_cose_ec_key(cose_key)
        elif kty == 1:
            public_key = _decode_cose_ed25519_key(cose_key)
        elif kty == 3:
            public_key = _decode_cose_rsa_key(cose_key)
        else:
            get_module_logger(__name__).error(
                f"Unsupported COSE key type attempted: {kty}"
            )
            raise WebAuthnError("Unsupported cryptographic key type")

        der_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(der_bytes).decode(), alg

    except WebAuthnError:
        raise
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to convert COSE key to DER: {e}")
        raise WebAuthnError("COSE to DER conversion failed")


def _decode_cose_ec_key(cose_key: dict) -> "ec.EllipticCurvePublicKey":
    from cryptography.hazmat.primitives.asymmetric import ec

    crv = cose_key.get(-1)
    x = cose_key.get(-2)
    y = cose_key.get(-3)

    if x is None or y is None:
        get_module_logger(__name__).error("Missing EC key coordinates")
        raise WebAuthnError("Invalid EC key: missing coordinates")

    curve: ec.EllipticCurve
    if crv == 1:
        curve = ec.SECP256R1()
    elif crv == 2:
        curve = ec.SECP384R1()
    elif crv == 3:
        curve = ec.SECP521R1()
    else:
        get_module_logger(__name__).error(f"Unsupported EC curve attempted: {crv}")
        raise WebAuthnError("Unsupported cryptographic algorithm")

    return ec.EllipticCurvePublicKey.from_encoded_point(
        curve, b"\x04" + x + y
    )


def _decode_cose_ed25519_key(cose_key: dict) -> "ed25519.Ed25519PublicKey":
    from cryptography.hazmat.primitives.asymmetric import ed25519

    crv = cose_key.get(-1)
    x = cose_key.get(-2)

    if crv != 6:
        get_module_logger(__name__).error(f"Unsupported OKP curve attempted: {crv}")
        raise WebAuthnError("Unsupported cryptographic algorithm")

    if x is None or len(x) != 32:
        get_module_logger(__name__).error(
            "Invalid Ed25519 public key bytes (must be 32 octets)"
        )
        raise WebAuthnError("Invalid OKP key: malformed public key")

    return ed25519.Ed25519PublicKey.from_public_bytes(x)


def _decode_cose_rsa_key(cose_key: dict) -> "rsa.RSAPublicKey":
    from cryptography.hazmat.primitives.asymmetric import rsa

    n = cose_key.get(-1)
    e = cose_key.get(-2)

    if not n or not e:
        get_module_logger(__name__).error("Missing RSA key parameters")
        raise WebAuthnError("Invalid RSA key: missing modulus or exponent")

    modulus = int.from_bytes(n, "big")
    if modulus.bit_length() < 2048:
        get_module_logger(__name__).error(
            f"RSA modulus too small: {modulus.bit_length()} bits"
        )
        raise WebAuthnError("Invalid RSA key: modulus too small")

    return rsa.RSAPublicNumbers(
        e=int.from_bytes(e, "big"),
        n=modulus,
    ).public_key()
