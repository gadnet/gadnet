#!/usr/bin/env python3

import base64
import struct
from typing import Any

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1,
    EllipticCurvePublicNumbers,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers

from ....infrastructure.logging.logger_factory import get_module_logger

COSE_KTY_OKP = 1
COSE_KTY_EC2 = 2
COSE_KTY_RSA = 3

COSE_CRV_P256 = 1
COSE_CRV_P384 = 2

COSE_CRV_ED25519 = 6

COSE_KTY = 1
COSE_ALG = 3
COSE_EC2_CRV = -1
COSE_EC2_X = -2
COSE_EC2_Y = -3
COSE_OKP_CRV = -1
COSE_OKP_X = -2
COSE_RSA_N = -1
COSE_RSA_E = -2


def _base64url_decode(value: str) -> bytes:
    padding = 4 - len(value) % 4
    if padding != 4:
        value += "=" * padding
    return base64.urlsafe_b64decode(value)


async def parse_attestation_public_key(
    attestation_object_b64url: str, client_data_hash: bytes
) -> Any:
    logger = get_module_logger(__name__)

    try:
        raw = _base64url_decode(attestation_object_b64url)
        attestation = cbor2.loads(raw)
    except Exception as e:
        raise ValueError(f"Failed to decode attestation object: {e}")

    if not isinstance(attestation, dict):
        raise ValueError("Attestation object is not a CBOR map")

    auth_data = attestation.get("authData")
    if not auth_data or not isinstance(auth_data, bytes):
        raise ValueError("Missing or invalid authData in attestation object")

    if len(auth_data) < 37:
        raise ValueError(f"authData too short: {len(auth_data)} bytes (minimum 37)")

    if "fmt" not in attestation or "attStmt" not in attestation:
        raise ValueError("Attestation object missing fmt or attStmt")

    if not isinstance(client_data_hash, (bytes, bytearray)):
        raise ValueError("client_data_hash must be bytes (SHA-256 of clientDataJSON)")
    if len(client_data_hash) != 32:
        raise ValueError(
            f"client_data_hash must be 32 bytes (got {len(client_data_hash)})"
        )

    try:
        from ....auth.webauthn.manager import webauthn_manager
    except Exception as import_err:
        raise ValueError(
            f"WebAuthn manager unavailable for attestation verification: {import_err}"
        )

    sig_result = await webauthn_manager._validate_attestation_signature(
        attestation, bytes(client_data_hash)
    )
    if not getattr(sig_result, "is_valid", False):
        err = getattr(sig_result, "error", "attestation signature invalid")
        logger.critical(
            "PKI-HIGH-02: WebAuthn attestation signature verification FAILED — "
            "refusing to bind caller-supplied public key to a CA-signed certificate "
            f"(reason: {err})"
        )
        raise ValueError(f"Attestation signature verification failed: {err}")

    flags = auth_data[32]
    if not (flags & 0x40):
        raise ValueError(
            "Attestation data flag (AT) not set - no credential data present"
        )

    if not webauthn_manager._validate_authenticator_data(auth_data):
        raise ValueError("Authenticator data violates RP or user verification policy")

    cose_key = _decode_attested_cose_key(auth_data)
    kty = cose_key.get(COSE_KTY)
    logger.info(f"Parsed COSE key type: {kty}")

    if kty == COSE_KTY_EC2:
        return _parse_ec2_key(cose_key)
    if kty == COSE_KTY_RSA:
        return _parse_rsa_key(cose_key)
    raise ValueError(f"Unsupported COSE key type: {kty}")


def _decode_attested_cose_key(auth_data: bytes) -> dict:
    credential_length_offset = 37 + 16
    credential_offset = credential_length_offset + 2
    if len(auth_data) < credential_offset:
        raise ValueError("authData too short for attested credential data")

    credential_length = struct.unpack_from(">H", auth_data, credential_length_offset)[0]
    cose_offset = credential_offset + credential_length
    if len(auth_data) < cose_offset:
        raise ValueError("authData too short for credential ID")

    cose_key_bytes = auth_data[cose_offset:]
    if not cose_key_bytes:
        raise ValueError("No COSE key data after credential ID")
    try:
        cose_key = cbor2.loads(cose_key_bytes)
    except Exception as e:
        raise ValueError(f"Failed to decode COSE key: {e}")
    if not isinstance(cose_key, dict):
        raise ValueError("COSE key is not a CBOR map")
    return cose_key


def _parse_ec2_key(cose_key: dict) -> ec.EllipticCurvePublicKey:
    crv = cose_key.get(COSE_EC2_CRV)
    if crv != COSE_CRV_P256:
        raise ValueError(f"Unsupported EC curve: {crv} (only P-256 supported)")

    x = cose_key.get(COSE_EC2_X)
    y = cose_key.get(COSE_EC2_Y)

    if not isinstance(x, bytes) or not isinstance(y, bytes):
        raise ValueError("Missing or invalid EC key coordinates")

    if len(x) != 32 or len(y) != 32:
        raise ValueError(f"Invalid EC coordinate lengths: x={len(x)}, y={len(y)}")

    x_int = int.from_bytes(x, byteorder="big")
    y_int = int.from_bytes(y, byteorder="big")

    public_numbers = EllipticCurvePublicNumbers(x=x_int, y=y_int, curve=SECP256R1())
    return public_numbers.public_key()


def _parse_rsa_key(cose_key: dict) -> rsa.RSAPublicKey:
    n = cose_key.get(COSE_RSA_N)
    e = cose_key.get(COSE_RSA_E)

    if not isinstance(n, bytes) or not isinstance(e, bytes):
        raise ValueError("Missing or invalid RSA key parameters")

    n_int = int.from_bytes(n, byteorder="big")
    e_int = int.from_bytes(e, byteorder="big")

    bits = n_int.bit_length()
    if bits < 2048:
        raise ValueError(f"RSA modulus too small (got {bits}; minimum 2048)")

    public_numbers = RSAPublicNumbers(e=e_int, n=n_int)
    return public_numbers.public_key()


def parse_credential_id(attestation_object_b64url: str) -> bytes:
    raw = _base64url_decode(attestation_object_b64url)
    attestation = cbor2.loads(raw)
    auth_data = attestation["authData"]

    offset = 37 + 16
    cred_id_len = struct.unpack(">H", auth_data[offset : offset + 2])[0]
    offset += 2

    return auth_data[offset : offset + cred_id_len]
