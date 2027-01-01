#!/usr/bin/env python3

import base64
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

MIN_RSA_CLIENT_KEY_BITS = 2048
MAX_RSA_CLIENT_KEY_BITS = 8192
ALLOWED_EC_CLIENT_CURVES = frozenset({"secp256r1", "secp384r1", "secp521r1"})


def validate_client_public_key(public_key: Any) -> str | None:
    if isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < MIN_RSA_CLIENT_KEY_BITS:
            return f"RSA key must be at least {MIN_RSA_CLIENT_KEY_BITS} bits"
        if public_key.key_size > MAX_RSA_CLIENT_KEY_BITS:
            return f"RSA key exceeds maximum size of {MAX_RSA_CLIENT_KEY_BITS} bits"
        return None
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name not in ALLOWED_EC_CLIENT_CURVES:
            return f"Unsupported EC curve: {public_key.curve.name}"
        return None
    return "Unsupported key type (RSA 2048-8192 or NIST P-256/P-384/P-521 required)"


def parse_custom_csr(csr_pem: str) -> tuple[Any, str, str, bytes]:
    try:
        content = csr_pem.strip()
        if content.startswith("-----BEGIN CERTIFICATE REQUEST-----"):
            content = content.replace("-----BEGIN CERTIFICATE REQUEST-----", "")
            content = content.replace("-----END CERTIFICATE REQUEST-----", "")
            content = content.replace("\n", "").strip()
            json_str = base64.b64decode(content).decode("utf-8")
        elif content.startswith("{"):
            json_str = content
        else:
            raise ValueError("CSR must be in PEM or JSON format")

        csr_data = json.loads(json_str)

        required_fields = ["publicKey", "subject", "challenge", "signature"]
        for field in required_fields:
            if field not in csr_data:
                raise ValueError(f"Missing required field: {field}")

        public_key_bytes = base64.b64decode(csr_data["publicKey"])
        public_key = serialization.load_der_public_key(public_key_bytes)

        signature = base64.b64decode(csr_data["signature"])
        challenge = csr_data["challenge"]
        subject = csr_data["subject"]

        try:
            public_key.verify(
                signature,
                challenge.encode("utf-8"),
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
        except InvalidSignature:
            raise ValueError(
                "CSR signature verification failed - client does not own private key"
            )

        return public_key, subject, challenge, signature

    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in CSR: {e}")
    except Exception as e:
        if isinstance(e, ValueError):
            raise
        raise ValueError(f"Failed to parse CSR: {e}")
