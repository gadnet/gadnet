from __future__ import annotations

import hashlib
import secrets

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from api.auth.webauthn.manager import (
    _COSE_ES256,
    WebAuthnManager,
    _verify_cose_signature,
)


def _make_self_signed_es256_cert() -> (
    tuple[bytes, ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]
):
    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key()
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "test-attestation")]
    )
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub)
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return der, key, pub


def test_verify_cose_signature_round_trip_es256() -> None:
    from cryptography.exceptions import InvalidSignature

    _cert_der, priv, pub = _make_self_signed_es256_cert()
    data = b"hello world"
    sig = priv.sign(data, ec.ECDSA(hashes.SHA256()))

    _verify_cose_signature(pub, sig, data, _COSE_ES256)

    with pytest.raises(InvalidSignature):
        _verify_cose_signature(pub, sig, data + b"tamper", _COSE_ES256)


@pytest.mark.asyncio
async def test_packed_attestation_rejects_bad_signature() -> None:
    cert_der, priv, _pub = _make_self_signed_es256_cert()

    auth_data = secrets.token_bytes(37)
    client_data_hash = hashlib.sha256(b"fake client data").digest()

    bad_sig = priv.sign(b"unrelated content", ec.ECDSA(hashes.SHA256()))

    att_stmt = {"alg": _COSE_ES256, "sig": bad_sig, "x5c": [cert_der]}

    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_packed_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )

    assert result.is_valid is False
    assert "signature" in result.error.lower()


@pytest.mark.asyncio
async def test_packed_attestation_accepts_good_signature() -> None:
    cert_der, priv, _pub = _make_self_signed_es256_cert()

    auth_data = secrets.token_bytes(37)
    client_data_hash = hashlib.sha256(b"canonical client data").digest()
    signed_data = auth_data + client_data_hash
    good_sig = priv.sign(signed_data, ec.ECDSA(hashes.SHA256()))

    att_stmt = {"alg": _COSE_ES256, "sig": good_sig, "x5c": [cert_der]}

    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_packed_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )

    assert result.is_valid is True
