from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import AttributeOID, NameOID

from api.certificates.est_crypto import (
    build_csrattrs_b64,
    decode_pkcs10_b64,
    encode_pkcs7_certs_only_b64,
    verify_tls_channel_binding_if_present,
)


def _make_self_signed(cn: str = "dev.gadnet.lan") -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=10))
        .sign(key, hashes.SHA256())
    )


def _make_ec_csr_b64(
    cn: str = "sensor.gadnet.lan",
    *,
    challenge_password: bytes | None = None,
) -> tuple[bytes, x509.CertificateSigningRequest]:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    )
    if challenge_password is not None:
        builder = builder.add_attribute(
            AttributeOID.CHALLENGE_PASSWORD, challenge_password
        )
    csr = builder.sign(key, hashes.SHA256())
    der = csr.public_bytes(serialization.Encoding.DER)
    return base64.encodebytes(der), csr


def test_encode_pkcs7_certs_only_roundtrip() -> None:
    c1 = _make_self_signed("leaf.gadnet.lan")
    c2 = _make_self_signed("ca.gadnet.lan")
    b64 = encode_pkcs7_certs_only_b64([c1, c2])
    der = base64.b64decode(b64)
    loaded = pkcs7.load_der_pkcs7_certificates(der)
    assert {c.serial_number for c in loaded} == {c1.serial_number, c2.serial_number}


def test_encode_pkcs7_requires_certificate() -> None:
    with pytest.raises(ValueError, match="At least one certificate"):
        encode_pkcs7_certs_only_b64([])


def test_decode_pkcs10_ec_and_rsa() -> None:
    b64, _ = _make_ec_csr_b64("nas.gadnet.lan")
    csr = decode_pkcs10_b64(b64)
    assert csr.is_signature_valid
    assert (
        csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        == "nas.gadnet.lan"
    )

    rsa_key = rsa.generate_private_key(65537, 2048)
    rsa_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa.gadnet.lan")])
        )
        .sign(rsa_key, hashes.SHA256())
    )
    rsa_b64 = base64.b64encode(rsa_csr.public_bytes(serialization.Encoding.DER))
    assert decode_pkcs10_b64(rsa_b64).is_signature_valid


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----",
        b"not-valid-base64!!!",
        base64.b64encode(b"not-a-der-csr"),
    ],
)
def test_decode_pkcs10_rejects_invalid_inputs(payload: bytes) -> None:
    with pytest.raises(ValueError):
        decode_pkcs10_b64(payload)


def test_decode_pkcs10_rejects_oversized_and_tampered_signature() -> None:
    b64, _ = _make_ec_csr_b64()
    with pytest.raises(ValueError, match="size limit"):
        decode_pkcs10_b64(b64, max_bytes=32)

    raw_der = bytearray(base64.b64decode(b64))
    raw_der[-1] ^= 0xFF
    with pytest.raises(ValueError):
        decode_pkcs10_b64(base64.b64encode(bytes(raw_der)))


def test_channel_binding_tls12_and_tls13() -> None:
    tls_unique = b"tls-unique-secret-bytes"
    expected_b64 = base64.b64encode(tls_unique)
    _, csr_ok = _make_ec_csr_b64(challenge_password=expected_b64)
    _, csr_bad = _make_ec_csr_b64(challenge_password=b"wrong-binding")
    _, csr_none = _make_ec_csr_b64()

    ssl12 = SimpleNamespace(
        version=lambda: "TLSv1.2",
        get_channel_binding=lambda kind: tls_unique if kind == "tls-unique" else None,
    )
    verify_tls_channel_binding_if_present(csr_ok, ssl12)
    verify_tls_channel_binding_if_present(csr_none, ssl12)
    with pytest.raises(ValueError, match="channel binding"):
        verify_tls_channel_binding_if_present(csr_bad, ssl12)

    ssl13 = SimpleNamespace(
        version=lambda: "TLSv1.3",
        get_channel_binding=lambda _kind: None,
    )
    verify_tls_channel_binding_if_present(csr_none, ssl13)
    verify_tls_channel_binding_if_present(csr_bad, ssl13)


def test_build_csrattrs_classical_and_pq() -> None:
    classical_der = base64.b64decode(build_csrattrs_b64(pq=False))
    pq_der = base64.b64decode(build_csrattrs_b64(pq=True))
    assert classical_der.startswith(b"\x30")
    assert pq_der.startswith(b"\x30")
    assert classical_der != pq_der
