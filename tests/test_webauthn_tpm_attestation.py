from __future__ import annotations

import hashlib
import pathlib
import secrets
from datetime import UTC, datetime, timedelta

import cbor2
import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from api.auth.webauthn.manager import (
    _COSE_ES256,
    _COSE_RS1,
    _TPM_ALG_ECC,
    _TPM_ALG_SHA256,
    _TPM_ECC_NIST_P256,
    WebAuthnManager,
    _cose_alg_to_hashlib,
    _verify_cose_signature,
)

_AIK_EKU_OID = x509.ObjectIdentifier("2.23.133.8.3")


def _build_aik_cert(
    aik_priv: ec.EllipticCurvePrivateKey,
) -> bytes:
    aik_pub = aik_priv.public_key()
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TPM CA")])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(issuer)
        .public_key(aik_pub)
        .serial_number(0xC0FFEE)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([_AIK_EKU_OID]), critical=True)
    )
    cert = builder.sign(aik_priv, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def _build_pub_area_ec_p256(x_bytes: bytes, y_bytes: bytes) -> bytes:
    type_ = _TPM_ALG_ECC.to_bytes(2, "big")
    name_alg = _TPM_ALG_SHA256.to_bytes(2, "big")
    object_attrs = (0x00040000).to_bytes(4, "big")
    auth_policy = (0).to_bytes(2, "big")
    sym_null = (0x0010).to_bytes(2, "big")
    scheme_null = (0x0010).to_bytes(2, "big")
    curve = _TPM_ECC_NIST_P256.to_bytes(2, "big")
    kdf_null = (0x0010).to_bytes(2, "big")
    parameters = sym_null + scheme_null + curve + kdf_null
    unique = (
        len(x_bytes).to_bytes(2, "big")
        + x_bytes
        + len(y_bytes).to_bytes(2, "big")
        + y_bytes
    )
    return type_ + name_alg + object_attrs + auth_policy + parameters + unique


def _build_cert_info(
    *,
    extra_data: bytes,
    attested_name: bytes,
    magic: int = 0xFF544347,
    type_: int = 0x8017,
) -> bytes:
    qualified_signer = (0).to_bytes(2, "big")
    extra = len(extra_data).to_bytes(2, "big") + extra_data
    clock_info = (0).to_bytes(17, "big")
    firmware_version = (0).to_bytes(8, "big")
    attested = len(attested_name).to_bytes(2, "big") + attested_name
    return (
        magic.to_bytes(4, "big")
        + type_.to_bytes(2, "big")
        + qualified_signer
        + extra
        + clock_info
        + firmware_version
        + attested
    )


def _build_auth_data_with_ec_credential(cred_pub: ec.EllipticCurvePublicKey) -> bytes:
    rp_id_hash = hashlib.sha256(b"test.gadnet.local").digest()
    flags = bytes([0x40 | 0x01])
    sign_count = (0).to_bytes(4, "big")
    aaguid = secrets.token_bytes(16)
    cred_id = secrets.token_bytes(32)
    cred_id_len = len(cred_id).to_bytes(2, "big")

    numbers = cred_pub.public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    cose_key = {
        1: 2,
        3: _COSE_ES256,
        -1: 1,
        -2: x,
        -3: y,
    }
    cose_bytes = cbor2.dumps(cose_key)

    return rp_id_hash + flags + sign_count + aaguid + cred_id_len + cred_id + cose_bytes


def _build_good_tpm_attestation():
    aik_priv = ec.generate_private_key(ec.SECP256R1())
    aik_cert_der = _build_aik_cert(aik_priv)

    cred_priv = ec.generate_private_key(ec.SECP256R1())
    cred_pub = cred_priv.public_key()
    auth_data = _build_auth_data_with_ec_credential(cred_pub)
    client_data_hash = hashlib.sha256(b"clientDataJSON test").digest()

    numbers = cred_pub.public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    pub_area = _build_pub_area_ec_p256(x, y)

    extra = hashlib.sha256(auth_data + client_data_hash).digest()
    attested_name = (
        _TPM_ALG_SHA256.to_bytes(2, "big") + hashlib.sha256(pub_area).digest()
    )
    cert_info = _build_cert_info(extra_data=extra, attested_name=attested_name)

    sig = aik_priv.sign(cert_info, ec.ECDSA(hashes.SHA256()))

    att_stmt = {
        "ver": "2.0",
        "alg": _COSE_ES256,
        "x5c": [aik_cert_der],
        "sig": sig,
        "certInfo": cert_info,
        "pubArea": pub_area,
    }
    return att_stmt, auth_data, client_data_hash


@pytest.mark.asyncio
async def test_tpm_attestation_accepts_good_signature() -> None:
    att_stmt, auth_data, client_data_hash = _build_good_tpm_attestation()
    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_tpm_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )
    assert result.is_valid is True


@pytest.mark.asyncio
async def test_tpm_attestation_rejects_bad_magic() -> None:
    att_stmt, auth_data, client_data_hash = _build_good_tpm_attestation()

    extra = hashlib.sha256(auth_data + client_data_hash).digest()
    attested_name = (
        _TPM_ALG_SHA256.to_bytes(2, "big")
        + hashlib.sha256(att_stmt["pubArea"]).digest()
    )
    bad_cert_info = _build_cert_info(
        extra_data=extra, attested_name=attested_name, magic=0xDEADBEEF
    )
    aik_priv = ec.generate_private_key(ec.SECP256R1())
    att_stmt["x5c"] = [_build_aik_cert(aik_priv)]
    att_stmt["certInfo"] = bad_cert_info
    att_stmt["sig"] = aik_priv.sign(bad_cert_info, ec.ECDSA(hashes.SHA256()))

    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_tpm_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )
    assert result.is_valid is False
    assert "magic" in result.error.lower()


def _build_rsa_aik_cert(aik_priv: rsa.RSAPrivateKey) -> bytes:
    aik_pub = aik_priv.public_key()
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TPM CA")])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(issuer)
        .public_key(aik_pub)
        .serial_number(0xC0FFEE)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([_AIK_EKU_OID]), critical=True)
    )
    cert = builder.sign(aik_priv, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def _build_rs1_tpm_attestation():
    aik_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    aik_cert_der = _build_rsa_aik_cert(aik_priv)

    cred_priv = ec.generate_private_key(ec.SECP256R1())
    cred_pub = cred_priv.public_key()
    auth_data = _build_auth_data_with_ec_credential(cred_pub)
    client_data_hash = hashlib.sha256(b"clientDataJSON test rs1").digest()

    numbers = cred_pub.public_numbers()
    x = numbers.x.to_bytes(32, "big")
    y = numbers.y.to_bytes(32, "big")
    pub_area = _build_pub_area_ec_p256(x, y)

    extra = hashlib.sha1(auth_data + client_data_hash).digest()
    attested_name = (
        _TPM_ALG_SHA256.to_bytes(2, "big") + hashlib.sha256(pub_area).digest()
    )
    cert_info = _build_cert_info(extra_data=extra, attested_name=attested_name)

    sig = aik_priv.sign(cert_info, padding.PKCS1v15(), hashes.SHA1())

    att_stmt = {
        "ver": "2.0",
        "alg": _COSE_RS1,
        "x5c": [aik_cert_der],
        "sig": sig,
        "certInfo": cert_info,
        "pubArea": pub_area,
    }
    return att_stmt, auth_data, client_data_hash, aik_priv


def test_rs1_excluded_from_credential_and_assertion_alg_whitelists() -> None:
    from api.auth.webauthn import manager as _mgr_mod

    src = pathlib.Path(_mgr_mod.__file__).read_text(encoding="utf-8")

    pkcp_start = src.index('"pubKeyCredParams"')
    pkcp_end = src.index("]", pkcp_start)
    pkcp_block = src[pkcp_start:pkcp_end]
    assert "-65535" not in pkcp_block
    assert "_COSE_RS1" not in pkcp_block

    from api.core.exceptions import WebAuthnError

    with pytest.raises(WebAuthnError, match="Unsupported signature algorithm"):
        _mgr_mod.WebAuthnManager()._assertion_signature_hash(
            _mgr_mod._COSE_RS1, "admin"
        )


def test_cose_alg_to_hashlib_maps_rs1_to_sha1() -> None:
    ctor = _cose_alg_to_hashlib(_COSE_RS1)
    assert ctor is hashlib.sha1


def test_verify_cose_signature_accepts_rs1_for_rsa_keys() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    payload = b"TPM certInfo bytes (synthetic)"
    sig = priv.sign(payload, padding.PKCS1v15(), hashes.SHA1())

    _verify_cose_signature(pub, sig, payload, _COSE_RS1)

    with pytest.raises(InvalidSignature):
        _verify_cose_signature(pub, sig, payload + b"X", _COSE_RS1)


@pytest.mark.asyncio
async def test_tpm_attestation_accepts_rs1_signature() -> None:
    att_stmt, auth_data, client_data_hash, _ = _build_rs1_tpm_attestation()
    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_tpm_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )
    assert result.is_valid is True, result.error


@pytest.mark.asyncio
async def test_tpm_attestation_rejects_tampered_rs1_signature() -> None:
    att_stmt, auth_data, client_data_hash, _ = _build_rs1_tpm_attestation()
    tampered = bytearray(att_stmt["sig"])
    tampered[-1] ^= 0x01
    att_stmt["sig"] = bytes(tampered)

    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_tpm_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )
    assert result.is_valid is False


@pytest.mark.asyncio
async def test_tpm_attestation_rejects_extradata_mismatch() -> None:
    att_stmt, auth_data, client_data_hash = _build_good_tpm_attestation()

    bad_extra = hashlib.sha256(b"unrelated").digest()
    attested_name = (
        _TPM_ALG_SHA256.to_bytes(2, "big")
        + hashlib.sha256(att_stmt["pubArea"]).digest()
    )
    bad_cert_info = _build_cert_info(extra_data=bad_extra, attested_name=attested_name)
    aik_priv = ec.generate_private_key(ec.SECP256R1())
    att_stmt["x5c"] = [_build_aik_cert(aik_priv)]
    att_stmt["certInfo"] = bad_cert_info
    att_stmt["sig"] = aik_priv.sign(bad_cert_info, ec.ECDSA(hashes.SHA256()))

    mgr = WebAuthnManager.__new__(WebAuthnManager)
    result = await mgr._verify_tpm_attestation_signature(
        att_stmt, auth_data, client_data_hash
    )
    assert result.is_valid is False
    assert "extradata" in result.error.lower()
