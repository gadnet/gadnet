from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from api.auth.webauthn.manager import WebAuthnManager
from api.core.config import get_config


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _issue(
    subject_cn,
    issuer_cert,
    issuer_key,
    *,
    ca: bool,
    key=None,
    aaguid: bytes | None = None,
):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(issuer_cert.subject if issuer_cert else _name(subject_cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if aaguid is not None:
        oid = x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4")
        builder = builder.add_extension(
            x509.UnrecognizedExtension(oid, b"\x04\x10" + aaguid), critical=False
        )
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return cert, key


@pytest.fixture
def chain():
    root, root_key = _issue("Vendor Root", None, None, ca=True)
    inter, inter_key = _issue("Vendor Intermediate", root, root_key, ca=True)
    leaf, _ = _issue("Authenticator Attestation", inter, inter_key, ca=False)
    return root, inter, leaf


def _der(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _roots_dir(tmp_path: Path, *certs) -> str:
    for i, cert in enumerate(certs):
        (tmp_path / f"root{i}.pem").write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
        )
    return str(tmp_path)


@pytest.fixture
def strict(monkeypatch):
    monkeypatch.setattr(
        get_config().security, "WEBAUTHN_STRICT_CERTIFICATE_VALIDATION", True
    )


async def test_consistent_chain_without_anchor_is_accepted(
    monkeypatch, strict, chain, caplog
):
    _root, inter, leaf = chain
    monkeypatch.setattr(get_config().security, "WEBAUTHN_ATTESTATION_ROOTS_DIR", "")
    result = await WebAuthnManager()._validate_certificate_chain(
        {"x5c": [_der(leaf), _der(inter)]}, "packed"
    )
    assert result.is_valid, result.error
    assert "no trust anchor" in caplog.text.lower()


async def test_inconsistent_chain_is_rejected_even_without_anchor(
    monkeypatch, strict, chain
):
    _root, _inter, leaf = chain
    stranger, _ = _issue("Unrelated CA", None, None, ca=True)
    monkeypatch.setattr(get_config().security, "WEBAUTHN_ATTESTATION_ROOTS_DIR", "")
    result = await WebAuthnManager()._validate_certificate_chain(
        {"x5c": [_der(leaf), _der(stranger)]}, "packed"
    )
    assert not result.is_valid


async def test_chain_anchored_at_configured_root_is_accepted(
    monkeypatch, strict, chain, tmp_path
):
    root, inter, leaf = chain
    monkeypatch.setattr(
        get_config().security,
        "WEBAUTHN_ATTESTATION_ROOTS_DIR",
        _roots_dir(tmp_path, root),
    )
    result = await WebAuthnManager()._validate_certificate_chain(
        {"x5c": [_der(leaf), _der(inter)]}, "packed"
    )
    assert result.is_valid, result.error


async def test_chain_not_reaching_configured_root_is_rejected(
    monkeypatch, strict, chain, tmp_path
):
    _root, inter, leaf = chain
    other_root, _ = _issue("Other Vendor Root", None, None, ca=True)
    monkeypatch.setattr(
        get_config().security,
        "WEBAUTHN_ATTESTATION_ROOTS_DIR",
        _roots_dir(tmp_path, other_root),
    )
    result = await WebAuthnManager()._validate_certificate_chain(
        {"x5c": [_der(leaf), _der(inter)]}, "packed"
    )
    assert not result.is_valid


@pytest.mark.parametrize("fmt", ["packed", "tpm"])
async def test_pinned_model_requires_trusted_certificate_for_aaguid(
    monkeypatch, tmp_path, fmt
):
    security = get_config().security
    monkeypatch.setattr(security, "WEBAUTHN_STRICT_CERTIFICATE_VALIDATION", False)
    monkeypatch.setattr(security, "WEBAUTHN_ATTESTATION_ROOTS_DIR", "")
    root, key = _issue("Vendor", None, None, ca=True)
    leaf, _ = _issue("Authenticator", root, key, ca=False, aaguid=b"m" * 16)
    manager = WebAuthnManager()
    statement = {"x5c": [_der(leaf)]}

    missing_chain = await manager._validate_certificate_chain(
        {}, fmt, expected_aaguid=b"m" * 16
    )
    assert not missing_chain.is_valid
    untrusted = await manager._validate_certificate_chain(
        statement, fmt, expected_aaguid=b"m" * 16
    )
    assert not untrusted.is_valid
    monkeypatch.setattr(
        security, "WEBAUTHN_ATTESTATION_ROOTS_DIR", _roots_dir(tmp_path, root)
    )
    mismatch = await manager._validate_certificate_chain(
        statement, fmt, expected_aaguid=b"n" * 16
    )
    assert not mismatch.is_valid
    trusted = await manager._validate_certificate_chain(
        statement, fmt, expected_aaguid=b"m" * 16
    )
    assert trusted.is_valid, trusted.error
