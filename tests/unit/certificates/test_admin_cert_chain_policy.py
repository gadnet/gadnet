from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

_NOW = datetime.now(UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca(cn: str, issuer: x509.Name, key, issuer_key, path_len) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=1))
        .not_valid_after(_NOW + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=path_len), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )


def _leaf(
    intermediate: x509.Certificate,
    intermediate_key,
    *,
    eku: list | None,
    eku_critical: bool,
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("admin"))
        .issuer_name(intermediate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=1))
        .not_valid_after(_NOW + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=False,
                crl_sign=False,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                intermediate_key.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier("urn:gadnet:user:u1")]
            ),
            critical=False,
        )
    )
    if eku is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(eku), critical=eku_critical
        )
    return builder.sign(intermediate_key, hashes.SHA256())


@pytest.fixture
def chain():
    root_key = ec.generate_private_key(ec.SECP384R1())
    intermediate_key = ec.generate_private_key(ec.SECP384R1())
    root = _ca("GADNET Test Root", _name("GADNET Test Root"), root_key, root_key, 1)
    intermediate = _ca(
        "GADNET Test Intermediate", root.subject, intermediate_key, root_key, 0
    )
    return root, intermediate, intermediate_key


@pytest.fixture
def verifier():
    from api.certificates.manager import CertificateManager

    manager = CertificateManager.__new__(CertificateManager)
    return manager._verify_chain_with_policybuilder


def test_critical_eku_leaf_validates(chain, verifier) -> None:
    root, intermediate, key = chain
    leaf = _leaf(
        intermediate, key, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], eku_critical=True
    )
    assert verifier(leaf, root, intermediate, "admin") is True


def test_non_critical_eku_leaf_validates(chain, verifier) -> None:
    root, intermediate, key = chain
    leaf = _leaf(
        intermediate, key, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], eku_critical=False
    )
    assert verifier(leaf, root, intermediate, "admin") is True


def test_leaf_without_client_auth_is_rejected(chain, verifier) -> None:
    root, intermediate, key = chain
    leaf = _leaf(
        intermediate, key, eku=[ExtendedKeyUsageOID.SERVER_AUTH], eku_critical=False
    )
    assert verifier(leaf, root, intermediate, "admin") is False


def test_leaf_without_any_eku_is_rejected(chain, verifier) -> None:
    root, intermediate, key = chain
    leaf = _leaf(intermediate, key, eku=None, eku_critical=False)
    assert verifier(leaf, root, intermediate, "admin") is False


def test_leaf_signed_by_a_foreign_intermediate_is_rejected(chain, verifier) -> None:
    root, intermediate, _ = chain
    foreign_key = ec.generate_private_key(ec.SECP384R1())
    foreign = _ca("Foreign", _name("Foreign Root"), foreign_key, foreign_key, 0)
    leaf = _leaf(
        foreign, foreign_key, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], eku_critical=True
    )
    assert verifier(leaf, root, intermediate, "admin") is False


def _write_chain(tmp_path: Path, chain) -> None:
    root, intermediate, intermediate_key = chain
    (tmp_path / "root_ca.crt").write_bytes(
        root.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.crt").write_bytes(
        intermediate.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.key").write_bytes(
        intermediate_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


@pytest.mark.asyncio
async def test_signer_output_passes_the_admin_verifier(tmp_path, chain, verifier):
    from api.certificates.internal_ca import InternalCAManager
    from api.registration.certificate._helpers import sign_client_certificate

    root, intermediate, _ = chain
    _write_chain(tmp_path, chain)
    ca_manager = InternalCAManager()
    ca_manager.ca_dir = tmp_path
    ca_manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
    ca_manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
    ca_manager.root_ca_cert = tmp_path / "root_ca.crt"
    ca_manager.cert_db = tmp_path / "certificates.json"
    ca_manager._load_private_key_with_migration = (  # type: ignore[method-assign]
        lambda path: serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None
        )
    )
    ca_manager._record_issued_certificate = (  # type: ignore[method-assign]
        lambda serial, info: None
    )

    result = await sign_client_certificate(
        ca_manager=ca_manager,
        public_key=ec.generate_private_key(ec.SECP256R1()).public_key(),
        username="admin",
        user_uuid="11111111-1111-1111-1111-111111111111",
        device_uuid="22222222-2222-2222-2222-222222222222",
    )
    assert result["success"], result
    leaf = x509.load_pem_x509_certificate(result["certificate_pem"].encode())

    assert verifier(leaf, root, intermediate, "admin") is True


@pytest.mark.asyncio
async def test_verified_intermediate_is_used_for_revocation(tmp_path, chain):
    from api.certificates.manager import CertificateManager

    _write_chain(tmp_path, chain)
    _, intermediate, key = chain
    leaf = _leaf(
        intermediate, key, eku=[ExtendedKeyUsageOID.CLIENT_AUTH], eku_critical=True
    )
    manager = CertificateManager.__new__(CertificateManager)
    manager.ca_cert_path = str(tmp_path / "root_ca.crt")
    manager.intermediate_ca_cert_path = str(tmp_path / "intermediate_ca.crt")
    check = AsyncMock(return_value=True)
    manager._revocation_checker = SimpleNamespace(check_certificate_revocation=check)

    assert await manager.verify_certificate(
        leaf.public_bytes(serialization.Encoding.PEM).decode(), "admin"
    )
    check.assert_awaited_once_with(leaf, issuer=intermediate)
