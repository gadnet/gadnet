from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca_cert(subject, issuer, public_key, signing_key, days=365):
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(signing_key, hashes.SHA256())
    )


def make_self_signed(cn: str, days: int = 30) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return cert.public_bytes(serialization.Encoding.PEM).decode(), key_pem


def make_csr(cn: str, sans: list[str] | None = None) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(_name(cn))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def build_real_ca(tmp_path: Path, root_days: int = 3650, int_days: int = 1825):
    from api.certificates.internal_ca import InternalCAManager

    tmp_path.mkdir(parents=True, exist_ok=True)
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _ca_cert(
        _name("Cov Test Root CA"),
        _name("Cov Test Root CA"),
        root_key.public_key(),
        root_key,
        days=root_days,
    )
    int_key = ec.generate_private_key(ec.SECP256R1())
    inter = _ca_cert(
        _name("Cov Test Intermediate CA"),
        root.subject,
        int_key.public_key(),
        root_key,
        days=int_days,
    )

    manager = InternalCAManager()
    manager.ca_dir = tmp_path
    manager.root_ca_cert = tmp_path / "root_ca.crt"
    manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
    manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
    manager.cert_db = tmp_path / "issued_certs.json"
    manager.root_ca_cert.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    manager.intermediate_ca_cert.write_bytes(
        inter.public_bytes(serialization.Encoding.PEM)
    )
    manager.intermediate_ca_key.write_bytes(
        int_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    serials = itertools.count(5001)
    manager.issued: dict[int, dict] = {}
    manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
    manager._get_next_serial_number = AsyncMock(side_effect=lambda: next(serials))
    manager._record_issued_certificate = lambda serial, info: manager.issued.update(
        {serial: info}
    )
    manager._load_private_key_with_migration = (
        lambda path: serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None
        )
    )
    manager._get_cdp_extension = lambda _name: x509.CRLDistributionPoints(
        [
            x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier("http://pki.test/int.crl")],
                relative_name=None,
                reasons=None,
                crl_issuer=None,
            )
        ]
    )
    manager._get_aia_extension = (
        lambda _name, include_ocsp=False: x509.AuthorityInformationAccess(
            [
                x509.AccessDescription(
                    x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                    x509.UniformResourceIdentifier("http://pki.test/int.crt"),
                )
            ]
        )
    )
    return manager
