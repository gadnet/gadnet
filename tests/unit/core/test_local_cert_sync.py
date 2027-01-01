from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import AttributeOID, NameOID

from api.certificates.local_issuer import LocalCertIssuer, LocalCertNotFoundError
from api.network.dns_filter.local_records_models import LocalDnsRecord


@pytest.mark.asyncio
async def test_download_is_read_only_and_bound_to_the_enrolled_identity(tmp_path):
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nas.lan")])
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test issuer")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_name)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=5))
        .public_key(key.public_key())
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("nas.lan"), x509.IPAddress(IPv4Address("192.168.1.9"))]
            ),
            critical=False,
        )
        .serial_number(7)
        .sign(ca_key, hashes.SHA256())
    )
    record = LocalDnsRecord(
        domain="nas.lan",
        cert_serial=7,
        cert_expiry=leaf.not_valid_after_utc,
        cert_pem=leaf.public_bytes(serialization.Encoding.PEM).decode(),
        ip="192.168.1.9",
        created_by="admin",
    )
    dns = AsyncMock()
    dns.get_by_domain.return_value = record
    ca = AsyncMock()
    ca.intermediate_ca_cert = tmp_path / "issuer.crt"
    ca.intermediate_ca_cert.write_bytes(
        ca_cert.public_bytes(serialization.Encoding.PEM)
    )
    ca.get_certificate_by_serial.return_value = {
        "status": "active",
        "common_name": "nas.lan",
        "certificate_type": "local_server",
    }
    issuer = LocalCertIssuer(dns, ca)

    def proof(signing_key, timestamp, names=None):
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(name)
            .add_attribute(AttributeOID.CHALLENGE_PASSWORD, str(timestamp).encode())
        )
        if names:
            csr = csr.add_extension(x509.SubjectAlternativeName(names), critical=False)
        return (
            csr.sign(signing_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM)
            .decode()
        )

    current = int(now.timestamp())
    for signed in (
        proof(key, current - 601),
        proof(ec.generate_private_key(ec.SECP256R1()), current),
        proof(key, current, [x509.DNSName("other.lan")]),
    ):
        with pytest.raises(LocalCertNotFoundError):
            await issuer.sync_server_certificate(record.domain, signed)
    response = await issuer.sync_server_certificate(record.domain, proof(key, current))
    assert response == {
        "certificate": record.cert_pem
        + ca_cert.public_bytes(serialization.Encoding.PEM).decode(),
        "dns_names": ["nas.lan"],
        "ip_addresses": ["192.168.1.9"],
    }
    assert (
        await issuer.sync_server_certificate(record.domain, proof(key, current))
        == response
    )
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "other.lan")])
    foreign_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(other_name)
        .add_attribute(AttributeOID.CHALLENGE_PASSWORD, str(current).encode())
        .sign(key, hashes.SHA256())
    )
    with pytest.raises(LocalCertNotFoundError):
        await issuer.sync_server_certificate(
            "other.lan", foreign_csr.public_bytes(serialization.Encoding.PEM).decode()
        )
    ca.get_certificate_by_serial.return_value["status"] = "revoked"
    with pytest.raises(LocalCertNotFoundError):
        await issuer.sync_server_certificate(record.domain, proof(key, current))
    ca.sign_csr.assert_not_awaited()
    dns.update_record.assert_not_awaited()
