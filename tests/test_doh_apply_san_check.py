from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from api.network.dns_filter.dns_protocol_manager import (
    _verify_cert_san_covers_bridges,
)


def _make_cert(tmp_path: Path, san_ips: list[str]) -> Path:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "dns.gadnet.test")]
    )
    san = x509.SubjectAlternativeName(
        [x509.IPAddress(IPv4Address(ip)) for ip in san_ips]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(UTC) - timedelta(hours=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "doh.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path


def test_san_parity_pass_when_cert_covers_all_bridges(tmp_path):
    cert = _make_cert(tmp_path, ["192.168.1.1", "192.168.10.1"])
    ok, missing = _verify_cert_san_covers_bridges(cert, {"192.168.1.1", "192.168.10.1"})
    assert ok is True
    assert missing == set()


def test_san_parity_fails_on_missing_ip(tmp_path):
    cert = _make_cert(tmp_path, ["192.168.1.1"])
    ok, missing = _verify_cert_san_covers_bridges(cert, {"192.168.1.1", "192.168.10.1"})
    assert ok is False
    assert missing == {"192.168.10.1"}


def test_san_parity_fails_on_missing_cert(tmp_path):
    nonexistent = tmp_path / "missing.pem"
    ok, missing = _verify_cert_san_covers_bridges(nonexistent, {"192.168.1.1"})
    assert ok is False
    assert missing == {"192.168.1.1"}


def test_san_parity_empty_bridge_set_passes(tmp_path):
    cert = _make_cert(tmp_path, ["192.168.1.1"])
    ok, missing = _verify_cert_san_covers_bridges(cert, set())
    assert ok is True
    assert missing == set()


def test_san_parity_fails_when_cert_has_no_san(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "dns.gadnet.test")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.now(UTC) - timedelta(hours=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "doh-nosan.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ok, missing = _verify_cert_san_covers_bridges(cert_path, {"192.168.1.1"})
    assert ok is False
    assert missing == {"192.168.1.1"}
