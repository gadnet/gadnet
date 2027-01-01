from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from api.certificates.device_identity import (
    ATTESTATION_LABEL,
    ATTESTATION_VERSION,
    DEVICE_SUBJECT_ORG_UNIT,
    DEVICE_SUBJECT_ORGANIZATION,
    GADNET_DEVICE_ATTESTATION_OID,
    _needs_reissue,
    attestation_message,
    build_attestation,
    load_attestation,
    read_hardware_serial,
    spki_digest,
)

def test_attestation_message_known_answer() -> None:
    message = attestation_message(
        fleet_id="gadnet-fleet-1",
        product="gadnet-router",
        hw_serial="10000000abcdef12",
        spki_sha256=bytes(range(32)),
        issued_at="2026-09-01T00:00:00+00:00",
    )
    assert message.startswith(b"gadnet-device-attestation/v1")
    assert len(message) == 148
    assert (
        hashlib.sha256(message).hexdigest()
        == "50ca94b8bf6ace6ec57c363bce3a4881caa8fbbde70ac67db132af3ef59c5c37"
    )


def test_wire_constants_are_what_the_server_expects() -> None:
    assert ATTESTATION_VERSION == 1
    assert ATTESTATION_LABEL == b"gadnet-device-attestation/v1"
    assert GADNET_DEVICE_ATTESTATION_OID.dotted_string == "1.3.6.1.4.1.57264.1.2"
    assert DEVICE_SUBJECT_ORGANIZATION == "GADNET"
    assert DEVICE_SUBJECT_ORG_UNIT == "GADNET Router"


def test_length_prefix_separates_fields() -> None:
    left = attestation_message(
        fleet_id="ab", product="c", hw_serial="x", spki_sha256=bytes(32), issued_at="t"
    )
    right = attestation_message(
        fleet_id="a", product="bc", hw_serial="x", spki_sha256=bytes(32), issued_at="t"
    )
    assert left != right


def test_spki_digest_is_over_the_der_subject_public_key_info() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    expected = hashlib.sha256(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).digest()
    assert spki_digest(key.public_key()) == expected
    other = ec.generate_private_key(ec.SECP256R1())
    assert spki_digest(other.public_key()) != expected


@pytest.fixture
def fleet_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def test_build_attestation_verifies_against_the_fleet_public_key(fleet_key) -> None:
    device_key = ec.generate_private_key(ec.SECP256R1())
    raw = build_attestation(
        fleet_key=fleet_key,
        device_public_key=device_key.public_key(),
        fleet_id="gadnet-fleet-1",
        product="gadnet-router",
        hw_serial="10000000abcdef12",
        issued_at="2026-09-01T00:00:00+00:00",
    )
    document = json.loads(raw)
    assert document["v"] == ATTESTATION_VERSION
    assert document["fleet"] == "gadnet-fleet-1"

    message = attestation_message(
        fleet_id=document["fleet"],
        product=document["product"],
        hw_serial=document["serial"],
        spki_sha256=spki_digest(device_key.public_key()),
        issued_at=document["issued"],
    )
    signature = base64.urlsafe_b64decode(
        document["sig"] + "=" * (-len(document["sig"]) % 4)
    )
    fleet_key.public_key().verify(signature, message)


def test_attestation_does_not_verify_for_a_different_device_key(fleet_key) -> None:
    device_key = ec.generate_private_key(ec.SECP256R1())
    impostor = ec.generate_private_key(ec.SECP256R1())
    document = json.loads(
        build_attestation(
            fleet_key=fleet_key,
            device_public_key=device_key.public_key(),
            fleet_id="gadnet-fleet-1",
            product="gadnet-router",
            hw_serial="10000000abcdef12",
            issued_at="2026-09-01T00:00:00+00:00",
        )
    )
    message = attestation_message(
        fleet_id=document["fleet"],
        product=document["product"],
        hw_serial=document["serial"],
        spki_sha256=spki_digest(impostor.public_key()),
        issued_at=document["issued"],
    )
    signature = base64.urlsafe_b64decode(
        document["sig"] + "=" * (-len(document["sig"]) % 4)
    )
    from cryptography.exceptions import InvalidSignature

    with pytest.raises(InvalidSignature):
        fleet_key.public_key().verify(signature, message)


def test_json_container_is_not_the_signed_material(fleet_key) -> None:
    device_key = ec.generate_private_key(ec.SECP256R1())
    raw = build_attestation(
        fleet_key=fleet_key,
        device_public_key=device_key.public_key(),
        fleet_id="gadnet-fleet-1",
        product="gadnet-router",
        hw_serial="10000000abcdef12",
        issued_at="2026-09-01T00:00:00+00:00",
    )
    document = json.loads(raw)
    reordered = json.dumps(dict(reversed(list(document.items())))).encode()
    assert json.loads(reordered)["sig"] == document["sig"]


def _leaf_with_attestation(
    fleet_key, device_key, valid_days: int = 1
) -> x509.Certificate:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device-local-ca")])
    attestation = build_attestation(
        fleet_key=fleet_key,
        device_public_key=device_key.public_key(),
        fleet_id="gadnet-fleet-1",
        product="gadnet-router",
        hw_serial="10000000abcdef12",
        issued_at="2026-09-01T00:00:00+00:00",
    )
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(
                        NameOID.ORGANIZATION_NAME, DEVICE_SUBJECT_ORGANIZATION
                    ),
                    x509.NameAttribute(
                        NameOID.ORGANIZATIONAL_UNIT_NAME, DEVICE_SUBJECT_ORG_UNIT
                    ),
                    x509.NameAttribute(NameOID.COMMON_NAME, "gadnet-router-test"),
                ]
            )
        )
        .issuer_name(ca_name)
        .public_key(device_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(
            x509.UnrecognizedExtension(GADNET_DEVICE_ATTESTATION_OID, attestation),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )


def test_attestation_survives_the_x509_round_trip(fleet_key) -> None:
    device_key = ec.generate_private_key(ec.SECP256R1())
    certificate = _leaf_with_attestation(fleet_key, device_key)
    reparsed = x509.load_pem_x509_certificate(
        certificate.public_bytes(serialization.Encoding.PEM)
    )
    document = load_attestation(reparsed)
    assert document is not None
    assert document["fleet"] == "gadnet-fleet-1"
    assert document["serial"] == "10000000abcdef12"


def test_load_attestation_returns_none_without_the_extension() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "plain")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    assert load_attestation(certificate) is None


def test_hardware_serial_never_raises() -> None:
    value = read_hardware_serial()
    assert isinstance(value, str)
    assert value


def test_hardware_serial_strips_the_device_tree_nul(tmp_path, monkeypatch) -> None:
    node = tmp_path / "serial-number"
    node.write_bytes(b"10000000abcdef12\x00")

    real_read_bytes = type(node).read_bytes

    def fake_read_bytes(self):  # noqa: ANN001, ANN202
        if str(self).endswith("serial-number"):
            return real_read_bytes(node)
        raise OSError("absent")

    monkeypatch.setattr(
        "api.certificates.device_identity.Path.read_bytes", fake_read_bytes
    )
    assert read_hardware_serial() == "10000000abcdef12"


def _write_pair(tmp_path, fleet_key, device_key=None):
    device_key = device_key or ec.generate_private_key(ec.SECP256R1())
    certificate = _leaf_with_attestation(fleet_key, device_key, valid_days=1825)
    cert_path = tmp_path / "device-identity.pem"
    key_path = tmp_path / "device-identity.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        device_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_a_healthy_pair_is_not_reissued(tmp_path, fleet_key) -> None:
    cert_path, key_path = _write_pair(tmp_path, fleet_key)
    assert _needs_reissue(cert_path, key_path) is False


def test_a_missing_private_key_forces_reissue(tmp_path, fleet_key) -> None:
    cert_path, key_path = _write_pair(tmp_path, fleet_key)
    key_path.unlink()
    assert _needs_reissue(cert_path, key_path) is True


def test_an_unparseable_private_key_forces_reissue(tmp_path, fleet_key) -> None:
    cert_path, key_path = _write_pair(tmp_path, fleet_key)
    key_path.write_bytes(b"-----BEGIN PRIVATE KEY-----\ntruncated\n")
    assert _needs_reissue(cert_path, key_path) is True


def test_an_empty_private_key_forces_reissue(tmp_path, fleet_key) -> None:
    cert_path, key_path = _write_pair(tmp_path, fleet_key)
    key_path.write_bytes(b"")
    assert _needs_reissue(cert_path, key_path) is True


def test_a_key_from_another_issuance_forces_reissue(tmp_path, fleet_key) -> None:
    cert_path, key_path = _write_pair(tmp_path, fleet_key)
    stranger = ec.generate_private_key(ec.SECP256R1())
    key_path.write_bytes(
        stranger.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    assert _needs_reissue(cert_path, key_path) is True


def test_a_missing_certificate_still_forces_reissue(tmp_path, fleet_key) -> None:
    cert_path, key_path = _write_pair(tmp_path, fleet_key)
    cert_path.unlink()
    assert _needs_reissue(cert_path, key_path) is True


def test_a_certificate_without_an_attestation_forces_reissue(tmp_path) -> None:
    device_key = ec.generate_private_key(ec.SECP256R1())
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "plain-leaf")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(device_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .sign(ca_key, hashes.SHA256())
    )
    cert_path = tmp_path / "device-identity.pem"
    key_path = tmp_path / "device-identity.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        device_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    assert _needs_reissue(cert_path, key_path) is True
