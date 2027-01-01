from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID, NameOID


def _write_ca(tmp_path: Path) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "GADNET Test Intermediate")]
    )
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "intermediate_ca.crt").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    (tmp_path / "intermediate_ca.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (tmp_path / "root_ca.crt").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
    )
    return cert


@pytest.fixture
def ca_manager(tmp_path: Path):
    from api.certificates.internal_ca import InternalCAManager

    _write_ca(tmp_path)
    manager = InternalCAManager()
    manager.ca_dir = tmp_path
    manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
    manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
    manager.root_ca_cert = tmp_path / "root_ca.crt"
    manager.cert_db = tmp_path / "certificates.json"
    manager._load_private_key_with_migration = (  # type: ignore[method-assign]
        lambda path: serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None
        )
    )
    manager.recorded: dict[int, dict] = {}  # type: ignore[attr-defined]
    manager._record_issued_certificate = (  # type: ignore[method-assign]
        lambda serial, info: manager.recorded.__setitem__(serial, info)  # type: ignore[attr-defined]
    )
    return manager


async def _sign(ca_manager, **kwargs):
    from api.registration.certificate._helpers import sign_client_certificate

    public_key = (
        kwargs.pop("public_key", None)
        or rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    )
    result = await sign_client_certificate(
        ca_manager=ca_manager,
        public_key=public_key,
        username=kwargs.pop("username", "admin"),
        user_uuid=kwargs.pop("user_uuid", "11111111-1111-1111-1111-111111111111"),
        device_uuid=kwargs.pop("device_uuid", "22222222-2222-2222-2222-222222222222"),
        **kwargs,
    )
    assert result["success"], result
    return result, x509.load_pem_x509_certificate(result["certificate_pem"].encode())


@pytest.mark.asyncio
async def test_validity_window_is_backdated_and_floored(ca_manager) -> None:
    from api.core.clock_floor import cert_skew_allowance, clock_floor

    before = datetime.now(UTC)
    result, cert = await _sign(ca_manager, validity_days=365)

    assert cert.not_valid_before_utc <= before - cert_skew_allowance() + timedelta(
        seconds=5
    )
    floor = max(before, clock_floor())
    assert cert.not_valid_after_utc >= floor + timedelta(days=365) - timedelta(
        seconds=5
    )
    assert (
        datetime.fromisoformat(result["expires_at"]).replace(microsecond=0)
        == cert.not_valid_after_utc
    )


@pytest.mark.asyncio
async def test_subject_dn_base_comes_from_system_conf(ca_manager) -> None:
    from api.core import config as config_mod

    with patch.dict(
        config_mod.SYSTEM_CONFIG,
        {
            "CERT_SUBJECT_COUNTRY": "DE",
            "CERT_SUBJECT_STATE": "Bayern",
            "CERT_SUBJECT_LOCALITY": "Test",
            "CERT_SUBJECT_ORGANIZATION": "Example Org",
        },
    ):
        _, cert = await _sign(ca_manager, username="alice")

    dn = {attr.oid: attr.value for attr in cert.subject}
    assert dn[NameOID.COUNTRY_NAME] == "DE"
    assert dn[NameOID.STATE_OR_PROVINCE_NAME] == "Bayern"
    assert dn[NameOID.LOCALITY_NAME] == "Test"
    assert dn[NameOID.ORGANIZATION_NAME] == "Example Org"
    assert dn[NameOID.ORGANIZATIONAL_UNIT_NAME] == "Administrators"
    assert dn[NameOID.COMMON_NAME] == "alice"


@pytest.mark.asyncio
async def test_leaf_extensions(ca_manager) -> None:
    from api.certificates.internal_ca import GADNET_CERT_POLICY_OID

    _, cert = await _sign(ca_manager)
    ext = cert.extensions

    bc = ext.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert bc.critical and bc.value.ca is False

    ku = ext.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert ku.critical and ku.value.digital_signature and ku.value.key_encipherment
    assert not ku.value.key_cert_sign

    eku = ext.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE)
    assert not eku.critical and list(eku.value) == [ExtendedKeyUsageOID.CLIENT_AUTH]

    policies = ext.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES)
    assert not policies.critical
    assert [p.policy_identifier for p in policies.value] == [GADNET_CERT_POLICY_OID]

    for oid in (
        ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
        ExtensionOID.CRL_DISTRIBUTION_POINTS,
        ExtensionOID.AUTHORITY_INFORMATION_ACCESS,
    ):
        ext.get_extension_for_oid(oid)

    san = ext.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    assert "urn:gadnet:user:11111111-1111-1111-1111-111111111111" in uris
    assert "urn:gadnet:device:22222222-2222-2222-2222-222222222222" in uris


@pytest.mark.asyncio
async def test_ec_key_gets_key_agreement_not_encipherment(ca_manager) -> None:
    ec_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    _, cert = await _sign(ca_manager, public_key=ec_key)
    ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    assert ku.key_agreement and not ku.key_encipherment


@pytest.mark.asyncio
async def test_default_validity_reads_system_conf(ca_manager) -> None:
    from api.core import config as config_mod

    with patch.object(
        config_mod.get_config().security, "ADMIN_CLIENT_CERT_VALIDITY_DAYS", 90
    ):
        _, cert = await _sign(ca_manager)
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert timedelta(days=90) <= lifetime <= timedelta(days=92)


def test_validity_is_clamped() -> None:
    from api.registration.certificate._helpers.certificate_signer import (
        MAX_ADMIN_CLIENT_CERT_VALIDITY_DAYS,
        MIN_ADMIN_CLIENT_CERT_VALIDITY_DAYS,
        resolve_admin_client_cert_validity_days,
    )

    assert (
        resolve_admin_client_cert_validity_days(1)
        == MIN_ADMIN_CLIENT_CERT_VALIDITY_DAYS
    )
    assert (
        resolve_admin_client_cert_validity_days(10_000)
        == MAX_ADMIN_CLIENT_CERT_VALIDITY_DAYS
    )
    assert resolve_admin_client_cert_validity_days(365) == 365


@pytest.mark.asyncio
async def test_ledger_row_and_chain(ca_manager) -> None:
    result, cert = await _sign(ca_manager)
    row = ca_manager.recorded[cert.serial_number]
    assert row["certificate_type"] == "client" and row["issuer"] == "intermediate"
    assert (
        datetime.fromisoformat(row["issued_date"]).replace(microsecond=0)
        == cert.not_valid_before_utc
    )
    assert result["ca_chain_pem"].count("-----BEGIN CERTIFICATE-----") == 2
