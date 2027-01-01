from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from api.certificates.revocation import RevocationChecker

MANAGER = "api.certificates.manager"
_NOW = datetime.now(UTC)


def _leaf_cert(serial: int = 12345) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(_NOW - timedelta(minutes=1))
        .not_valid_after(_NOW + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


def _fake_db() -> MagicMock:
    db = MagicMock()
    db.get = AsyncMock(return_value=None)
    db.set = AsyncMock(return_value=True)
    return db


def _checker(lookup, **kwargs) -> RevocationChecker:
    return RevocationChecker(
        revocation_list_file=None, issuer_status_lookup=lookup, **kwargs
    )


@pytest.mark.asyncio
async def test_issuer_in_good_standing_is_accepted_without_remote_sources():
    lookup = AsyncMock(return_value=True)
    assert await _checker(lookup).check_certificate_revocation(_leaf_cert())
    lookup.assert_awaited_once_with("12345")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [False, None])
async def test_issue_status_is_rechecked_after_positive_result(status):
    cert = _leaf_cert()
    checker = _checker(AsyncMock(side_effect=[True, status]))
    assert await checker.check_certificate_revocation(cert) is True
    assert await checker.check_certificate_revocation(cert) is False


@pytest.mark.asyncio
async def test_no_lookup_configured_is_the_old_fail_secure_path():
    assert await _checker(None).check_certificate_revocation(_leaf_cert()) is False


@pytest.mark.asyncio
async def test_allow_no_revocation_source_is_unchanged():
    checker = _checker(AsyncMock(return_value=None), allow_no_revocation_source=True)
    assert await checker.check_certificate_revocation(_leaf_cert()) is True


@pytest.mark.asyncio
async def test_lookup_failure_is_not_a_pass():
    checker = _checker(AsyncMock(side_effect=RuntimeError("ledger unreadable")))
    assert await checker.check_certificate_revocation(_leaf_cert()) is False


@pytest.mark.asyncio
async def test_local_list_still_rejects_before_the_issuer_is_asked(tmp_path):
    listing = tmp_path / "revoked.txt"
    listing.write_text("12345\n")
    lookup = AsyncMock(return_value=True)
    checker = RevocationChecker(
        revocation_list_file=str(listing), issuer_status_lookup=lookup
    )
    assert await checker.check_certificate_revocation(_leaf_cert()) is False
    lookup.assert_not_awaited()


def _manager_shell():
    from api.certificates.manager import CertificateManager

    return CertificateManager.__new__(CertificateManager)


async def _status(*, marker, row):
    db = _fake_db()
    db.get = AsyncMock(return_value=marker)
    ca = MagicMock()
    ca.get_certificate_by_serial = AsyncMock(return_value=row)
    with (
        patch(f"{MANAGER}.db", db),
        patch(f"{MANAGER}.get_internal_ca_manager", return_value=ca),
    ):
        return await _manager_shell()._issuer_revocation_status("12345"), ca


@pytest.mark.asyncio
async def test_deny_marker_answers_revoked_before_the_ledger_is_read():
    result, ca = await _status(marker={"serial": "12345"}, row={"status": "valid"})
    assert result is False
    ca.get_certificate_by_serial.assert_not_awaited()


@pytest.mark.asyncio
async def test_ledger_row_in_good_standing_answers_true():
    result, ca = await _status(marker=None, row={"status": "valid"})
    assert result is True
    ca.get_certificate_by_serial.assert_awaited_once_with(12345)


@pytest.mark.asyncio
async def test_ledger_row_revoked_answers_false():
    result, _ = await _status(marker=None, row={"status": "revoked"})
    assert result is False


@pytest.mark.asyncio
async def test_serial_this_ca_never_issued_answers_none():
    result, _ = await _status(marker=None, row=None)
    assert result is None


@pytest.mark.asyncio
async def test_marker_lookup_error_falls_through_to_the_ledger():
    db = _fake_db()
    db.get = AsyncMock(side_effect=ConnectionError("redis down"))
    ca = MagicMock()
    ca.get_certificate_by_serial = AsyncMock(return_value={"status": "valid"})
    with (
        patch(f"{MANAGER}.db", db),
        patch(f"{MANAGER}.get_internal_ca_manager", return_value=ca),
    ):
        assert await _manager_shell()._issuer_revocation_status("12345") is True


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


@pytest.fixture
def pki(tmp_path: Path):
    from api.certificates.internal_ca import InternalCAManager
    from api.certificates.manager import CertificateManager

    root_key = ec.generate_private_key(ec.SECP384R1())
    intermediate_key = ec.generate_private_key(ec.SECP384R1())
    root = _ca("GADNET Test Root", _name("GADNET Test Root"), root_key, root_key, 1)
    intermediate = _ca(
        "GADNET Test Intermediate", root.subject, intermediate_key, root_key, 0
    )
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

    manager = CertificateManager.__new__(CertificateManager)
    manager.ca_cert_path = str(tmp_path / "root_ca.crt")
    manager.intermediate_ca_cert_path = str(tmp_path / "intermediate_ca.crt")
    manager._ca_cert_cache = {}
    manager.crl_url = None
    manager.ocsp_url = None
    manager.revocation_list_file = None
    manager._revocation_checker = RevocationChecker(
        revocation_list_file=None,
        issuer_status_lookup=manager._issuer_revocation_status,
    )
    return ca_manager, manager


async def _issue(ca_manager) -> tuple[str, int]:
    from api.registration.certificate._helpers import sign_client_certificate

    result = await sign_client_certificate(
        ca_manager=ca_manager,
        public_key=ec.generate_private_key(ec.SECP256R1()).public_key(),
        username="admin",
        user_uuid="11111111-1111-1111-1111-111111111111",
        device_uuid="22222222-2222-2222-2222-222222222222",
    )
    assert result["success"], result
    pem = result["certificate_pem"]
    return pem, x509.load_pem_x509_certificate(pem.encode()).serial_number


def _write_ledger(ca_manager, serial: int, status: str) -> None:
    ca_manager.cert_db.write_text(
        json.dumps({"certificates": {str(serial): {"status": status}}})
    )


@pytest.mark.asyncio
async def test_signer_output_passes_verify_certificate_without_remote_sources(pki):
    ca_manager, manager = pki
    pem, serial = await _issue(ca_manager)
    _write_ledger(ca_manager, serial, "valid")
    with (
        patch(f"{MANAGER}.db", _fake_db()),
        patch(f"{MANAGER}.get_internal_ca_manager", return_value=ca_manager),
    ):
        assert await manager.verify_certificate(pem, "admin") is True


@pytest.mark.asyncio
async def test_a_revoked_ledger_row_is_still_refused(pki):
    ca_manager, manager = pki
    pem, serial = await _issue(ca_manager)
    _write_ledger(ca_manager, serial, "revoked")
    with (
        patch(f"{MANAGER}.db", _fake_db()),
        patch(f"{MANAGER}.get_internal_ca_manager", return_value=ca_manager),
    ):
        assert await manager.verify_certificate(pem, "admin") is False


@pytest.mark.asyncio
async def test_a_leaf_missing_from_the_ledger_is_still_refused(pki):
    ca_manager, manager = pki
    pem, _ = await _issue(ca_manager)
    ca_manager.cert_db.write_text(json.dumps({"certificates": {}}))
    with (
        patch(f"{MANAGER}.db", _fake_db()),
        patch(f"{MANAGER}.get_internal_ca_manager", return_value=ca_manager),
    ):
        assert await manager.verify_certificate(pem, "admin") is False


def test_manager_wires_the_issuer_lookup_into_its_checker():
    from api.certificates.manager import CertificateManager

    with (
        patch(f"{MANAGER}.get_config") as get_config,
        patch(f"{MANAGER}.IS_WINDOWS", True),
    ):
        get_config.return_value.security.CRL_URL = None
        get_config.return_value.security.OCSP_URL = None
        manager = CertificateManager()
    lookup = manager._revocation_checker._issuer_status_lookup
    assert lookup is not None
    assert lookup.__func__ is CertificateManager._issuer_revocation_status
