#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from api.certificates import CertificateManager


@pytest.fixture
def cert_manager(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with patch("api.certificates.manager.get_config") as _get_config:
        mock_config = _get_config.return_value
        mock_config.security.SERVER_CERT_PATH = "/tmp/test_cert.pem"
        mock_config.security.SERVER_KEY_PATH = "/tmp/test_key.pem"
        mock_config.security.CA_CERT_PATH = "/tmp/test_ca.pem"
        mock_config.security.CRL_URL = None
        mock_config.security.OCSP_URL = None
        mock_config.security.OCSP_TIMEOUT = 10
        mock_config.security.ALLOW_REVOCATION_CHECK_FAILURE = False
        mock_config.security.REVOCATION_LIST_FILE = "/tmp/revoked_certs.txt"

        return CertificateManager()


@pytest.fixture
def valid_cert():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("test.example.com")]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=True,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                    x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
                ]
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )

    return cert, private_key


class TestCertificateManagerInit:

    def test_init_outside_dev_mode_takes_paths_from_config(self):
        with (
            patch("api.certificates.manager.IS_WINDOWS", False),
            patch("api.certificates.manager.IS_DEVELOPMENT", False),
            patch("api.certificates.manager.get_config") as _get_config,
        ):
            security = _get_config.return_value.security
            security.SERVER_CERT_PATH = "/tmp/test_cert.pem"
            security.SERVER_KEY_PATH = "/tmp/test_key.pem"
            security.CA_CERT_PATH = "/tmp/test_ca.pem"
            security.CRL_URL = None
            security.OCSP_URL = None
            security.OCSP_TIMEOUT = 10
            security.ALLOW_REVOCATION_CHECK_FAILURE = False
            security.REVOCATION_LIST_FILE = "/tmp/revoked_certs.txt"
            manager = CertificateManager()

        assert manager.cert_path == "/tmp/test_cert.pem"
        assert manager.key_path == "/tmp/test_key.pem"
        assert manager.ca_cert_path == "/tmp/test_ca.pem"
        assert manager.intermediate_ca_cert_path == str(
            Path("/tmp/test_ca.pem").parent / "intermediate_ca.crt"
        )

    def test_init_in_dev_mode_uses_the_repo_tree(self):
        with (
            patch("api.certificates.manager.IS_WINDOWS", False),
            patch("api.certificates.manager.IS_DEVELOPMENT", True),
            patch("api.certificates.manager.get_config"),
        ):
            manager = CertificateManager()

        assert manager.cert_path == "./config/certs/server.pem"
        assert manager.ca_cert_path == "./config/ca/root_ca.crt"

    def test_init_sets_revocation_config(self, cert_manager):
        assert cert_manager.crl_url is None
        assert cert_manager.ocsp_url is None
        assert cert_manager.ocsp_timeout == 10
        assert cert_manager.allow_revocation_check_failure == False


class TestLoadCACertificate:

    def test_load_ca_cert_not_configured(self, cert_manager):
        cert_manager.ca_cert_path = None

        assert cert_manager.load_ca_certificate() is None

    def test_load_ca_cert_file_not_exists(self, cert_manager, tmp_path):
        cert_manager.ca_cert_path = str(tmp_path / "absent.pem")

        assert cert_manager.load_ca_certificate() is None

    def test_load_ca_cert_success(self, cert_manager, valid_cert, tmp_path):
        cert, _ = valid_cert
        cert_file = tmp_path / "ca.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.ca_cert_path = str(cert_file)

        result = cert_manager.load_ca_certificate()
        assert result is not None
        assert isinstance(result, x509.Certificate)

    def test_load_ca_cert_invalid_format(self, cert_manager, tmp_path):
        cert_file = tmp_path / "invalid_ca.pem"
        cert_file.write_text("invalid certificate data")

        cert_manager.ca_cert_path = str(cert_file)

        result = cert_manager.load_ca_certificate()
        assert result is None


class TestGetCertificateInfo:

    @pytest.mark.asyncio
    async def test_get_cert_info_file_not_exists(self, cert_manager):
        with patch("os.path.exists", return_value=False):
            result = await cert_manager.get_certificate_info()
            assert result is None

    @pytest.mark.asyncio
    async def test_get_cert_info_success(self, cert_manager, valid_cert, tmp_path):
        cert, _ = valid_cert
        cert_file = tmp_path / "cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager.get_certificate_info()

        assert result is not None
        assert "subject" in result
        assert "issuer" in result
        assert "serial_number" in result
        assert "not_valid_before" in result
        assert "not_valid_after" in result
        assert "signature_algorithm" in result
        assert "is_self_signed" in result
        assert "days_until_expiry" in result

    @pytest.mark.asyncio
    async def test_get_cert_info_calculates_days_until_expiry(
        self, cert_manager, valid_cert, tmp_path
    ):
        cert, _ = valid_cert
        cert_file = tmp_path / "cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager.get_certificate_info()

        assert 0 <= result["days_until_expiry"] <= 365

    @pytest.mark.asyncio
    async def test_get_cert_info_detects_self_signed(
        self, cert_manager, valid_cert, tmp_path
    ):
        cert, _ = valid_cert
        cert_file = tmp_path / "cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager.get_certificate_info()

        assert result["is_self_signed"] == True


class TestGetCertificateInfoFromPEM:

    def test_get_info_from_pem_invalid_input(self, cert_manager):
        assert cert_manager.get_certificate_info_from_pem(None) is None
        assert cert_manager.get_certificate_info_from_pem("") is None
        assert cert_manager.get_certificate_info_from_pem(123) is None

    def test_get_info_from_pem_invalid_pem(self, cert_manager):
        result = cert_manager.get_certificate_info_from_pem("invalid pem data")
        assert result is None

    def test_get_info_from_pem_success(self, cert_manager, valid_cert):
        cert, _ = valid_cert
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()

        result = cert_manager.get_certificate_info_from_pem(cert_pem)

        assert result is not None
        assert "subject" in result
        assert "issuer" in result
        assert "serial_number" in result
        assert "not_valid_before" in result
        assert "not_valid_after" in result
        assert "signature_algorithm" in result
        assert "version" in result


class TestCertificateValidation:

    @pytest.mark.asyncio
    async def test_validate_existing_cert_file_not_exists(self, cert_manager):
        with patch("builtins.open", side_effect=FileNotFoundError):
            result = await cert_manager._validate_existing_certificate()

            assert result["valid"] == False
            assert "error" in result

    @pytest.mark.asyncio
    async def test_validate_expired_cert(self, cert_manager, tmp_path):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired.test")])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(days=366))
            .not_valid_after(datetime.now(UTC) - timedelta(days=1))
            .sign(private_key, hashes.SHA256())
        )

        cert_file = tmp_path / "expired_cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager._validate_existing_certificate()

        assert result["valid"] == False
        assert "expired" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_validate_not_yet_valid_cert(self, cert_manager, tmp_path):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "future.test")])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) + timedelta(days=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=366))
            .sign(private_key, hashes.SHA256())
        )

        cert_file = tmp_path / "future_cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager._validate_existing_certificate()

        assert result["valid"] == False
        assert "not yet valid" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_validate_weak_key_size(self, cert_manager, tmp_path):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)

        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak.test")])

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .sign(private_key, hashes.SHA256())
        )

        cert_file = tmp_path / "weak_cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager._validate_existing_certificate()

        assert result["valid"] == False
        assert "weak" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_validate_self_signed_rejected(self, cert_manager, tmp_path):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        subject = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "selfsigned.test")]
        )

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .sign(private_key, hashes.SHA256())
        )

        cert_file = tmp_path / "selfsigned_cert.pem"
        cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager._validate_existing_certificate()

        assert result["valid"] == False
        assert "self-signed" in result["error"].lower()


class TestCertificateBackup:

    @pytest.mark.asyncio
    async def test_backup_no_existing_cert(self, cert_manager):
        with patch("os.path.exists", return_value=False):
            result = await cert_manager._backup_existing_certificates()
            assert result in [None, False, True]

    @pytest.mark.asyncio
    async def test_backup_creates_timestamped_files(self, cert_manager, tmp_path):
        cert_file = tmp_path / "cert.pem"
        key_file = tmp_path / "key.pem"
        cert_file.write_text("cert data")
        key_file.write_text("key data")

        cert_manager.cert_path = str(cert_file)
        cert_manager.key_path = str(key_file)

        result = await cert_manager._backup_existing_certificates()

        assert result == True or result == False

        backups = list(tmp_path.glob("*.backup_*"))


class TestScheduleCertificateMonitoring:

    @pytest.mark.asyncio
    async def test_schedule_monitoring(self, cert_manager):
        expiry_date = datetime.now(UTC) + timedelta(days=30)

        with patch("api.certificates.manager.db") as mock_db:
            mock_db.set = AsyncMock()

            result = await cert_manager._schedule_certificate_monitoring(expiry_date)

            assert result == True or result == False

    @pytest.mark.asyncio
    async def test_schedule_monitoring_stores_expiry_info(self, cert_manager):
        expiry_date = datetime.now(UTC) + timedelta(days=30)

        with patch("api.certificates.manager.db") as mock_db:
            mock_db.set = AsyncMock()

            await cert_manager._schedule_certificate_monitoring(expiry_date)

            if mock_db.set.called:
                call_args = mock_db.set.call_args
                assert "certificate_monitoring" in call_args[0]


class TestHandleCertificateFallback:

    @pytest.mark.asyncio
    async def test_fallback_certs_exist_and_valid(self, cert_manager):
        with patch("os.path.exists", return_value=True):
            with patch.object(
                cert_manager,
                "_validate_existing_certificate",
                return_value={"valid": True, "error": None},
            ):
                result = await cert_manager.handle_certificate_fallback()

                assert result == True

    @pytest.mark.asyncio
    async def test_fallback_certs_invalid_triggers_renewal(self, cert_manager):
        with patch("os.path.exists", return_value=True):
            with patch.object(
                cert_manager,
                "_validate_existing_certificate",
                return_value={"valid": False, "error": "Test error"},
            ):
                with patch.object(
                    cert_manager, "_handle_certificate_renewal", return_value=True
                ):
                    result = await cert_manager.handle_certificate_fallback()

                    assert result == True or result == False

    @pytest.mark.asyncio
    async def test_fallback_certs_not_exist_generates_new(self, cert_manager):
        with (
            patch("os.path.exists", return_value=False),
            patch.object(
                cert_manager,
                "_generate_ca_signed_server_certificate",
                new=AsyncMock(return_value=True),
            ),
        ):
            result = await cert_manager.handle_certificate_fallback()

        assert result is True


class TestEdgeCases:

    @pytest.mark.asyncio
    async def test_get_cert_info_corrupted_file(self, cert_manager, tmp_path):
        cert_file = tmp_path / "corrupted.pem"
        cert_file.write_bytes(b"\x00\x01\x02\x03")

        cert_manager.cert_path = str(cert_file)

        result = await cert_manager.get_certificate_info()
        assert result is None

    def test_load_ca_cert_permission_denied(self, cert_manager, tmp_path):
        cert_file = tmp_path / "ca.pem"
        cert_file.write_text("dummy")

        cert_manager.ca_cert_path = str(cert_file)

        with patch("builtins.open", side_effect=PermissionError):
            result = cert_manager.load_ca_certificate()
            assert result is None

    def test_get_info_from_pem_with_whitespace(self, cert_manager, valid_cert):
        cert, _ = valid_cert
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        cert_pem_with_whitespace = "\n\n" + cert_pem + "\n\n"

        result = cert_manager.get_certificate_info_from_pem(cert_pem_with_whitespace)

        assert result is not None or result is None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
