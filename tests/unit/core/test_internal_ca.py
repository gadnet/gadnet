#!/usr/bin/env python3

import json
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


@pytest.fixture
def ca_dir(tmp_path):
    ca_path = tmp_path / "ca"
    ca_path.mkdir()
    ssl_path = tmp_path / "ssl"
    ssl_path.mkdir()
    return ca_path, ssl_path


@pytest.fixture
def ca_manager(ca_dir, monkeypatch):
    ca_path, ssl_path = ca_dir
    monkeypatch.chdir(ca_path.parent)
    with (
        patch("api.certificates.internal_ca.IS_WINDOWS", True),
        patch("api.certificates.internal_ca.IS_DEVELOPMENT", True),
        patch("api.certificates.internal_ca.get_config") as mock_config,
    ):
        mock_config.return_value.security.CA_DIR = str(ca_path)
        mock_config.return_value.security.SSL_DIR = str(ssl_path)
        mock_config.return_value.security.PKI_BASE_URL = "https://gadnet.local/pki"
        mock_config.return_value.security.CRL_VALIDITY_DAYS = 7
        mock_config.return_value.security.OCSP_ENABLED = True
        mock_config.return_value.security.LETSENCRYPT_ENABLED = False
        mock_config.return_value.network.ROUTER_IP = "192.168.1.1"
        mock_config.return_value.network.SETUP_AP_IP = "10.0.0.1"

        from api.certificates.internal_ca import InternalCAManager

        manager = InternalCAManager()
        manager.ca_dir = ca_path
        manager.root_ca_cert = ca_path / "root_ca.crt"
        manager.root_ca_key = ca_path / "root_ca.key"
        manager.intermediate_ca_cert = ca_path / "intermediate_ca.crt"
        manager.intermediate_ca_key = ca_path / "intermediate_ca.key"
        manager.cert_db = ca_path / "certificates.json"
        manager.serial_number_file = ca_path / "serial.txt"
        manager.cert_path = ssl_path / "server.crt"
        manager.key_path = ssl_path / "server.key"

        return manager


def _generate_test_ca_pair(subject_cn, key_size=2048, validity_days=3650, is_root=True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, subject_cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        ]
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1 if is_root else 2)
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=validity_days))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1 if is_root else 0),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                key_cert_sign=True,
                crl_sign=True,
                digital_signature=False,
                key_encipherment=False,
                key_agreement=False,
                content_commitment=False,
                data_encipherment=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )

    cert = builder.sign(key, hashes.SHA256())
    return cert, key


def _write_cert_and_key(ca_manager, cert, key, cert_path, key_path, passphrase=None):
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    if passphrase:
        enc = serialization.BestAvailableEncryption(passphrase)
    else:
        enc = serialization.NoEncryption()
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=enc,
        )
    )


class TestCAInfrastructure:

    @pytest.mark.asyncio
    async def test_root_ca_not_exists_initially(self, ca_manager):
        assert not await ca_manager._root_ca_exists()

    @pytest.mark.asyncio
    async def test_intermediate_ca_not_exists_initially(self, ca_manager):
        assert not await ca_manager._intermediate_ca_exists()

    @pytest.mark.asyncio
    async def test_ensure_ca_infrastructure_creates_root_and_intermediate(
        self, ca_manager
    ):
        with (
            patch.object(
                ca_manager,
                "_get_cdp_extension",
                return_value=x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[
                                x509.UniformResourceIdentifier(
                                    "https://gadnet.local/pki/test.crl"
                                )
                            ],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        )
                    ]
                ),
            ),
            patch.object(
                ca_manager,
                "_get_aia_extension",
                return_value=x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                            x509.UniformResourceIdentifier(
                                "https://gadnet.local/pki/root_ca.crt"
                            ),
                        )
                    ]
                ),
            ),
        ):
            result = await ca_manager.ensure_ca_infrastructure()

            assert result["success"] is True
            assert result["root_ca_exists"] is True
            assert result["intermediate_ca_exists"] is True
            assert ca_manager.root_ca_cert.exists()
            assert ca_manager.root_ca_key.exists()
            assert ca_manager.intermediate_ca_cert.exists()
            assert ca_manager.intermediate_ca_key.exists()

    @pytest.mark.asyncio
    async def test_root_ca_is_self_signed(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )

        with open(ca_manager.root_ca_cert, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())

        assert cert.subject == cert.issuer

    @pytest.mark.asyncio
    async def test_root_ca_has_ca_basic_constraint(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )

        with open(ca_manager.root_ca_cert, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())

        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        assert bc.ca is True
        assert bc.path_length == 1


class TestCertificateDatabase:

    def test_initialize_cert_database(self, ca_manager):
        ca_manager._initialize_cert_database()

        assert ca_manager.cert_db.exists()
        with open(ca_manager.cert_db) as f:
            data = json.load(f)
        assert "certificates" in data
        assert "created" in data
        assert "version" in data
        assert data["version"] == "1.0"

    def test_record_issued_certificate(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            3,
            {
                "common_name": "test.gadnet.local",
                "certificate_type": "server",
                "status": "active",
                "issued_date": datetime.now(UTC).isoformat(),
                "expiry_date": (datetime.now(UTC) + timedelta(days=365)).isoformat(),
            },
        )

        with open(ca_manager.cert_db) as f:
            data = json.load(f)
        assert "3" in data["certificates"]
        assert data["certificates"]["3"]["common_name"] == "test.gadnet.local"

    @pytest.mark.asyncio
    async def test_serial_number_random_and_unique(self, ca_manager):
        serials = {await ca_manager._get_next_serial_number() for _ in range(8)}
        assert len(serials) == 8, "Random serials collided across 8 draws"
        for s in serials:
            assert isinstance(s, int) and s > 0
            assert s.bit_length() >= 64, f"Serial {s} has <64 bits of entropy"

    @pytest.mark.asyncio
    async def test_list_certificates_empty(self, ca_manager):
        result = await ca_manager.list_certificates()
        assert result["certificates"] == {} or result["count"] == 0

    @pytest.mark.asyncio
    async def test_list_certificates_with_data(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            3,
            {
                "common_name": "server1",
                "status": "active",
                "certificate_type": "server",
            },
        )
        ca_manager._record_issued_certificate(
            4,
            {
                "common_name": "client1",
                "status": "active",
                "certificate_type": "client",
            },
        )

        result = await ca_manager.list_certificates()
        assert result["count"] == 2

    @pytest.mark.asyncio
    async def test_get_issued_certificates_count(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(5, {"status": "active"})
        ca_manager._record_issued_certificate(6, {"status": "active"})

        count = await ca_manager._get_issued_certificates_count()
        assert count == 2

    @pytest.mark.asyncio
    async def test_get_certificate_by_serial_hit_miss_and_no_db(self, ca_manager):
        assert await ca_manager.get_certificate_by_serial(7) is None
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            7, {"status": "active", "common_name": "nas.lan"}
        )
        row = await ca_manager.get_certificate_by_serial(7)
        assert row is not None
        assert row["common_name"] == "nas.lan"
        assert row["serial_number"] == 7
        assert await ca_manager.get_certificate_by_serial(8) is None


class TestCertificateLedgerBudget:

    def test_ledger_is_written_compact(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(11, {"status": "active"})
        raw = ca_manager.cert_db.read_bytes()
        assert b"\n  " not in raw
        assert json.loads(raw)["certificates"]["11"]["status"] == "active"

    def test_record_raises_ledger_error_when_over_budget(self, ca_manager):
        from api.certificates.internal_ca import CertificateLedgerError

        ca_manager._initialize_cert_database()
        with (
            patch("api.certificates.internal_ca.MAX_CERT_LEDGER_SIZE", 80),
            pytest.raises(CertificateLedgerError),
        ):
            ca_manager._record_issued_certificate(
                12, {"status": "active", "common_name": "x" * 200}
            )

    def test_record_uses_ledger_budget_not_cert_file_cap(self, ca_manager):
        ca_manager._initialize_cert_database()
        big = {"status": "active", "common_name": "x" * 300}
        with patch("api.certificates.utils.MAX_CERT_FILE_SIZE", 100):
            ca_manager._record_issued_certificate(13, big)
        assert ca_manager.cert_db.stat().st_size > 100

    @pytest.mark.asyncio
    async def test_generate_server_certificate_fails_closed_on_ledger_error(
        self, ca_manager
    ):
        from api.certificates.internal_ca import CertificateLedgerError

        ca_manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        int_cert, int_key = _generate_test_ca_pair("Test Intermediate CA")
        passphrase = os.urandom(32)
        (ca_manager.ca_dir / ".keypass").write_bytes(passphrase)
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
            passphrase=passphrase,
        )
        _write_cert_and_key(
            ca_manager,
            int_cert,
            int_key,
            ca_manager.intermediate_ca_cert,
            ca_manager.intermediate_ca_key,
            passphrase=passphrase,
        )
        with (
            patch.object(
                ca_manager,
                "_record_issued_certificate",
                side_effect=CertificateLedgerError("budget"),
            ),
            patch("api.certificates.internal_ca.get_config") as mock_config,
        ):
            mock_config.return_value.security.PKI_BASE_URL = "http://t/pki"
            mock_config.return_value.security.OCSP_ENABLED = False
            mock_config.return_value.security.SERVER_KEY_ALGO = "EC-P256"
            mock_config.return_value.security.CERT_CLOCK_SKEW_HOURS = 24
            result = await ca_manager.generate_server_certificate(
                common_name="nas.lan", include_default_sans=False
            )
        assert result["success"] is False
        assert "private_key" not in result
        assert "certificate" not in result

    @pytest.mark.asyncio
    async def test_revoke_returns_failure_when_ledger_write_fails(self, ca_manager):
        from api.certificates.internal_ca import CertificateLedgerError

        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(14, {"status": "active"})
        with patch.object(
            ca_manager, "_write_cert_db", side_effect=CertificateLedgerError("x")
        ):
            result = await ca_manager.revoke_certificate(14, "superseded")
        assert result["success"] is False

    def test_prune_drops_only_rows_past_retention(self, ca_manager):
        now = datetime.now(UTC)
        db_data = {
            "certificates": {
                "1": {
                    "status": "revoked",
                    "expiry_date": (now - timedelta(days=90)).isoformat(),
                },
                "2": {
                    "status": "active",
                    "expiry_date": (now - timedelta(days=90)).isoformat(),
                },
                "3": {
                    "status": "revoked",
                    "expiry_date": (now - timedelta(days=5)).isoformat(),
                },
                "4": {
                    "status": "active",
                    "expiry_date": (now + timedelta(days=40)).isoformat(),
                },
                "5": {"status": "active"},
            }
        }
        removed = ca_manager._prune_expired_ledger_rows(db_data)
        assert removed == 2
        assert set(db_data["certificates"]) == {"3", "4", "5"}

    @pytest.mark.asyncio
    async def test_crl_omits_expired_serials_only_after_one_publication_window(
        self, ca_manager
    ):
        now = datetime.now(UTC)
        ca_manager._initialize_cert_database()
        rows = {
            21: now - timedelta(days=5),
            22: now + timedelta(days=20),
            23: now - timedelta(hours=1),
        }
        for serial, expiry in rows.items():
            ca_manager._record_issued_certificate(
                serial,
                {
                    "status": "active",
                    "issuer": "intermediate",
                    "expiry_date": expiry.isoformat(),
                },
            )
            await ca_manager.revoke_certificate(serial, "superseded")
        with patch("api.certificates.internal_ca.get_config") as mock_config:
            mock_config.return_value.security.CRL_VALIDITY_DAYS = 1
            mock_config.return_value.security.CRL_REFRESH_HOURS = 12
            revoked = await ca_manager._get_revoked_certificates_for_crl("intermediate")
        assert sorted(r["serial_number"] for r in revoked) == [22, 23]


class TestCertificateRevocation:

    @pytest.mark.asyncio
    async def test_revoke_existing_certificate(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            10,
            {
                "common_name": "test-revoke",
                "status": "active",
            },
        )

        result = await ca_manager.revoke_certificate(10, "key_compromise")

        assert result["success"] is True
        assert result["serial_number"] == 10

        with open(ca_manager.cert_db) as f:
            data = json.load(f)
        assert data["certificates"]["10"]["status"] == "revoked"
        assert data["certificates"]["10"]["revocation_reason"] == "key_compromise"
        assert "revocation_date" in data["certificates"]["10"]

    @pytest.mark.asyncio
    async def test_revoke_publishes_redis_deny_marker_and_unbinds(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            42,
            {
                "common_name": "hot-path",
                "status": "active",
                "expiry_date": (datetime.now(UTC) + timedelta(days=365)).isoformat(),
            },
        )

        set_calls: dict[str, dict] = {}

        async def _fake_set(key, value, expire=None):
            set_calls[key] = {"value": value, "expire": expire}
            return True

        unbind_mock = AsyncMock(return_value=True)

        fake_db = MagicMock()
        fake_db.set = AsyncMock(side_effect=_fake_set)
        fake_binding_mgr = MagicMock()
        fake_binding_mgr.unbind = unbind_mock

        with (
            patch("api.certificates.internal_ca.db", fake_db),
            patch(
                "api.certificates.network.ip_binding.cert_ip_binding_manager",
                fake_binding_mgr,
            ),
        ):
            result = await ca_manager.revoke_certificate(42, "key_compromise")

        assert result["success"] is True
        assert "cert_revoked:42" in set_calls
        marker = set_calls["cert_revoked:42"]["value"]
        assert marker["reason"] == "key_compromise"
        assert marker["serial"] == "42"
        expire = set_calls["cert_revoked:42"]["expire"]
        assert expire is not None and expire > 0
        unbind_mock.assert_awaited_once_with("42")

    @pytest.mark.asyncio
    async def test_revoke_hot_path_failure_does_not_roll_back(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            43, {"common_name": "resilient", "status": "active"}
        )

        fake_db = MagicMock()
        fake_db.set = AsyncMock(side_effect=RuntimeError("redis down"))
        with patch("api.certificates.internal_ca.db", fake_db):
            result = await ca_manager.revoke_certificate(43, "unspecified")

        assert result["success"] is True
        with open(ca_manager.cert_db) as f:
            data = json.load(f)
        assert data["certificates"]["43"]["status"] == "revoked"

    @pytest.mark.asyncio
    async def test_revoke_nonexistent_certificate(self, ca_manager):
        ca_manager._initialize_cert_database()

        result = await ca_manager.revoke_certificate(999)

        assert result["success"] is False
        assert "not found" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_get_revoked_certificates_for_crl(self, ca_manager):
        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(10, {"status": "active"})
        ca_manager._record_issued_certificate(11, {"status": "active"})

        await ca_manager.revoke_certificate(10, "unspecified")

        revoked = await ca_manager._get_revoked_certificates_for_crl()

        assert len(revoked) == 1
        assert revoked[0]["serial_number"] == 10


class TestCRLGeneration:

    @pytest.mark.asyncio
    async def test_generate_crl_without_ca(self, ca_manager):
        result = await ca_manager.generate_crl("intermediate")

        assert result["success"] is False
        assert "not found" in result.get("error", "").lower()

    @pytest.mark.asyncio
    async def test_generate_crl_with_ca(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )

        passphrase = os.urandom(32)
        keypass_file = ca_manager.ca_dir / ".keypass"
        keypass_file.write_bytes(passphrase)

        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
            passphrase=passphrase,
        )

        ca_manager._initialize_cert_database()

        with patch("api.certificates.internal_ca.get_config") as mock_config:
            mock_config.return_value.security.CRL_VALIDITY_DAYS = 7

            result = await ca_manager.generate_crl("root")

        assert result["success"] is True
        assert result["revoked_count"] == 0
        assert (ca_manager.ca_dir / "root_ca.crl").exists()

    @pytest.mark.asyncio
    async def test_generate_crl_includes_revoked_certs(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        passphrase = os.urandom(32)
        keypass_file = ca_manager.ca_dir / ".keypass"
        keypass_file.write_bytes(passphrase)
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
            passphrase=passphrase,
        )

        ca_manager._initialize_cert_database()
        ca_manager._record_issued_certificate(
            10, {"status": "active", "issuer": "root"}
        )
        await ca_manager.revoke_certificate(10, "key_compromise")

        with patch("api.certificates.internal_ca.get_config") as mock_config:
            mock_config.return_value.security.CRL_VALIDITY_DAYS = 7

            result = await ca_manager.generate_crl("root")

        assert result["success"] is True
        assert result["revoked_count"] == 1

    @pytest.mark.asyncio
    async def test_generate_all_crls(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        passphrase = os.urandom(32)
        keypass_file = ca_manager.ca_dir / ".keypass"
        keypass_file.write_bytes(passphrase)
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
            passphrase=passphrase,
        )
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.intermediate_ca_cert,
            ca_manager.intermediate_ca_key,
            passphrase=passphrase,
        )

        ca_manager._initialize_cert_database()

        with patch("api.certificates.internal_ca.get_config") as mock_config:
            mock_config.return_value.security.CRL_VALIDITY_DAYS = 7

            result = await ca_manager.generate_all_crls()

        assert result["root_crl"] is not None
        assert result["intermediate_crl"] is not None


class TestChainValidation:

    def test_is_ca_certificate_true(self):
        from api.certificates.utils import CertificateValidator

        cert, _ = _generate_test_ca_pair("Test CA")
        assert CertificateValidator.is_ca_certificate(cert) is True

    def test_is_ca_certificate_false_for_leaf(self):
        from api.certificates.utils import CertificateValidator

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )

        assert CertificateValidator.is_ca_certificate(cert) is False

    def test_validate_key_usage_for_client_cert(self):
        from api.certificates.utils import CertificateValidator

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "client.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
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
            .sign(key, hashes.SHA256())
        )

        assert CertificateValidator.validate_key_usage(cert) is True

    def test_validate_key_usage_rejects_ca_capable_client(self):
        from api.certificates.utils import CertificateValidator

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evil.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=False,
                    content_commitment=False,
                    data_encipherment=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )

        assert CertificateValidator.validate_key_usage(cert) is False

    def test_validate_key_usage_missing_extension(self):
        from api.certificates.utils import CertificateValidator

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "noext.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=365))
            .sign(key, hashes.SHA256())
        )

        assert CertificateValidator.validate_key_usage(cert) is False


class TestNameConstraintsGate:

    @staticmethod
    def _issuer_with_constraints(permitted, excluded=None):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NC Test CA")])
        now = datetime.now(UTC)
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.NameConstraints(
                    permitted_subtrees=permitted or None,
                    excluded_subtrees=excluded or None,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )

    def test_derived_suffixes_cover_every_issuer_tld(self):
        from api.certificates.internal_ca import _derive_permitted_dns_suffixes
        from api.network.dns_filter.local_records_models import ALLOWED_LOCAL_TLDS

        suffixes = set(_derive_permitted_dns_suffixes())
        assert suffixes >= ALLOWED_LOCAL_TLDS
        assert "home.arpa" in suffixes
        assert "local" in suffixes

    def test_violations_match_rfc5280_subtree_semantics(self, ca_manager):
        import ipaddress

        issuer = self._issuer_with_constraints(
            [
                x509.DNSName("lan"),
                x509.DNSName("home.arpa"),
                x509.IPAddress(ipaddress.ip_network("192.168.1.0/24")),
            ],
            excluded=[x509.DNSName("bad.lan")],
        )
        ok = [
            x509.DNSName("nas.lan"),
            x509.DNSName("printer.home.arpa"),
            x509.DNSName("*.nas.lan"),
            x509.IPAddress(ipaddress.ip_address("192.168.1.20")),
        ]
        assert ca_manager._name_constraint_violations(issuer, ok) == []

        bad = [
            x509.DNSName("nas.example.com"),
            x509.DNSName("evil.bad.lan"),
            x509.DNSName("notlan"),
            x509.IPAddress(ipaddress.ip_address("10.0.0.5")),
        ]
        violations = ca_manager._name_constraint_violations(issuer, bad)
        assert len(violations) == 4
        assert all("ca-rotation.md" in v for v in violations)
        assert "excluded" in violations[1]

    def test_no_constraints_extension_means_no_violations(self, ca_manager):
        root_cert, _ = _generate_test_ca_pair("Plain CA")
        assert (
            ca_manager._name_constraint_violations(
                root_cert, [x509.DNSName("anything.example.com")]
            )
            == []
        )

    def test_reserved_hostnames_detected_including_wildcards(self, ca_manager):
        with patch("api.core.config.router_hostname", return_value="gadnet.lan"):
            hits = ca_manager._reserved_hostnames_in(
                ["Admin.Gadnet."],
                ["nas.lan", "*.gadnet", "*.gadnet.local", "*.lan"],
            )
        assert hits == {"admin.gadnet", "*.gadnet", "*.gadnet.local", "*.lan"}

        with patch("api.core.config.router_hostname", return_value="router.example"):
            hits = ca_manager._reserved_hostnames_in(["*.lan", "nas.lan"])
        assert hits == set()

    @pytest.mark.asyncio
    async def test_issuance_refuses_names_outside_intermediate_constraints(
        self, ca_manager
    ):
        with (
            patch.object(
                ca_manager,
                "_get_cdp_extension",
                return_value=x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[x509.UniformResourceIdentifier("http://t/c")],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        )
                    ]
                ),
            ),
            patch.object(
                ca_manager,
                "_get_aia_extension",
                return_value=x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            x509.oid.AuthorityInformationAccessOID.CA_ISSUERS,
                            x509.UniformResourceIdentifier("http://t/i"),
                        )
                    ]
                ),
            ),
        ):
            assert (await ca_manager.ensure_ca_infrastructure())["success"] is True

            inter = x509.load_pem_x509_certificate(
                ca_manager.intermediate_ca_cert.read_bytes()
            )
            nc = inter.extensions.get_extension_for_class(x509.NameConstraints).value
            permitted_dns = {
                g.value for g in nc.permitted_subtrees if isinstance(g, x509.DNSName)
            }
            assert "home.arpa" in permitted_dns

            with patch("api.certificates.internal_ca.get_config") as mock_config:
                mock_config.return_value.security.PKI_BASE_URL = "http://t/pki"
                mock_config.return_value.security.OCSP_ENABLED = False
                mock_config.return_value.security.SERVER_KEY_ALGO = "EC-P256"
                mock_config.return_value.security.CERT_CLOCK_SKEW_HOURS = 24

                refused = await ca_manager.generate_server_certificate(
                    common_name="nas.example.com",
                    include_default_sans=False,
                    certificate_type="server_custom",
                )
                assert refused["success"] is False
                assert refused.get("error_kind") == "name_constraints"
                assert "ca-rotation.md" in refused["errors"][0]

                accepted = await ca_manager.generate_server_certificate(
                    common_name="printer.home.arpa",
                    include_default_sans=False,
                    certificate_type="local_server",
                )
                assert accepted["success"] is True, accepted


class TestCABackupRestore:

    @pytest.mark.asyncio
    async def test_backup_creates_directory(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )

        inter_cert, inter_key = _generate_test_ca_pair(
            "Test Intermediate CA", is_root=False
        )
        _write_cert_and_key(
            ca_manager,
            inter_cert,
            inter_key,
            ca_manager.intermediate_ca_cert,
            ca_manager.intermediate_ca_key,
        )

        ca_manager._initialize_cert_database()
        ca_manager._initialize_serial_counter(5)

        result = await ca_manager.backup_ca_keys()

        assert result["success"] is True
        assert result["backup_path"] is not None
        assert len(result["included"]) >= 4

    @pytest.mark.asyncio
    async def test_backup_excludes_keypass(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )

        keypass_file = ca_manager.ca_dir / ".keypass"
        keypass_file.write_bytes(os.urandom(32))

        result = await ca_manager.backup_ca_keys(include_intermediate=False)

        assert result["success"] is True
        assert ".keypass" not in result["included"]
        assert ".keypass" in result.get("excluded", [])

    @pytest.mark.asyncio
    async def test_list_backups_empty(self, ca_manager):
        result = await ca_manager.list_ca_backups()
        assert result == []

    @pytest.mark.asyncio
    async def test_list_backups_after_backup(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )

        await ca_manager.backup_ca_keys(include_intermediate=False)

        backups = await ca_manager.list_ca_backups()
        assert len(backups) == 1
        assert backups[0]["file_count"] > 0

    @pytest.mark.asyncio
    async def test_restore_from_backup(self, ca_manager):
        root_cert, root_key = _generate_test_ca_pair("Test Root CA")
        _write_cert_and_key(
            ca_manager,
            root_cert,
            root_key,
            ca_manager.root_ca_cert,
            ca_manager.root_ca_key,
        )
        ca_manager._initialize_cert_database()

        backup_result = await ca_manager.backup_ca_keys(include_intermediate=False)
        assert backup_result["success"] is True

        ca_manager.root_ca_cert.unlink()
        ca_manager.root_ca_key.unlink()
        assert not ca_manager.root_ca_cert.exists()

        backup_id = backup_result["timestamp"]
        restore_result = await ca_manager.restore_ca_keys(backup_id)

        assert restore_result["success"] is True
        assert ca_manager.root_ca_cert.exists()
        assert ca_manager.root_ca_key.exists()

    @pytest.mark.asyncio
    async def test_restore_invalid_backup_id(self, ca_manager):
        result = await ca_manager.restore_ca_keys("../../../etc/passwd")
        assert result["success"] is False
        assert "invalid" in result["error"].lower()

    @pytest.mark.asyncio
    async def test_restore_nonexistent_backup(self, ca_manager):
        result = await ca_manager.restore_ca_keys("20990101_000000")
        assert result["success"] is False
        assert "not found" in result["error"].lower()


class TestKeyEncryption:

    def test_passphrase_generation(self, ca_manager):
        passphrase = ca_manager._get_or_create_key_passphrase()
        assert len(passphrase) == 32

    def test_passphrase_persistence(self, ca_manager):
        p1 = ca_manager._get_or_create_key_passphrase()
        p2 = ca_manager._get_or_create_key_passphrase()
        assert p1 == p2

    def test_load_encrypted_key(self, ca_manager):
        passphrase = ca_manager._get_or_create_key_passphrase()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_manager.root_ca_key.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
            )
        )

        loaded_key = ca_manager._load_private_key_with_migration(ca_manager.root_ca_key)
        assert loaded_key is not None

    def test_migrate_unencrypted_key(self, ca_manager):
        ca_manager._get_or_create_key_passphrase()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_manager.root_ca_key.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        loaded_key = ca_manager._load_private_key_with_migration(ca_manager.root_ca_key)
        assert loaded_key is not None

        with open(ca_manager.root_ca_key, "rb") as f:
            key_data = f.read()
        assert b"ENCRYPTED" in key_data


class TestEdgeCases:

    @pytest.mark.asyncio
    async def test_revoke_with_no_database(self, ca_manager):
        result = await ca_manager.revoke_certificate(1)
        assert result["success"] is False

    @pytest.mark.asyncio
    async def test_list_certificates_with_corrupted_database(self, ca_manager):
        ca_manager.cert_db.write_text("not json")
        result = await ca_manager.list_certificates()
        assert "error" in result

    @pytest.mark.asyncio
    async def test_serial_number_random_irrespective_of_file_state(self, ca_manager):
        ca_manager.serial_number_file = (
            ca_manager.ca_dir / "nonexistent_dir" / "serial.txt"
        )
        serial = await ca_manager._get_next_serial_number()
        assert serial > 0
        assert serial.bit_length() >= 64

    @pytest.mark.asyncio
    async def test_backup_with_no_ca_files(self, ca_manager):
        result = await ca_manager.backup_ca_keys()
        assert result["success"] is True
        assert len(result["included"]) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
