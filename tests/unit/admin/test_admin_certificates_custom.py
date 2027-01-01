#!/usr/bin/env python3

from __future__ import annotations

import os

os.environ.setdefault(
    "ZT_PIN_PEPPER", "test_pin_pepper_for_unit_testing_minimum_32_characters_long"
)

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from api.admin.models.responses import (
    IssueCustomCertRequest,
    IssueCustomCertResponse,
    SignCSRResponse,
    _validate_fqdn,
)

class TestValidateFqdn:

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("example.com", "example.com"),
            ("router.example.com", "router.example.com"),
            ("RouTer.Example.COM", "router.example.com"),
            ("router.example.com.", "router.example.com"),
            ("a.b.c.d.e.f", "a.b.c.d.e.f"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("*.example.com", "*.example.com"),
            ("test.local", "test.local"),
            ("nas.lan", "nas.lan"),
            ("router.test", "router.test"),
        ],
    )
    def test_accepts_valid_fqdn(self, value, expected):
        assert _validate_fqdn(value) == expected

    @pytest.mark.parametrize(
        "value",
        [
            "",
            "   ",
            "single-label",
            "..foo",
            "foo..bar",
            "-bad.example.com",
            "bad-.example.com",
            "a" * 64 + ".example.com",
            ".".join(["a"] * 200) + ".com",
            "spaces in name.example.com",
            "weird_chars!.example.com",
        ],
    )
    def test_rejects_invalid_fqdn(self, value):
        with pytest.raises(ValueError):
            _validate_fqdn(value)


class TestIssueCustomCertRequest:

    def test_accepts_arbitrary_fqdn(self):
        for d in ("gadnet.example.com", "internal-ca.test", "router.local", "nas.lan"):
            req = IssueCustomCertRequest(domain=d)
            assert req.domain == d
            assert req.validity_days == 47
            assert req.san_domains == []
            assert req.san_ips == []

    def test_default_validity_is_47(self):
        req = IssueCustomCertRequest(domain="example.com")
        assert req.validity_days == 47

    def test_validity_clamp_high(self):
        with pytest.raises(ValidationError):
            IssueCustomCertRequest(domain="example.com", validity_days=200)

    def test_validity_clamp_low(self):
        with pytest.raises(ValidationError):
            IssueCustomCertRequest(domain="example.com", validity_days=0)

    def test_rejects_malformed_fqdn(self):
        with pytest.raises(ValidationError):
            IssueCustomCertRequest(domain="not a domain")

    def test_san_domains_validated(self):
        with pytest.raises(ValidationError):
            IssueCustomCertRequest(
                domain="example.com", san_domains=["good.example.com", "bad domain"]
            )

    def test_san_ips_normalized(self):
        req = IssueCustomCertRequest(
            domain="example.com",
            san_ips=["10.0.0.1", "2001:db8::1"],
        )
        assert "10.0.0.1" in req.san_ips
        assert any("db8" in ip for ip in req.san_ips)

    def test_san_ips_rejects_garbage(self):
        with pytest.raises(ValidationError):
            IssueCustomCertRequest(domain="example.com", san_ips=["not-an-ip"])

    def test_san_domains_max_length(self):
        too_many = [f"alt{i}.example.com" for i in range(25)]
        with pytest.raises(ValidationError):
            IssueCustomCertRequest(domain="example.com", san_domains=too_many)


def _make_csr(
    *,
    common_name: str | None = "signed.example.com",
    san_domains: list[str] | None = None,
    san_ips: list[str] | None = None,
    key_size: int = 2048,
) -> tuple[bytes, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name_attrs = []
    if common_name is not None:
        name_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name(name_attrs)
    )
    if san_domains or san_ips:
        san_entries: list = []
        for d in san_domains or []:
            san_entries.append(x509.DNSName(d))
        for ip in san_ips or []:
            from ipaddress import ip_address

            san_entries.append(x509.IPAddress(ip_address(ip)))
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_entries), critical=False
        )
    csr = builder.sign(key, hashes.SHA256())
    pem = csr.public_bytes(serialization.Encoding.PEM)
    return pem, key


class TestSignCsr:

    @pytest.fixture
    def ca_with_real_intermediate(self, tmp_path):
        from api.certificates.internal_ca import InternalCAManager

        manager = InternalCAManager()
        manager.ca_dir = tmp_path
        manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
        manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
        manager.cert_db = tmp_path / "issued_certs.json"

        int_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        int_subj = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "GADNET Test Intermediate CA")]
        )
        now = datetime.now(UTC)
        int_cert = (
            x509.CertificateBuilder()
            .subject_name(int_subj)
            .issuer_name(int_subj)
            .public_key(int_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True
            )
            .sign(int_key, hashes.SHA256())
        )
        manager.intermediate_ca_cert.write_bytes(
            int_cert.public_bytes(serialization.Encoding.PEM)
        )
        manager.intermediate_ca_key.write_bytes(
            int_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
        manager._get_next_serial_number = AsyncMock(return_value=12345)
        manager._record_issued_certificate = MagicMock()
        manager._load_private_key_with_migration = (
            lambda path: serialization.load_pem_private_key(
                path.read_bytes(), password=None
            )
        )
        manager._get_cdp_extension = lambda _name: x509.CRLDistributionPoints(
            [
                x509.DistributionPoint(
                    full_name=[
                        x509.UniformResourceIdentifier("http://test/intermediate.crl")
                    ],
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
                        x509.UniformResourceIdentifier("http://test/intermediate.crt"),
                    )
                ]
            )
        )
        return manager

    @pytest.mark.asyncio
    async def test_signs_valid_csr(self, ca_with_real_intermediate):
        manager = ca_with_real_intermediate
        csr_pem, _key = _make_csr(
            common_name="signed.example.com",
            san_domains=["signed.example.com", "alt.example.com"],
        )
        result = await manager.sign_csr(csr_pem.decode(), validity_days=30)

        assert result["success"] is True
        assert result["common_name"] == "signed.example.com"
        assert result["serial_number"] == 12345
        assert "BEGIN CERTIFICATE" in result["certificate"]
        assert result["certificate"].count("BEGIN CERTIFICATE") == 2

        first_end = result["certificate"].find("-----END CERTIFICATE-----") + len(
            "-----END CERTIFICATE-----"
        )
        leaf = x509.load_pem_x509_certificate(
            result["certificate"][:first_end].encode()
        )
        san_ext = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        names = [n.value for n in san_ext if isinstance(n, x509.DNSName)]
        assert "signed.example.com" in names
        assert "alt.example.com" in names

        manager._record_issued_certificate.assert_called_once()
        recorded = manager._record_issued_certificate.call_args[0][1]
        assert recorded["common_name"] == "signed.example.com"
        assert recorded["certificate_type"] == "csr_signed"
        assert "private_key" not in recorded

        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        assert ku.digital_signature is True
        assert ku.key_encipherment is True
        assert ku.key_agreement is False

    @pytest.mark.asyncio
    async def test_rejects_csr_for_reserved_router_hostname(
        self, ca_with_real_intermediate
    ):
        for names in (
            {"common_name": "admin.gadnet"},
            {"common_name": "nas.lan", "san_domains": ["nas.lan", "setup.gadnet"]},
            {"common_name": "*.gadnet"},
        ):
            csr_pem, _ = _make_csr(**names)
            result = await ca_with_real_intermediate.sign_csr(
                csr_pem.decode(), validity_days=30
            )
            assert result["success"] is False, names
            assert "reserved" in result["errors"][0]
        ca_with_real_intermediate._record_issued_certificate.assert_not_called()

    @pytest.mark.asyncio
    async def test_ec_csr_gets_key_agreement_not_key_encipherment(
        self, ca_with_real_intermediate
    ):
        from cryptography.hazmat.primitives.asymmetric import ec

        key = ec.generate_private_key(ec.SECP256R1())
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.example.com")])
            )
            .sign(key, hashes.SHA256())
        )
        result = await ca_with_real_intermediate.sign_csr(
            csr.public_bytes(serialization.Encoding.PEM).decode(), validity_days=30
        )
        assert result["success"] is True, result
        first_end = result["certificate"].find("-----END CERTIFICATE-----") + len(
            "-----END CERTIFICATE-----"
        )
        leaf = x509.load_pem_x509_certificate(
            result["certificate"][:first_end].encode()
        )
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        assert ku.digital_signature is True
        assert ku.key_encipherment is False
        assert ku.key_agreement is True

    @pytest.mark.asyncio
    async def test_rejects_malformed_pem(self, ca_with_real_intermediate):
        result = await ca_with_real_intermediate.sign_csr(
            "this is not a CSR", validity_days=30
        )
        assert result["success"] is False
        assert any("Malformed" in e for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_tampered_csr(self, ca_with_real_intermediate):
        csr_pem, _ = _make_csr(common_name="example.com")
        text = csr_pem.decode()
        body_lines = text.split("\n")
        for idx, line in enumerate(body_lines):
            if line and not line.startswith("-----"):
                mid = len(line) // 2
                old = line[mid]
                new = "B" if old != "B" else "C"
                body_lines[idx] = line[:mid] + new + line[mid + 1 :]
                break
        tampered = "\n".join(body_lines)

        result = await ca_with_real_intermediate.sign_csr(tampered, validity_days=30)
        assert result["success"] is False
        assert any(
            ("signature" in e.lower() or "malformed" in e.lower())
            for e in result["errors"]
        )

    @pytest.mark.asyncio
    async def test_falls_back_to_san_when_cn_missing(self, ca_with_real_intermediate):
        csr_pem, _ = _make_csr(common_name=None, san_domains=["from-san.example.com"])
        result = await ca_with_real_intermediate.sign_csr(
            csr_pem.decode(), validity_days=30
        )
        assert result["success"] is True
        assert result["common_name"] == "from-san.example.com"

    @pytest.mark.asyncio
    async def test_rejects_no_cn_no_san(self, ca_with_real_intermediate):
        csr_pem, _ = _make_csr(common_name=None)
        result = await ca_with_real_intermediate.sign_csr(
            csr_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("Common Name" in e or "SAN" in e for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_weak_rsa_key(self, ca_with_real_intermediate):
        csr_pem, _ = _make_csr(common_name="weak.example.com", key_size=1024)
        result = await ca_with_real_intermediate.sign_csr(
            csr_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("too weak" in e.lower() for e in result["errors"])

    @pytest.mark.asyncio
    async def test_validity_clamped(self, ca_with_real_intermediate):
        csr_pem, _ = _make_csr(common_name="clamped.example.com")
        result = await ca_with_real_intermediate.sign_csr(
            csr_pem.decode(), validity_days=500
        )
        assert result["success"] is True
        expiry = datetime.fromisoformat(result["expiry_date"])
        now = datetime.now(UTC)
        assert (expiry - now).days <= 100


class TestCustomCertRegistry:

    @pytest.fixture(autouse=True)
    def confirmed_registry(self, mock_db):
        async def confirmed(key, value, expire=None):
            if await mock_db.set(key, value, expire=expire) is not True:
                return False
            return await mock_db.get(key) == value

        mock_db.set_durable = AsyncMock(side_effect=confirmed)

    @pytest.mark.asyncio
    async def test_store_then_load(self, mock_db):
        from api.admin.routes.certificates import (
            _custom_cert_key,
            _load_custom_cert_record,
            _store_custom_cert_record,
        )

        with patch("api.admin.routes.certificates.db", mock_db):
            await _store_custom_cert_record(
                serial_number=42,
                cert_pem="-----BEGIN CERTIFICATE-----\nXYZ\n-----END CERTIFICATE-----\n",
                common_name="test.example.com",
                cert_type="server_custom",
                issued_by="admin",
                expiry_iso="2027-01-01T00:00:00+00:00",
            )
            assert _custom_cert_key(42) in mock_db._kv

            record = await _load_custom_cert_record(42)
            assert record is not None
            assert record["common_name"] == "test.example.com"
            assert record["cert_type"] == "server_custom"
            assert record["issued_by"] == "admin"
            assert "BEGIN CERTIFICATE" in record["cert_pem"]

    @pytest.mark.asyncio
    async def test_load_missing_returns_none(self, mock_db):
        from api.admin.routes.certificates import _load_custom_cert_record

        mock_db._kv["seed"] = b"x"

        with patch("api.admin.routes.certificates.db", mock_db):
            assert await _load_custom_cert_record(9999) is None

    @pytest.mark.asyncio
    async def test_store_uses_real_db_set_durable_signature(self, mock_db):
        import inspect

        from api.admin.routes.certificates import _store_custom_cert_record
        from api.core.database import UnifiedDatabase

        real_params = set(inspect.signature(UnifiedDatabase.set_durable).parameters) - {
            "self"
        }
        with patch("api.admin.routes.certificates.db", mock_db):
            await _store_custom_cert_record(
                serial_number=43,
                cert_pem="-----BEGIN CERTIFICATE-----\nXYZ\n-----END CERTIFICATE-----\n",
                common_name="test.example.com",
                cert_type="server_custom",
                issued_by="admin",
                expiry_iso="2027-01-01T00:00:00+00:00",
            )
        kwargs = mock_db.set_durable.call_args.kwargs
        assert set(kwargs) <= real_params
        assert kwargs["expire"] > 0

    @pytest.mark.asyncio
    async def test_registry_failure_revokes_minted_cert_and_500s(self):
        from api.admin.routes.certificates import (
            _store_custom_cert_record_or_revoke,
        )
        from api.core.exceptions import HTTPInternalError

        ca = MagicMock()
        ca.revoke_certificate = AsyncMock(
            return_value={"success": True, "enforcement_pending": False}
        )
        ca.generate_all_crls = AsyncMock(return_value={"success": True})
        audit = MagicMock()
        audit.log_security_event = AsyncMock(return_value="evt")

        with (
            patch(
                "api.admin.routes.certificates._store_custom_cert_record",
                AsyncMock(side_effect=TypeError("unexpected kwarg")),
            ),
            patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=ca,
            ),
            patch("api.admin.routes.certificates.audit_logger", audit),
            pytest.raises(HTTPInternalError),
        ):
            await _store_custom_cert_record_or_revoke(
                serial_number=777,
                cert_pem="pem",
                common_name="nas.example.com",
                cert_type="server_custom",
                issued_by="admin",
                expiry_iso="2027-01-01T00:00:00+00:00",
                is_pq=False,
            )

        ca.revoke_certificate.assert_awaited_once()
        args, kwargs = ca.revoke_certificate.call_args
        assert args[0] == 777
        assert kwargs["reason"] == "cessation_of_operation"
        assert kwargs["actor"] == "admin"
        ca.generate_all_crls.assert_awaited_once()
        event = audit.log_security_event.call_args.kwargs
        assert event["event_type"] == "custom_cert_registry_write_failed"
        assert event["details"]["rolled_back"] is True

    @pytest.mark.asyncio
    async def test_registry_failure_pq_actual_serial_is_revoked(self):
        from api.admin.routes.certificates import (
            _store_custom_cert_record_or_revoke,
        )
        from api.core.exceptions import HTTPInternalError

        ca = MagicMock()
        ca.revoke_certificate = AsyncMock(
            return_value={"success": True, "enforcement_pending": False}
        )
        ca.generate_pq_crl = AsyncMock(return_value=True)
        audit = MagicMock()
        audit.log_security_event = AsyncMock(return_value="evt")

        with (
            patch(
                "api.admin.routes.certificates._store_custom_cert_record",
                AsyncMock(side_effect=RuntimeError("redis down")),
            ),
            patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=ca,
            ),
            patch("api.admin.routes.certificates.audit_logger", audit),
            pytest.raises(HTTPInternalError),
        ):
            await _store_custom_cert_record_or_revoke(
                serial_number=1,
                cert_pem="pem",
                common_name="nas.example.com",
                cert_type="server_custom",
                issued_by="admin",
                expiry_iso="2027-01-01T00:00:00+00:00",
                is_pq=True,
            )

        ca.revoke_certificate.assert_awaited_once_with(
            1, reason="cessation_of_operation", actor="admin"
        )
        ca.generate_pq_crl.assert_awaited_once()
        assert (
            audit.log_security_event.call_args.kwargs["details"]["rolled_back"] is True
        )


class TestDownloadBundle:

    _LEAF = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n"
    _INTERMEDIATE = "-----BEGIN CERTIFICATE-----\nINT\n-----END CERTIFICATE-----\n"
    _ROOT = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----\n"

    @classmethod
    def _make_root_file(cls, tmp_path):
        root = tmp_path / "root_ca.crt"
        root.write_text(cls._ROOT)
        return root

    def test_split_leaf_returns_only_first_cert(self):
        from api.admin.routes.certificates import _split_leaf_pem

        chain = self._LEAF + self._INTERMEDIATE
        assert _split_leaf_pem(chain) == self._LEAF

    def test_split_leaf_handles_single_cert(self):
        from api.admin.routes.certificates import _split_leaf_pem

        assert _split_leaf_pem(self._LEAF) == self._LEAF

    def test_bundle_leaf_returns_only_leaf(self, tmp_path):
        from api.admin.routes.certificates import _build_pem_bundle

        chain = self._LEAF + self._INTERMEDIATE
        out = _build_pem_bundle(chain, "leaf", self._make_root_file(tmp_path))
        assert out.count("BEGIN CERTIFICATE") == 1
        assert "LEAF" in out
        assert "INT" not in out

    def test_bundle_chain_returns_leaf_plus_intermediate(self, tmp_path):
        from api.admin.routes.certificates import _build_pem_bundle

        chain = self._LEAF + self._INTERMEDIATE
        out = _build_pem_bundle(chain, "chain", self._make_root_file(tmp_path))
        assert out.count("BEGIN CERTIFICATE") == 2
        assert "LEAF" in out
        assert "INT" in out
        assert "ROOT" not in out

    def test_bundle_fullchain_returns_leaf_plus_intermediate_plus_root(self, tmp_path):
        from api.admin.routes.certificates import _build_pem_bundle

        chain = self._LEAF + self._INTERMEDIATE
        out = _build_pem_bundle(chain, "fullchain", self._make_root_file(tmp_path))
        assert out.count("BEGIN CERTIFICATE") == 3
        assert "LEAF" in out
        assert "INT" in out
        assert "ROOT" in out

    def test_bundle_fullchain_raises_when_root_missing(self, tmp_path):
        from api.admin.routes.certificates import _build_pem_bundle
        from api.core.exceptions import HTTPInternalError

        chain = self._LEAF + self._INTERMEDIATE
        missing_root = tmp_path / "nope.crt"
        with pytest.raises(HTTPInternalError):
            _build_pem_bundle(chain, "fullchain", missing_root)


class TestAuditLoggerCalls:

    @pytest.mark.asyncio
    async def test_revoke_emits_certificate_revoked(self):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        req = RevokeCertificateRequest(serial_number=42, reason="superseded")
        user = MagicMock(username="admin", roles=["admin"])

        ca = AsyncMock()
        ca.revoke_certificate = AsyncMock(
            return_value={"success": True, "enforcement_pending": False}
        )
        ca.generate_all_crls = AsyncMock(return_value={"success": True})

        rate_ok = (MagicMock(), {"reset_at": 0})
        from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

        rate_ok = (RateLimitStatus.ALLOWED, {"reset_at": 0})

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager", return_value=ca
        ), patch(
            "api.admin.routes.certificates.redis_rate_limiter.check_rate_limit",
            AsyncMock(return_value=rate_ok),
        ), patch(
            "api.admin.routes.certificates.audit_logger"
        ) as audit_mock:
            audit_mock.log_security_event = AsyncMock()
            await revoke_certificate(req, current_user=user)
            audit_mock.log_security_event.assert_awaited_once()
            kwargs = audit_mock.log_security_event.call_args.kwargs
            assert kwargs["event_type"] == "certificate_revoked"
            assert kwargs["severity"] == "high"
            assert kwargs["username"] == "admin"
            assert kwargs["details"]["serial_number"] == 42

    @pytest.mark.asyncio
    async def test_crl_regenerate_emits_event(self):
        from api.admin.routes.certificates import regenerate_crls
        from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

        user = MagicMock(username="admin", roles=["admin"])
        ca = AsyncMock()
        ca.generate_all_crls = AsyncMock(
            return_value={"success": True, "crls": ["root.crl", "intermediate.crl"]}
        )
        rate_ok = (RateLimitStatus.ALLOWED, {"reset_at": 0})

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager", return_value=ca
        ), patch(
            "api.admin.routes.certificates.redis_rate_limiter.check_rate_limit",
            AsyncMock(return_value=rate_ok),
        ), patch(
            "api.admin.routes.certificates.audit_logger"
        ) as audit_mock:
            audit_mock.log_security_event = AsyncMock()
            await regenerate_crls(current_user=user)
            audit_mock.log_security_event.assert_awaited_once()
            kwargs = audit_mock.log_security_event.call_args.kwargs
            assert kwargs["event_type"] == "crl_regenerated"
            assert kwargs["severity"] == "medium"

    @pytest.mark.asyncio
    async def test_ca_backup_emits_critical_event(self):
        from fastapi import Response

        from api.admin.routes.certificates import BackupCARequest, backup_ca_keys
        from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

        req = BackupCARequest()
        user = MagicMock(username="admin", roles=["admin"])
        resp = Response()
        ca = AsyncMock()
        ca.backup_ca_keys = AsyncMock(
            return_value={
                "success": True,
                "backup_path": "/var/backups/ca-1.tar",
                "timestamp": "2026-01-01T00:00:00",
                "included": ["root_ca", "intermediate_ca"],
            }
        )
        rate_ok = (RateLimitStatus.ALLOWED, {"reset_at": 0})

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager", return_value=ca
        ), patch(
            "api.admin.routes.certificates.redis_rate_limiter.check_rate_limit",
            AsyncMock(return_value=rate_ok),
        ), patch(
            "api.admin.routes.certificates.audit_logger"
        ) as audit_mock:
            audit_mock.log_security_event = AsyncMock()
            await backup_ca_keys(req, response=resp, current_user=user)
            audit_mock.log_security_event.assert_awaited_once()
            kwargs = audit_mock.log_security_event.call_args.kwargs
            assert kwargs["event_type"] == "ca_backup_created"
            assert kwargs["severity"] == "critical"

    @pytest.mark.asyncio
    async def test_ca_restore_emits_critical_event(self):
        from api.admin.routes.certificates import restore_ca_backup
        from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

        user = MagicMock(username="admin", roles=["admin"])
        ca = AsyncMock()
        ca.restore_ca_keys = AsyncMock(
            return_value={"success": True, "restored": ["root_ca"]}
        )
        rate_ok = (RateLimitStatus.ALLOWED, {"reset_at": 0})

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager", return_value=ca
        ), patch(
            "api.admin.routes.certificates.redis_rate_limiter.check_rate_limit",
            AsyncMock(return_value=rate_ok),
        ), patch(
            "api.admin.routes.certificates.audit_logger"
        ) as audit_mock:
            audit_mock.log_security_event = AsyncMock()
            await restore_ca_backup(backup_id="backup-2026", current_user=user)
            audit_mock.log_security_event.assert_awaited_once()
            kwargs = audit_mock.log_security_event.call_args.kwargs
            assert kwargs["event_type"] == "ca_restored"
            assert kwargs["severity"] == "critical"


class TestResponseShapes:

    def test_issue_response_serialises(self):
        resp = IssueCustomCertResponse(
            serial_number="42",
            fingerprint_sha256="a" * 64,
            expiry_date=datetime(2027, 1, 1, tzinfo=UTC),
            cert_pem="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
            key_pem="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
            common_name="example.com",
            download_url="/admin/api/certificates/custom/42/download",
        )
        d = resp.model_dump()
        assert d["success"] is True
        assert "key_pem" in d

    def test_sign_csr_response_has_no_key(self):
        resp = SignCSRResponse(
            serial_number="42",
            fingerprint_sha256="b" * 64,
            expiry_date=datetime(2027, 1, 1, tzinfo=UTC),
            cert_pem="-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
            common_name="example.com",
            download_url="/admin/api/certificates/custom/42/download",
        )
        d = resp.model_dump()
        assert "key_pem" not in d


def _make_self_signed(
    *,
    common_name: str | None = "self.example.com",
    san_domains: list[str] | None = None,
    san_ips: list[str] | None = None,
    key_size: int = 2048,
    days_valid: int = 30,
    days_until_valid: int = 0,
    is_ca: bool = False,
    issuer_cn: str | None = None,
) -> tuple[bytes, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name_attrs = []
    if common_name is not None:
        name_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    subject = x509.Name(name_attrs)
    issuer_attrs = (
        [x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]
        if issuer_cn is not None
        else name_attrs
    )
    issuer = x509.Name(issuer_attrs)

    not_before = datetime.now(UTC) + timedelta(days=days_until_valid)
    not_after = not_before + timedelta(days=days_valid)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )

    if is_ca:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )

    if san_domains or san_ips:
        san_entries: list = []
        for d in san_domains or []:
            san_entries.append(x509.DNSName(d))
        for ip in san_ips or []:
            from ipaddress import ip_address as _ip_addr

            san_entries.append(x509.IPAddress(_ip_addr(ip)))
        builder = builder.add_extension(
            x509.SubjectAlternativeName(san_entries), critical=False
        )

    cert = builder.sign(key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM)
    return pem, key


class TestSignSelfSignedCert:

    @pytest.fixture
    def ca_with_real_intermediate(self, tmp_path):
        from api.certificates.internal_ca import InternalCAManager

        manager = InternalCAManager()
        manager.ca_dir = tmp_path
        manager.intermediate_ca_cert = tmp_path / "intermediate_ca.crt"
        manager.intermediate_ca_key = tmp_path / "intermediate_ca.key"
        manager.cert_db = tmp_path / "issued_certs.json"

        int_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        int_subj = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "GADNET Test Intermediate CA")]
        )
        now = datetime.now(UTC)
        int_cert = (
            x509.CertificateBuilder()
            .subject_name(int_subj)
            .issuer_name(int_subj)
            .public_key(int_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True
            )
            .sign(int_key, hashes.SHA256())
        )
        manager.intermediate_ca_cert.write_bytes(
            int_cert.public_bytes(serialization.Encoding.PEM)
        )
        manager.intermediate_ca_key.write_bytes(
            int_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

        manager.ensure_ca_infrastructure = AsyncMock(return_value={"success": True})
        manager._get_next_serial_number = AsyncMock(return_value=54321)
        manager._record_issued_certificate = MagicMock()
        manager._load_private_key_with_migration = (
            lambda path: serialization.load_pem_private_key(
                path.read_bytes(), password=None
            )
        )
        manager._get_cdp_extension = lambda _name: x509.CRLDistributionPoints(
            [
                x509.DistributionPoint(
                    full_name=[
                        x509.UniformResourceIdentifier("http://test/intermediate.crl")
                    ],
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
                        x509.UniformResourceIdentifier("http://test/intermediate.crt"),
                    )
                ]
            )
        )
        return manager

    @pytest.mark.asyncio
    async def test_signs_valid_self_signed(self, ca_with_real_intermediate):
        manager = ca_with_real_intermediate
        cert_pem, _key = _make_self_signed(
            common_name="nas.lan",
            san_domains=["nas.lan", "alt.lan"],
            san_ips=["192.168.1.10"],
        )

        result = await manager.sign_self_signed_cert(
            cert_pem.decode(), validity_days=47
        )
        assert result["success"] is True, result
        assert result["common_name"] == "nas.lan"
        assert result["serial_number"] == 54321
        assert result["certificate"].count("BEGIN CERTIFICATE") == 2

        manager._record_issued_certificate.assert_called_once()
        recorded = manager._record_issued_certificate.call_args[0][1]
        assert recorded["certificate_type"] == "local_imported"
        assert recorded["common_name"] == "nas.lan"
        assert "192.168.1.10" in recorded["san_ips"]

    @pytest.mark.asyncio
    async def test_rejects_malformed_pem(self, ca_with_real_intermediate):
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            "not a certificate", validity_days=30
        )
        assert result["success"] is False
        assert any("Malformed" in e for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_non_self_signed(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(
            common_name="leaf.example.com",
            issuer_cn="Some Other Issuer",
        )
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("not self-signed" in e.lower() for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_ca_certificate(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(
            common_name="fake-ca.example.com",
            is_ca=True,
        )
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("CA" in e for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_expired_cert(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(
            common_name="expired.example.com",
            days_until_valid=-30,
            days_valid=10,
        )
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("expired" in e.lower() for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_not_yet_valid(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(
            common_name="future.example.com",
            days_until_valid=30,
            days_valid=10,
        )
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("not yet valid" in e.lower() for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_weak_rsa_key(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(common_name="weak.example.com", key_size=1024)
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=30
        )
        assert result["success"] is False
        assert any("too weak" in e.lower() for e in result["errors"])

    @pytest.mark.asyncio
    async def test_rejects_tampered_signature(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(common_name="tampered.example.com")
        text = cert_pem.decode()
        body_lines = text.split("\n")
        for idx, line in enumerate(body_lines):
            if line and not line.startswith("-----"):
                mid = len(line) // 2
                old = line[mid]
                new = "B" if old != "B" else "C"
                body_lines[idx] = line[:mid] + new + line[mid + 1 :]
                break
        tampered = "\n".join(body_lines)
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            tampered, validity_days=30
        )
        assert result["success"] is False
        assert any(
            ("malformed" in e.lower() or "verification" in e.lower())
            for e in result["errors"]
        )

    @pytest.mark.asyncio
    async def test_falls_back_to_san_when_cn_missing(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(common_name=None, san_domains=["from-san.lan"])
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=30
        )
        assert result["success"] is True
        assert result["common_name"] == "from-san.lan"

    @pytest.mark.asyncio
    async def test_validity_clamped(self, ca_with_real_intermediate):
        cert_pem, _ = _make_self_signed(common_name="clamped.example.com")
        result = await ca_with_real_intermediate.sign_self_signed_cert(
            cert_pem.decode(), validity_days=500
        )
        assert result["success"] is True
        expiry = datetime.fromisoformat(result["expiry_date"])
        assert (expiry - datetime.now(UTC)).days <= 100
