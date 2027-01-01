#!/usr/bin/env python3

import os
import time

os.environ.setdefault(
    "ZT_PIN_PEPPER", "test_pin_pepper_for_unit_testing_minimum_32_characters_long"
)

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.admin.routes.certificates import (
    BACKUP_ID_PATTERN,
    REVOKE_RATE_LIMIT_SECONDS,
    _read_ca_cert_status,
)

@pytest.fixture
def mock_admin_user():
    user = MagicMock()
    user.username = "test_admin"
    user.roles = ["admin"]
    return user


@pytest.fixture
def mock_regular_user():
    user = MagicMock()
    user.username = "regular_user"
    user.roles = ["user"]
    return user


@pytest.fixture
def mock_ca_manager():
    manager = AsyncMock()
    manager.root_ca_cert = MagicMock(spec=Path)
    manager.intermediate_ca_cert = MagicMock(spec=Path)
    return manager


@pytest.fixture
def sample_cert_list():
    return {
        "count": 3,
        "certificates": {
            "1001": {
                "common_name": "server.example.com",
                "certificate_type": "server",
                "status": "active",
                "issued_date": "2025-01-01T00:00:00+00:00",
                "expiry_date": "2027-01-01T00:00:00+00:00",
            },
            "1002": {
                "common_name": "client.example.com",
                "certificate_type": "client",
                "status": "active",
                "issued_date": "2025-06-01T00:00:00+00:00",
                "expiry_date": "2026-06-01T00:00:00+00:00",
            },
            "1003": {
                "common_name": "revoked.example.com",
                "certificate_type": "server",
                "status": "revoked",
                "issued_date": "2024-01-01T00:00:00+00:00",
                "expiry_date": "2026-01-01T00:00:00+00:00",
            },
        },
        "database_created": "2025-01-01T00:00:00+00:00",
        "last_updated": "2025-12-01T00:00:00+00:00",
    }


@pytest.fixture
def sample_backups():
    return [
        {
            "id": "backup-20250601",
            "timestamp": "2025-06-01T12:00:00+00:00",
            "created_at": "2025-06-01T12:00:00+00:00",
            "included": ["root_ca", "intermediate_ca"],
        },
        {
            "id": "backup-20250701",
            "timestamp": "2025-07-01T12:00:00+00:00",
            "created_at": "2025-07-01T12:00:00+00:00",
            "included": ["intermediate_ca"],
        },
    ]


@pytest.fixture(autouse=True)
def mock_global_rate_limiter():
    from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

    mock_status = RateLimitStatus.ALLOWED
    mock_info = {"remaining": 10, "reset_at": time.time() + 3600}

    with patch(
        "api.admin.routes.certificates.redis_rate_limiter.check_rate_limit",
        return_value=(mock_status, mock_info),
    ):
        yield


class TestReadCaCertStatus:

    @pytest.mark.asyncio
    async def test_cert_path_not_exists(self):
        mock_path = MagicMock(spec=Path)
        mock_path.exists.return_value = False

        result = await _read_ca_cert_status(mock_path, 90)
        assert result == {"exists": False}

    @pytest.mark.asyncio
    async def test_cert_read_error(self):
        mock_path = MagicMock(spec=Path)
        mock_path.exists.return_value = True

        with patch("api.admin.routes.certificates.aiofiles") as mock_aio:
            mock_file = AsyncMock()
            mock_file.read.side_effect = Exception("permission denied")
            mock_aio.open.return_value.__aenter__ = AsyncMock(return_value=mock_file)
            mock_aio.open.return_value.__aexit__ = AsyncMock(return_value=False)

            result = await _read_ca_cert_status(mock_path, 90)
            assert result["exists"] is True
            assert "error" in result

    @pytest.mark.asyncio
    async def test_healthy_cert(self):
        mock_path = MagicMock(spec=Path)
        mock_path.exists.return_value = True

        mock_cert = MagicMock()
        mock_cert.subject.rfc4514_string.return_value = "CN=Test Root CA"
        mock_cert.serial_number = 12345
        mock_cert.not_valid_before_utc = datetime.now(UTC) - timedelta(days=30)
        mock_cert.not_valid_after_utc = datetime.now(UTC) + timedelta(days=365)
        mock_cert.public_key.return_value.key_size = 4096
        mock_cert.signature_algorithm_oid._name = "sha256WithRSAEncryption"

        with (
            patch("api.admin.routes.certificates.aiofiles") as mock_aio,
            patch("api.admin.routes.certificates.x509") as mock_x509,
        ):
            mock_file = AsyncMock()
            mock_file.read = AsyncMock(return_value=b"PEM data")
            mock_aio.open.return_value.__aenter__ = AsyncMock(return_value=mock_file)
            mock_aio.open.return_value.__aexit__ = AsyncMock(return_value=False)
            mock_x509.load_pem_x509_certificate.return_value = mock_cert

            result = await _read_ca_cert_status(mock_path, 90)
            assert result["exists"] is True
            assert result["status"] == "healthy"
            assert result["days_remaining"] > 90
            assert result["key_size"] == 4096

    @pytest.mark.asyncio
    async def test_warning_cert(self):
        mock_path = MagicMock(spec=Path)
        mock_path.exists.return_value = True

        mock_cert = MagicMock()
        mock_cert.subject.rfc4514_string.return_value = "CN=Test CA"
        mock_cert.serial_number = 99999
        mock_cert.not_valid_before_utc = datetime.now(UTC) - timedelta(days=300)
        mock_cert.not_valid_after_utc = datetime.now(UTC) + timedelta(days=30)
        mock_cert.public_key.return_value.key_size = 2048
        mock_cert.signature_algorithm_oid._name = "sha256WithRSAEncryption"

        with (
            patch("api.admin.routes.certificates.aiofiles") as mock_aio,
            patch("api.admin.routes.certificates.x509") as mock_x509,
        ):
            mock_file = AsyncMock()
            mock_file.read = AsyncMock(return_value=b"PEM data")
            mock_aio.open.return_value.__aenter__ = AsyncMock(return_value=mock_file)
            mock_aio.open.return_value.__aexit__ = AsyncMock(return_value=False)
            mock_x509.load_pem_x509_certificate.return_value = mock_cert

            result = await _read_ca_cert_status(mock_path, 90)
            assert result["status"] == "warning"

    @pytest.mark.asyncio
    async def test_expired_cert(self):
        mock_path = MagicMock(spec=Path)
        mock_path.exists.return_value = True

        mock_cert = MagicMock()
        mock_cert.subject.rfc4514_string.return_value = "CN=Expired CA"
        mock_cert.serial_number = 11111
        mock_cert.not_valid_before_utc = datetime.now(UTC) - timedelta(days=400)
        mock_cert.not_valid_after_utc = datetime.now(UTC) - timedelta(days=5)
        mock_cert.public_key.return_value.key_size = 2048
        mock_cert.signature_algorithm_oid._name = "sha256WithRSAEncryption"

        with (
            patch("api.admin.routes.certificates.aiofiles") as mock_aio,
            patch("api.admin.routes.certificates.x509") as mock_x509,
        ):
            mock_file = AsyncMock()
            mock_file.read = AsyncMock(return_value=b"PEM data")
            mock_aio.open.return_value.__aenter__ = AsyncMock(return_value=mock_file)
            mock_aio.open.return_value.__aexit__ = AsyncMock(return_value=False)
            mock_x509.load_pem_x509_certificate.return_value = mock_cert

            result = await _read_ca_cert_status(mock_path, 90)
            assert result["status"] == "expired"
            assert result["days_remaining"] < 0


class TestGetCaStatus:

    @pytest.mark.asyncio
    async def test_ca_status_with_both_certs(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import get_ca_status

        mock_ca_manager.root_ca_cert.exists.return_value = True
        mock_ca_manager.intermediate_ca_cert.exists.return_value = True
        mock_ca_manager.list_certificates.return_value = {"count": 5}

        root_status = {"exists": True, "status": "healthy", "days_remaining": 365}
        inter_status = {"exists": True, "status": "healthy", "days_remaining": 200}

        with (
            patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=mock_ca_manager,
            ),
            patch(
                "api.admin.routes.certificates._read_ca_cert_status",
                new_callable=AsyncMock,
                side_effect=[root_status, inter_status],
            ),
        ):
            result = await get_ca_status.__wrapped__(current_user=mock_admin_user)

        assert result["root_ca"]["status"] == "healthy"
        assert result["intermediate_ca"]["status"] == "healthy"
        assert result["certificates_issued"] == 5
        assert result["infrastructure_ready"] is True

    @pytest.mark.asyncio
    async def test_ca_status_missing_root(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import get_ca_status

        root_status = {"exists": False}
        inter_status = {"exists": True, "status": "healthy", "days_remaining": 200}

        mock_ca_manager.list_certificates.return_value = {"count": 0}

        with (
            patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=mock_ca_manager,
            ),
            patch(
                "api.admin.routes.certificates._read_ca_cert_status",
                new_callable=AsyncMock,
                side_effect=[root_status, inter_status],
            ),
        ):
            result = await get_ca_status.__wrapped__(current_user=mock_admin_user)

        assert result["root_ca"]["exists"] is False
        assert result["infrastructure_ready"] is False


class TestListCertificates:

    @pytest.mark.asyncio
    async def test_list_all_certificates(
        self, mock_ca_manager, mock_admin_user, sample_cert_list
    ):
        from api.admin.routes.certificates import list_certificates

        mock_ca_manager.list_certificates.return_value = sample_cert_list

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_certificates.__wrapped__(
                status_filter=None,
                cert_type=None,
                limit=50,
                offset=0,
                current_user=mock_admin_user,
            )

        assert result["total"] == 3
        assert len(result["certificates"]) == 3

    @pytest.mark.asyncio
    async def test_list_filtered_by_status(
        self, mock_ca_manager, mock_admin_user, sample_cert_list
    ):
        from api.admin.routes.certificates import list_certificates

        mock_ca_manager.list_certificates.return_value = sample_cert_list

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_certificates.__wrapped__(
                status_filter="revoked",
                cert_type=None,
                limit=50,
                offset=0,
                current_user=mock_admin_user,
            )

        assert result["total"] == 1
        assert result["certificates"][0]["status"] == "revoked"

    @pytest.mark.asyncio
    async def test_list_filtered_by_type(
        self, mock_ca_manager, mock_admin_user, sample_cert_list
    ):
        from api.admin.routes.certificates import list_certificates

        mock_ca_manager.list_certificates.return_value = sample_cert_list

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_certificates.__wrapped__(
                status_filter=None,
                cert_type="client",
                limit=50,
                offset=0,
                current_user=mock_admin_user,
            )

        assert result["total"] == 1
        assert result["certificates"][0]["certificate_type"] == "client"

    @pytest.mark.asyncio
    async def test_list_with_pagination(
        self, mock_ca_manager, mock_admin_user, sample_cert_list
    ):
        from api.admin.routes.certificates import list_certificates

        mock_ca_manager.list_certificates.return_value = sample_cert_list

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_certificates.__wrapped__(
                status_filter=None,
                cert_type=None,
                limit=1,
                offset=0,
                current_user=mock_admin_user,
            )

        assert result["total"] == 3
        assert len(result["certificates"]) == 1
        assert result["limit"] == 1
        assert result["offset"] == 0

    @pytest.mark.asyncio
    async def test_list_empty_database(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import list_certificates

        mock_ca_manager.list_certificates.return_value = {
            "count": 0,
            "certificates": {},
        }

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_certificates.__wrapped__(
                status_filter=None,
                cert_type=None,
                limit=50,
                offset=0,
                current_user=mock_admin_user,
            )

        assert result["total"] == 0
        assert result["certificates"] == []


class TestRevokeCertificate:

    @pytest.mark.asyncio
    async def test_revoke_success(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        request = RevokeCertificateRequest(serial_number=1001, reason="key_compromise")
        mock_ca_manager.revoke_certificate.return_value = {"success": True}
        mock_ca_manager.generate_all_crls.return_value = {"success": True}

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await revoke_certificate.__wrapped__(
                request=request, current_user=mock_admin_user
            )

        assert result["message"] == "Certificate 1001 revoked successfully"
        mock_ca_manager.revoke_certificate.assert_called_once_with(
            serial_number=1001, reason="key_compromise"
        )

    @pytest.mark.asyncio
    async def test_revoke_rate_limited(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )
        from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

        request = RevokeCertificateRequest(serial_number=1002, reason="unspecified")

        mock_status = RateLimitStatus.BLOCKED
        mock_info = {"remaining": 0, "reset_at": time.time() + 60}

        with patch(
            "api.admin.routes.certificates.redis_rate_limiter.check_rate_limit",
            return_value=(mock_status, mock_info),
        ):
            with patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=mock_ca_manager,
            ):
                with pytest.raises(Exception) as exc_info:
                    await revoke_certificate.__wrapped__(
                        request=request, current_user=mock_admin_user
                    )
                assert exc_info.value.status_code == 429

    @pytest.mark.asyncio
    async def test_revoke_failure(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        request = RevokeCertificateRequest(serial_number=9999, reason="unspecified")
        mock_ca_manager.revoke_certificate.return_value = {
            "success": False,
            "error": "Certificate not found",
        }

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            with pytest.raises(Exception) as exc_info:
                await revoke_certificate.__wrapped__(
                    request=request, current_user=mock_admin_user
                )
            assert exc_info.value.status_code == 422

    @pytest.mark.asyncio
    async def test_revoke_ca_compromise_logs_warning(
        self, mock_ca_manager, mock_admin_user
    ):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        request = RevokeCertificateRequest(
            serial_number=1001, reason="ca_compromise", confirm_ca_compromise=True
        )
        mock_ca_manager.revoke_certificate.return_value = {"success": True}
        mock_ca_manager.generate_all_crls.return_value = {"success": True}

        with (
            patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=mock_ca_manager,
            ),
            patch("api.admin.routes.certificates.get_module_logger") as mock_logger,
        ):
            await revoke_certificate.__wrapped__(
                request=request, current_user=mock_admin_user
            )
            mock_logger.return_value.warning.assert_called_once()
            warning_msg = mock_logger.return_value.warning.call_args[0][0]
            assert "CA compromise" in warning_msg


class TestDeleteRoutesCaCompromiseGate:

    @pytest.mark.asyncio
    async def test_delete_local_ca_compromise_requires_confirmation(
        self, mock_admin_user
    ):
        from api.admin.routes.certificates import revoke_local_certificate
        from api.core.exceptions import HTTPValidationError

        issuer = MagicMock()
        issuer.revoke_and_cleanup = AsyncMock()
        with (
            patch(
                "api.admin.routes.certificates.get_local_cert_issuer",
                return_value=issuer,
            ),
            patch(
                "api.admin.routes.certificates._enforce_local_cert_rate_limit",
                AsyncMock(),
            ),
            pytest.raises(HTTPValidationError),
        ):
            await revoke_local_certificate(
                serial_number=1001,
                also_remove_dns_record=True,
                reason="ca_compromise",
                confirm_ca_compromise=False,
                current_user=mock_admin_user,
            )
        issuer.revoke_and_cleanup.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_delete_custom_ca_compromise_requires_confirmation(
        self, mock_admin_user
    ):
        from api.admin.routes.certificates import revoke_custom_certificate
        from api.core.exceptions import HTTPValidationError

        with (
            patch(
                "api.admin.routes.certificates._load_custom_cert_record",
                AsyncMock(return_value={"serial_number": "1001"}),
            ) as load,
            patch(
                "api.admin.routes.certificates._enforce_local_cert_rate_limit",
                AsyncMock(),
            ),
            pytest.raises(HTTPValidationError),
        ):
            await revoke_custom_certificate(
                serial_number=1001,
                also_remove_dns_record=True,
                reason="ca_compromise",
                confirm_ca_compromise=False,
                current_user=mock_admin_user,
            )
        load.assert_not_awaited()

    def test_gate_is_a_noop_for_other_reasons(self):
        from api.admin.routes.certificates import (
            _require_ca_compromise_confirmation,
        )

        _require_ca_compromise_confirmation(
            "superseded", False, username="a", serial_number=1
        )
        _require_ca_compromise_confirmation(
            "ca_compromise", True, username="a", serial_number=1
        )


class TestRegenerateCrls:

    @pytest.mark.asyncio
    async def test_crl_regeneration_success(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import regenerate_crls

        mock_ca_manager.generate_all_crls.return_value = {"success": True, "crls": 2}

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await regenerate_crls.__wrapped__(current_user=mock_admin_user)

        assert result["message"] == "CRLs regenerated successfully"

    @pytest.mark.asyncio
    async def test_crl_regeneration_failure(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import regenerate_crls

        mock_ca_manager.generate_all_crls.return_value = {
            "success": False,
            "errors": ["Root CA not available"],
        }

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            with pytest.raises(Exception) as exc_info:
                await regenerate_crls.__wrapped__(current_user=mock_admin_user)
            assert exc_info.value.status_code == 500


class TestBackupCA:

    @pytest.mark.asyncio
    async def test_backup_success(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import BackupCARequest, backup_ca_keys

        request = BackupCARequest(include_root=True, include_intermediate=True)
        mock_ca_manager.backup_ca_keys.return_value = {
            "success": True,
            "backup_path": "/var/gadnet/backups/ca_20250601.tar.gz.enc",
            "timestamp": "2025-06-01T12:00:00+00:00",
            "included": ["root_ca", "intermediate_ca"],
        }

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await backup_ca_keys.__wrapped__(
                request=request, response=MagicMock(), current_user=mock_admin_user
            )

        assert result["message"] == "CA backup created successfully"
        assert "backup_path" in result["data"]

    @pytest.mark.asyncio
    async def test_backup_failure(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import BackupCARequest, backup_ca_keys

        request = BackupCARequest(include_root=True, include_intermediate=True)
        mock_ca_manager.backup_ca_keys.return_value = {
            "success": False,
            "error": "Disk full",
        }

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            with pytest.raises(Exception) as exc_info:
                await backup_ca_keys.__wrapped__(
                    request=request, response=MagicMock(), current_user=mock_admin_user
                )
            assert exc_info.value.status_code == 500


class TestListBackups:

    @pytest.mark.asyncio
    async def test_list_backups(self, mock_ca_manager, mock_admin_user, sample_backups):
        from api.admin.routes.certificates import list_ca_backups

        mock_ca_manager.list_ca_backups.return_value = sample_backups

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_ca_backups.__wrapped__(current_user=mock_admin_user)

        assert result["count"] == 2
        assert len(result["backups"]) == 2

    @pytest.mark.asyncio
    async def test_list_backups_empty(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import list_ca_backups

        mock_ca_manager.list_ca_backups.return_value = []

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await list_ca_backups.__wrapped__(current_user=mock_admin_user)

        assert result["count"] == 0
        assert result["backups"] == []


class TestRestoreCA:

    @pytest.mark.asyncio
    async def test_restore_success(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import restore_ca_backup

        mock_ca_manager.restore_ca_keys.return_value = {"success": True}

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await restore_ca_backup.__wrapped__(
                backup_id="backup-20250601", current_user=mock_admin_user
            )

        assert result["message"] == "CA restored successfully from backup"
        mock_ca_manager.restore_ca_keys.assert_called_once_with("backup-20250601")

    @pytest.mark.asyncio
    async def test_restore_failure(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import restore_ca_backup

        mock_ca_manager.restore_ca_keys.return_value = {
            "success": False,
            "error": "Backup not found",
        }

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            with pytest.raises(Exception) as exc_info:
                await restore_ca_backup.__wrapped__(
                    backup_id="nonexistent", current_user=mock_admin_user
                )
            assert exc_info.value.status_code == 500


class TestExpirationStatus:

    @pytest.mark.asyncio
    async def test_expiration_status(self, mock_ca_manager, mock_admin_user):
        from api.admin.routes.certificates import get_expiration_status

        mock_ca_manager.root_ca_cert.exists.return_value = False
        mock_ca_manager.intermediate_ca_cert.exists.return_value = False

        local_cert = {
            "certificate_type": "local_server",
            "common_name": "nas.lan",
            "status": "active",
            "expiry_date": "2027-01-01T00:00:00Z",
        }
        mock_ca_manager.list_certificates.return_value = {
            "certificates": {
                "101": local_cert,
                "102": {**local_cert, "status": "revoked"},
            }
        }

        mock_monitor = MagicMock()
        mock_monitor.get_certificate_status = AsyncMock(
            return_value=[
                {
                    "name": "web-server",
                    "status": "valid",
                    "days_until_expiry": 180,
                    "type": "server",
                },
            ]
        )

        mock_module = MagicMock()
        mock_module.cert_expiration_monitor = mock_monitor

        with (
            patch(
                "api.admin.routes.certificates.get_internal_ca_manager",
                return_value=mock_ca_manager,
            ),
            patch.dict(
                "sys.modules", {"api.certificates.expiration_monitor": mock_module}
            ),
        ):
            result = await get_expiration_status.__wrapped__(
                current_user=mock_admin_user
            )

        assert len(result["certificates"]) >= 1
        assert result["certificates"][0]["name"] == "web-server"
        assert [row.get("serial_number") for row in result["certificates"]] == [
            None,
            "101",
        ]
        assert result["certificates"][1]["name"] == "nas.lan"


class TestPydanticModels:

    def test_revoke_request_valid_reasons(self):
        from api.admin.routes.certificates import RevokeCertificateRequest

        valid_reasons = [
            "unspecified",
            "key_compromise",
            "ca_compromise",
            "affiliation_changed",
            "superseded",
            "cessation_of_operation",
        ]
        for reason in valid_reasons:
            req = RevokeCertificateRequest(serial_number=1, reason=reason)
            assert req.reason == reason

    def test_revoke_request_invalid_reason(self):
        from pydantic import ValidationError

        from api.admin.routes.certificates import RevokeCertificateRequest

        with pytest.raises(ValidationError):
            RevokeCertificateRequest(serial_number=1, reason="invalid_reason")

    def test_revoke_request_default_reason(self):
        from api.admin.routes.certificates import RevokeCertificateRequest

        req = RevokeCertificateRequest(serial_number=1)
        assert req.reason == "unspecified"

    def test_backup_request_defaults(self):
        from api.admin.routes.certificates import BackupCARequest

        req = BackupCARequest()
        assert req.include_root is True
        assert req.include_intermediate is True

    def test_revoke_request_confirm_ca_compromise_default(self):
        from api.admin.routes.certificates import RevokeCertificateRequest

        req = RevokeCertificateRequest(serial_number=1, reason="ca_compromise")
        assert req.confirm_ca_compromise is False


class TestBackupIdValidation:

    def test_valid_backup_ids(self):
        valid_ids = [
            "backup-20250601",
            "ca_backup_2025.01.01",
            "my-backup-123",
            "BACKUP_V2",
            "simple",
        ]
        for backup_id in valid_ids:
            assert BACKUP_ID_PATTERN.match(
                backup_id
            ), f"Expected '{backup_id}' to be valid"

    def test_invalid_backup_ids(self):
        invalid_ids = [
            "../etc/passwd",
            "../../root/.ssh/id_rsa",
            "backup/../../secret",
            "backup id with spaces",
            "backup;rm -rf /",
            "",
        ]
        for backup_id in invalid_ids:
            assert not BACKUP_ID_PATTERN.match(
                backup_id
            ), f"Expected '{backup_id}' to be invalid"

    @pytest.mark.asyncio
    async def test_restore_rejects_path_traversal(
        self, mock_ca_manager, mock_admin_user
    ):
        from api.admin.routes.certificates import restore_ca_backup

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            with pytest.raises(Exception) as exc_info:
                await restore_ca_backup.__wrapped__(
                    backup_id="../etc/passwd", current_user=mock_admin_user
                )
            assert exc_info.value.status_code == 422
            assert "Invalid backup_id" in str(exc_info.value.detail)

    @pytest.mark.asyncio
    async def test_restore_accepts_valid_backup_id(
        self, mock_ca_manager, mock_admin_user
    ):
        from api.admin.routes.certificates import restore_ca_backup

        mock_ca_manager.restore_ca_keys.return_value = {"success": True}

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await restore_ca_backup.__wrapped__(
                backup_id="backup-20250601", current_user=mock_admin_user
            )

        assert result["message"] == "CA restored successfully from backup"


class TestCaCompromiseConfirmation:

    @pytest.mark.asyncio
    async def test_ca_compromise_without_confirmation_rejected(
        self, mock_ca_manager, mock_admin_user
    ):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        request = RevokeCertificateRequest(serial_number=1001, reason="ca_compromise")

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            with pytest.raises(Exception) as exc_info:
                await revoke_certificate.__wrapped__(
                    request=request, current_user=mock_admin_user
                )
            assert exc_info.value.status_code == 422
            assert "catastrophic" in str(exc_info.value.detail).lower()

    @pytest.mark.asyncio
    async def test_ca_compromise_with_confirmation_proceeds(
        self, mock_ca_manager, mock_admin_user
    ):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        request = RevokeCertificateRequest(
            serial_number=1001, reason="ca_compromise", confirm_ca_compromise=True
        )
        mock_ca_manager.revoke_certificate.return_value = {"success": True}
        mock_ca_manager.generate_all_crls.return_value = {"success": True}

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await revoke_certificate.__wrapped__(
                request=request, current_user=mock_admin_user
            )

        assert result["message"] == "Certificate 1001 revoked successfully"

    @pytest.mark.asyncio
    async def test_non_ca_compromise_ignores_confirm_field(
        self, mock_ca_manager, mock_admin_user
    ):
        from api.admin.routes.certificates import (
            RevokeCertificateRequest,
            revoke_certificate,
        )

        request = RevokeCertificateRequest(serial_number=1001, reason="key_compromise")
        mock_ca_manager.revoke_certificate.return_value = {"success": True}
        mock_ca_manager.generate_all_crls.return_value = {"success": True}

        with patch(
            "api.admin.routes.certificates.get_internal_ca_manager",
            return_value=mock_ca_manager,
        ):
            result = await revoke_certificate.__wrapped__(
                request=request, current_user=mock_admin_user
            )

        assert result["message"] == "Certificate 1001 revoked successfully"
