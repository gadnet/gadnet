#!/usr/bin/env python3

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, mock_open, patch

import pytest


class TestGDPRBackupFileDeletion:

    @pytest.mark.asyncio
    async def test_find_user_files_discovers_all_patterns(self, tmp_path):
        from api.infrastructure.persistence.encrypted_file_backend import (
            EncryptedFileBackend,
        )

        backend = EncryptedFileBackend()

        layout = {
            "users": ["users_testuser.enc", "users_testuser2.enc"],
            "devices": ["devices_testuser_laptop.enc", "devices_other_laptop.enc"],
            "sessions": ["sessions_testuser_abc123.enc", "sessions_testusers_x.enc"],
        }
        for category, names in layout.items():
            (tmp_path / category).mkdir()
            for name in names:
                (tmp_path / category / name).write_bytes(b"ciphertext")
        (tmp_path / "README").write_text("not a category")

        with patch.object(backend, "data_dir", tmp_path):
            found_files = await backend.find_user_files("testuser")

        assert sorted(f.name for f in found_files) == [
            "devices_testuser_laptop.enc",
            "sessions_testuser_abc123.enc",
            "users_testuser.enc",
        ]

    @pytest.mark.asyncio
    async def test_delete_user_files_secure_overwrite(self):
        from api.infrastructure.persistence.encrypted_file_backend import (
            EncryptedFileBackend,
        )

        backend = EncryptedFileBackend()

        mock_file1 = MagicMock(spec=Path)
        mock_file1.stat.return_value.st_size = 1024
        mock_file1.__str__ = lambda self: "/data/users/users_testuser.enc"

        mock_file2 = MagicMock(spec=Path)
        mock_file2.stat.return_value.st_size = 2048
        mock_file2.__str__ = lambda self: "/data/devices/devices_testuser.enc"

        with patch.object(
            backend, "find_user_files", AsyncMock(return_value=[mock_file1, mock_file2])
        ), patch("builtins.open", mock_open()) as mock_file, patch(
            "secrets.token_bytes"
        ) as mock_token_bytes:

            mock_token_bytes.side_effect = [b"x" * 1024, b"y" * 2048]

            result = await backend.delete_user_files("testuser")

        assert mock_token_bytes.call_count == 2
        mock_token_bytes.assert_any_call(1024)
        mock_token_bytes.assert_any_call(2048)

        assert mock_file1.unlink.called
        assert mock_file2.unlink.called

        assert len(result["deleted_files"]) == 2
        assert result["total_size_deleted"] == 3072

    @pytest.mark.asyncio
    async def test_gdpr_erase_calls_backup_deletion(self):
        from api.infrastructure.gdpr.dsar import EraseMode, Subject, erase_subject

        subject = Subject(username="testuser", keys={"users:testuser"})
        file_result = {
            "deleted_files": ["/data/backup_testuser.enc"],
            "failed_deletions": [],
            "total_size_deleted": 5120,
            "timestamp": datetime.now(UTC).isoformat(),
        }

        async def _empty_key_batches(*_a, **_k):
            if False:
                yield []

        with patch("api.infrastructure.gdpr.dsar.db") as mock_db, patch(
            "api.infrastructure.persistence.encrypted_file_backend."
            "encrypted_file_backend"
        ) as mock_file_backend:
            mock_db.delete_confirmed = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.iter_confirmed_key_batches = _empty_key_batches
            mock_file_backend.delete_user_files = AsyncMock(return_value=file_result)

            result = await erase_subject(subject)

            mock_file_backend.delete_user_files.assert_awaited_once_with("testuser")
            assert result["deleted"] == ["users:testuser"]
            assert result["file_deletion"] == file_result
            assert result["complete"] is True

            mock_file_backend.delete_user_files.reset_mock()
            mock_db.transform_existing_records = AsyncMock(return_value=True)
            pseudo = await erase_subject(subject, mode=EraseMode.pseudonymize)
            mock_file_backend.delete_user_files.assert_not_awaited()
            assert pseudo["file_deletion"] is None

    @pytest.mark.asyncio
    async def test_gdpr_erase_handles_backup_deletion_errors(self):
        from api.infrastructure.gdpr.dsar import Subject, erase_subject

        subject = Subject(username="testuser", keys={"users:testuser"})

        async def _empty_key_batches(*_a, **_k):
            if False:
                yield []

        with patch("api.infrastructure.gdpr.dsar.db") as mock_db, patch(
            "api.infrastructure.persistence.encrypted_file_backend."
            "encrypted_file_backend"
        ) as mock_file_backend:
            mock_db.delete_confirmed = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_db.iter_confirmed_key_batches = _empty_key_batches

            mock_file_backend.delete_user_files = AsyncMock(
                return_value={
                    "deleted_files": ["/data/backup1.enc"],
                    "failed_deletions": [
                        {"file": "/data/backup2.enc", "error": "Permission denied"}
                    ],
                    "total_size_deleted": 1024,
                }
            )
            result = await erase_subject(subject)

            errors = result["file_deletion"]["failed_deletions"]
            assert any(
                "backup2.enc" in str(e) for e in errors
            ), f"Failed backup deletion not reported: {errors}"
            assert result["deleted"] == ["users:testuser"]
            assert result["complete"] is False

            mock_file_backend.delete_user_files = AsyncMock(
                side_effect=OSError("disk gone")
            )
            result = await erase_subject(subject)
            assert result["file_deletion"] == {
                "error": "File deletion could not be confirmed"
            }
            assert result["deleted"] == ["users:testuser"]


class TestBackupFilePatterns:

    @pytest.mark.asyncio
    async def test_all_user_data_patterns_included(self):
        from api.infrastructure.persistence.encrypted_file_backend import (
            EncryptedFileBackend,
        )

        backend = EncryptedFileBackend()

        captured_patterns = []

        def mock_glob(pattern):
            captured_patterns.append(pattern)
            return []

        mock_dir = MagicMock()
        mock_dir.is_dir.return_value = True
        mock_dir.glob = mock_glob

        with patch.object(backend, "data_dir") as mock_data_dir:
            mock_data_dir.iterdir.return_value = [mock_dir]

            await backend.find_user_files("testuser")

        pattern_str = "".join(captured_patterns)
        assert "users_testuser" in pattern_str
        assert "devices_testuser" in pattern_str
        assert "sessions_testuser" in pattern_str
        assert "webauthn_credentials_testuser" in pattern_str
        assert "api_key_testuser" in pattern_str
        assert "recovery_testuser" in pattern_str
        assert "admin_seed_testuser" in pattern_str
        assert "rate_limit_testuser" in pattern_str
        assert "cache_testuser" in pattern_str
        assert "backup_testuser" in pattern_str


class TestDataLossPrevention:

    @pytest.mark.asyncio
    async def test_deletion_creates_audit_trail(self):
        from api.infrastructure.persistence.encrypted_file_backend import (
            EncryptedFileBackend,
        )

        backend = EncryptedFileBackend()

        mock_file = MagicMock(spec=Path)
        mock_file.stat.return_value.st_size = 1024
        mock_file.__str__ = lambda self: "/data/test.enc"

        with patch.object(
            backend, "find_user_files", AsyncMock(return_value=[mock_file])
        ), patch("builtins.open", mock_open()), patch(
            "secrets.token_bytes", return_value=b"x" * 1024
        ):

            result = await backend.delete_user_files("testuser")

        assert result["username"] == "testuser"
        assert "timestamp" in result
        assert "deleted_files" in result
        assert "failed_deletions" in result
        assert "total_size_deleted" in result

        datetime.fromisoformat(result["timestamp"])


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
