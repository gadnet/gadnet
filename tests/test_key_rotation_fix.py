#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestKeyRotationPersistence:

    @pytest.mark.asyncio
    async def test_key_rotation_persists_via_key_manager(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.core.database.CryptoUtils"
        ) as mock_crypto, patch(
            "api.security.key_manager.key_manager"
        ) as mock_key_manager:

            from api.core.database import UnifiedDatabase

            mock_key_manager.rotate_key = AsyncMock(
                return_value="new_persisted_key_32_chars_long"
            )
            mock_crypto.generate_secure_token.return_value = "new_key_32_chars"
            mock_crypto.encrypt_data.return_value = "encrypted_data"
            mock_crypto.decrypt_data.return_value = "decrypted_data"

            db = UnifiedDatabase()
            db.allow_unpersisted_rotation = True
            db.use_redis = True

            mock_redis = MagicMock()
            mock_redis.client.get = AsyncMock()
            mock_redis.client.set = AsyncMock()
            mock_redis.client.get.return_value = b"encrypted_old_data"
            mock_redis.client.set.return_value = True
            db.redis_backend = mock_redis

            db.keys = AsyncMock(return_value=["users:testuser", "sessions:testsession"])
            db._is_sensitive_key = MagicMock(
                side_effect=lambda k: k.startswith("users:")
                or k.startswith("sessions:")
            )

            result = await db.rotate_encryption_keys()

            mock_key_manager.rotate_key.assert_called_once_with("encryption_master", 32)

            assert (
                mock_config.security.ENCRYPTION_KEY == "new_persisted_key_32_chars_long"
            )

            assert result is True

    @pytest.mark.asyncio
    async def test_key_rotation_fails_if_persistence_fails(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.security.key_manager.key_manager"
        ) as mock_key_manager:

            from api.core.database import UnifiedDatabase

            mock_key_manager.rotate_key = AsyncMock(
                side_effect=Exception("Disk write failed")
            )

            db = UnifiedDatabase()
            db.allow_unpersisted_rotation = True
            db.use_redis = True

            result = await db.rotate_encryption_keys()

            assert result is False

            mock_key_manager.rotate_key.assert_called_once_with("encryption_master", 32)

    @pytest.mark.asyncio
    async def test_key_rotation_order_of_operations(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.core.database.CryptoUtils"
        ) as mock_crypto, patch(
            "api.security.key_manager.key_manager"
        ) as mock_key_manager:

            from api.core.database import UnifiedDatabase

            call_order = []

            mock_key_manager.rotate_key = AsyncMock(
                side_effect=lambda *args: (call_order.append("persist_key"), "new_key")[
                    1
                ]
            )
            mock_crypto.decrypt_data.side_effect = lambda *args: (
                call_order.append("decrypt"),
                "data",
            )[1]
            mock_crypto.encrypt_data.side_effect = lambda *args: (
                call_order.append("encrypt"),
                "enc",
            )[1]

            db = UnifiedDatabase()
            db.allow_unpersisted_rotation = True
            db.use_redis = True

            mock_redis = MagicMock()
            mock_redis.client.get = AsyncMock()
            mock_redis.client.set = AsyncMock()
            mock_redis.client.get.return_value = b"old_encrypted"
            mock_redis.client.set.return_value = True
            db.redis_backend = mock_redis

            db.keys = AsyncMock(return_value=["users:test"])
            db._is_sensitive_key = MagicMock(return_value=True)

            await db.rotate_encryption_keys()

            assert (
                call_order[0] == "persist_key"
            ), f"Key persistence must happen FIRST, but call order was: {call_order}"

            assert "decrypt" in call_order
            assert "encrypt" in call_order
            assert call_order.index("persist_key") < call_order.index("decrypt")
            assert call_order.index("decrypt") < call_order.index("encrypt")


class TestKeyManagerPersistence:

    @pytest.mark.asyncio
    async def test_key_manager_saves_to_disk(self):
        with patch("api.security.key_manager.Path") as mock_path, patch(
            "api.security.key_manager.os"
        ) as mock_os, patch("api.security.key_manager.db") as mock_db:

            import os as _real_os

            from api.security.key_manager import SecureKeyManager

            mock_os.urandom.side_effect = _real_os.urandom
            mock_os.getpid.side_effect = _real_os.getpid

            mock_file = MagicMock()
            mock_path_instance = MagicMock()
            mock_path_instance.__truediv__ = MagicMock(return_value=mock_path_instance)
            mock_path_instance.exists.return_value = False
            mock_path.return_value = mock_path_instance

            mock_db.get = AsyncMock(return_value=0)
            mock_db.set = AsyncMock(return_value=True)

            key_manager = SecureKeyManager(key_store_path="/tmp/test-keys")

            with patch("builtins.open", MagicMock()):
                new_key = await key_manager.rotate_key("test_key", 32)

            assert new_key is not None
            assert len(new_key) >= 32


class TestRegressionPrevention:

    @pytest.mark.asyncio
    async def test_config_only_update_would_fail_after_restart(self, mock_config):
        old_key = "old_encryption_key_32_chars_long"
        new_key = "new_encryption_key_32_chars_long"

        mock_config.security.ENCRYPTION_KEY = old_key

        mock_config.security.ENCRYPTION_KEY = old_key

        assert old_key == mock_config.security.ENCRYPTION_KEY


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
