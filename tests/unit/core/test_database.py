#!/usr/bin/env python3

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core.database import RedisBackend
from api.core.exceptions import SecurityError, StorageError


@pytest.fixture
def mock_crypto(mock_crypto_utils):
    return mock_crypto_utils


@pytest.fixture
def mock_config(mock_config):
    mock_config.database.REDIS_SENTINELS = []
    mock_config.database.REDIS_HOSTS = []
    mock_config.is_production = False
    return mock_config


@pytest.fixture
def mock_redis(mock_redis):
    for method, result in {
        "ping": True,
        "info": {"redis_version": "8.2.1", "aof_enabled": 1, "rdb_last_save_time": 1},
        "scan": (0, []),
        "keys": [],
        "sadd": 0,
        "srem": 0,
        "smembers": set(),
        "sismember": False,
        "config_set": True,
    }.items():
        setattr(mock_redis, method, AsyncMock(return_value=result))
    return mock_redis


class TestRedisBackend:

    def test_init_creates_client_none(self):
        backend = RedisBackend()

        assert backend.client is None
        assert backend.pool is None
        assert backend._initialized is False
        assert backend._sentinel_client is None
        assert backend._redis_instances == []

    @pytest.mark.asyncio
    async def test_connect_single_instance_success(self, mock_redis, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.aioredis.Redis", return_value=mock_redis):
                backend = RedisBackend()
                await backend._connect()

                assert backend._initialized is True
                assert backend.client is not None

    @pytest.mark.asyncio
    async def test_connect_failure_raises_exception(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config):
            with patch(
                "api.core.database.aioredis.Redis",
                side_effect=ConnectionError("Redis unavailable"),
            ):
                backend = RedisBackend()

                with pytest.raises(ConnectionError):
                    await backend._connect_single_instance()

    @pytest.mark.asyncio
    async def test_connect_only_once(self, mock_redis, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config):
            with patch(
                "api.core.database.aioredis.Redis", return_value=mock_redis
            ) as mock_redis_class:
                backend = RedisBackend()

                await backend._connect()
                await backend._connect()

                assert mock_redis_class.call_count == 1

    @pytest.mark.asyncio
    async def test_get_existing_key_returns_value(self, mock_redis, mock_config):
        test_data = {"user": "testuser", "role": "admin"}
        mock_redis.get.return_value = json.dumps(test_data)

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.get("test_key")

            assert result == test_data
            mock_redis.get.assert_called_once_with("test_key")

    @pytest.mark.asyncio
    async def test_get_missing_key_returns_none(self, mock_redis, mock_config):
        mock_redis.get.return_value = None

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.get("missing_key")

            assert result is None
            mock_redis.get.assert_called_once_with("missing_key")

    @pytest.mark.asyncio
    async def test_get_with_decryption_success(
        self, mock_redis, mock_config, mock_crypto
    ):
        encrypted_data = b"encrypted_data_bytes"
        decrypted_json = '{"password": "secret123"}'

        mock_redis.get.return_value = encrypted_data
        mock_crypto.decrypt_data.return_value = decrypted_json

        mock_config.security.ENCRYPT_REDIS_DATA = True

        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.CryptoUtils", mock_crypto):
                backend = RedisBackend()
                backend.client = mock_redis
                backend._initialized = True

                result = await backend.get("password:testuser")

                mock_crypto.decrypt_data.assert_called_once_with(
                    encrypted_data, meta_out={}
                )
                assert result == {"password": "secret123"}

    @pytest.mark.asyncio
    async def test_get_decryption_failure_raises_security_error_production(
        self, mock_redis, mock_config, mock_crypto
    ):
        mock_redis.get.return_value = b"encrypted_corrupted_data"
        mock_crypto.decrypt_data.side_effect = Exception("Decryption failed")

        mock_config.is_production = True
        mock_config.security.ENCRYPT_REDIS_DATA = True

        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.CryptoUtils", mock_crypto):
                with patch("api.core.database.get_module_logger"):
                    backend = RedisBackend()
                    backend.client = mock_redis
                    backend._initialized = True
                    backend._log_encryption_failure = AsyncMock()

                    with pytest.raises(
                        SecurityError, match="Cannot decrypt sensitive data"
                    ):
                        await backend.get("users:testuser")

    @pytest.mark.asyncio
    async def test_get_decryption_failure_raises_storage_error_development(
        self, mock_redis, mock_config, mock_crypto
    ):
        mock_redis.get.return_value = b"encrypted_corrupted_data"
        mock_crypto.decrypt_data.side_effect = Exception("Decryption failed")

        mock_config.is_production = False
        mock_config.security.ENCRYPT_REDIS_DATA = True

        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.CryptoUtils", mock_crypto):
                with patch("api.core.database.get_module_logger"):
                    backend = RedisBackend()
                    backend.client = mock_redis
                    backend._initialized = True
                    backend._log_encryption_failure = AsyncMock()

                    with pytest.raises(
                        StorageError, match="Cannot decrypt sensitive data"
                    ):
                        await backend.get("users:testuser")

    @pytest.mark.asyncio
    async def test_set_value_success(self, mock_redis, mock_config):
        test_data = {"user": "testuser"}
        mock_redis.set.return_value = True

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.set("test_key", test_data)

            assert result is True
            mock_redis.set.assert_called_once()
            call_args = mock_redis.set.call_args[0]
            assert call_args[0] == "test_key"
            assert json.loads(call_args[1]) == test_data

    @pytest.mark.asyncio
    async def test_set_with_expiration(self, mock_redis, mock_config):
        test_data = {"temp": "data"}
        mock_redis.set.return_value = True

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.set("temp_key", test_data, expire=3600)

            assert result is True
            call_kwargs = mock_redis.set.call_args[1]
            assert call_kwargs.get("ex") == 3600

    @pytest.mark.asyncio
    async def test_set_with_encryption_success(
        self, mock_redis, mock_config, mock_crypto
    ):
        test_data = {"password": "secret123"}
        encrypted_bytes = b"encrypted_password_data"

        mock_redis.set.return_value = True
        mock_crypto.encrypt_data.return_value = encrypted_bytes

        mock_config.security.ENCRYPT_REDIS_DATA = True

        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.CryptoUtils", mock_crypto):
                backend = RedisBackend()
                backend.client = mock_redis
                backend._initialized = True

                result = await backend.set("password:testuser", test_data)

                mock_crypto.encrypt_data.assert_called_once()
                assert result is True

                call_args = mock_redis.set.call_args[0]
                assert call_args[1] == encrypted_bytes

    @pytest.mark.asyncio
    async def test_set_encryption_failure_raises_security_error_production(
        self, mock_redis, mock_config, mock_crypto
    ):
        test_data = {"password": "secret"}
        mock_crypto.encrypt_data.side_effect = Exception("Encryption failed")

        mock_config.is_production = True
        mock_config.security.ENCRYPT_REDIS_DATA = True

        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.CryptoUtils", mock_crypto):
                with patch("api.core.database.get_module_logger"):
                    backend = RedisBackend()
                    backend.client = mock_redis
                    backend._initialized = True
                    backend._log_encryption_failure = AsyncMock()

                    with pytest.raises(
                        SecurityError, match="Cannot encrypt sensitive data"
                    ):
                        await backend.set("users:testuser", test_data)

    @pytest.mark.asyncio
    async def test_set_encryption_failure_development(
        self, mock_redis, mock_config, mock_crypto
    ):
        test_data = {"password": "secret"}
        mock_crypto.encrypt_data.side_effect = Exception("Encryption failed")

        mock_config.is_production = False
        mock_config.security.ENCRYPT_REDIS_DATA = True

        with patch("api.core.database.get_config", return_value=mock_config):
            with patch("api.core.database.CryptoUtils", mock_crypto):
                with patch("api.core.database.get_module_logger"):
                    backend = RedisBackend()
                    backend.client = mock_redis
                    backend._initialized = True
                    backend._log_encryption_failure = AsyncMock()

                    with pytest.raises(
                        SecurityError, match="Failed to encrypt sensitive data"
                    ):
                        await backend.set("users:testuser", test_data)

    @pytest.mark.asyncio
    async def test_delete_existing_key(self, mock_redis, mock_config):
        mock_redis.delete.return_value = 1

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.delete("test_key")

            assert result is True
            mock_redis.delete.assert_called_once_with("test_key")

    @pytest.mark.asyncio
    async def test_delete_missing_key(self, mock_redis, mock_config):
        mock_redis.delete.return_value = 0

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.delete("missing_key")

            assert result is False
            mock_redis.delete.assert_called_once_with("missing_key")

    @pytest.mark.asyncio
    async def test_exists_key_true(self, mock_redis, mock_config):
        mock_redis.exists.return_value = 1

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.exists("test_key")

            assert result is True
            mock_redis.exists.assert_called_once_with("test_key")

    @pytest.mark.asyncio
    async def test_exists_key_false(self, mock_redis, mock_config):
        mock_redis.exists.return_value = 0

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.exists("missing_key")

            assert result is False
            mock_redis.exists.assert_called_once_with("missing_key")

    @pytest.mark.asyncio
    async def test_keys_pattern_matching(self, mock_redis, mock_config):
        mock_redis.scan.return_value = (0, ["user:1", "user:2", "user:3"])

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.keys("user:*")

            assert result == ["user:1", "user:2", "user:3"]
            assert mock_redis.scan.await_args.kwargs["match"] == "user:*"
            mock_redis.keys.assert_not_called()

    @pytest.mark.asyncio
    async def test_keys_no_matches_returns_empty_list(self, mock_redis, mock_config):
        mock_redis.scan.return_value = (0, [])

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.keys("nonexistent:*")

            assert result == []
            assert mock_redis.scan.await_args.kwargs["match"] == "nonexistent:*"
            mock_redis.keys.assert_not_called()

    def test_is_sensitive_key_detects_password(self):
        backend = RedisBackend()

        assert backend._is_sensitive_key("password:user123") is True

    def test_is_sensitive_key_detects_token(self):
        backend = RedisBackend()

        assert backend._is_sensitive_key("token:abc123") is True
        assert backend._is_sensitive_key("refresh_token:user") is True

    def test_is_sensitive_key_detects_secret(self):
        backend = RedisBackend()

        assert backend._is_sensitive_key("api_key:abc123") is True
        assert backend._is_sensitive_key("private_key:server") is True

    def test_is_sensitive_key_detects_webauthn(self):
        backend = RedisBackend()

        assert backend._is_sensitive_key("webauthn_challenge:xyz") is True

    def test_is_sensitive_key_detects_session(self):
        backend = RedisBackend()

        assert backend._is_sensitive_key("session:abc123") is True
        assert backend._is_sensitive_key("device_session:user") is True

    def test_is_sensitive_key_non_sensitive(self):
        backend = RedisBackend()

        assert backend._is_sensitive_key("cache:users") is False
        assert backend._is_sensitive_key("config:app") is False
        assert backend._is_sensitive_key("stats:daily") is False
        assert backend._is_sensitive_key("metrics:cpu") is False

    def test_get_encryption_level_high(self):
        backend = RedisBackend()

        assert backend._get_encryption_level("webauthn_challenge:xyz") == "high"
        assert backend._get_encryption_level("csrf_token:abc") == "high"
        assert backend._get_encryption_level("security_threat:123") == "high"

    def test_get_encryption_level_medium(self):
        backend = RedisBackend()

        assert backend._get_encryption_level("device_session:abc") == "medium"
        assert backend._get_encryption_level("user_device_binding:xyz") == "medium"
        assert backend._get_encryption_level("failed_attempts:user") == "medium"

    def test_get_encryption_level_critical(self):
        backend = RedisBackend()

        assert backend._get_encryption_level("users:123") == "critical"
        assert backend._get_encryption_level("session:abc") == "critical"
        assert backend._get_encryption_level("private_key:server") == "critical"
        assert backend._get_encryption_level("api_key:app") == "critical"

    def test_get_encryption_level_low(self):
        backend = RedisBackend()

        assert backend._get_encryption_level("cache:data") == "low"
        assert backend._get_encryption_level("config:setting") == "low"

    @pytest.mark.asyncio
    async def test_sadd_adds_members_to_set(self, mock_redis, mock_config):
        mock_redis.sadd.return_value = 2

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.sadd("test_set", "member1", "member2")

            assert result == 2
            mock_redis.sadd.assert_called_once_with("test_set", "member1", "member2")

    @pytest.mark.asyncio
    async def test_srem_removes_members_from_set(self, mock_redis, mock_config):
        mock_redis.srem.return_value = 1

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.srem("test_set", "member1")

            assert result == 1
            mock_redis.srem.assert_called_once_with("test_set", "member1")

    @pytest.mark.asyncio
    async def test_smembers_returns_set_members(self, mock_redis, mock_config):
        mock_redis.smembers.return_value = {"member1", "member2", "member3"}

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.smembers("test_set")

            assert result == {"member1", "member2", "member3"}
            mock_redis.smembers.assert_called_once_with("test_set")

    @pytest.mark.asyncio
    async def test_sismember_checks_membership(self, mock_redis, mock_config):
        mock_redis.sismember.return_value = True

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.sismember("test_set", "member1")

            assert result is True
            mock_redis.sismember.assert_called_once_with("test_set", "member1")

    @pytest.mark.asyncio
    async def test_pipeline_operations_executes_batch(self, mock_redis, mock_config):
        operations = [
            {"method": "set", "args": ["key1", "value1"]},
            {"method": "set", "args": ["key2", "value2"]},
            {"method": "get", "args": ["key1"]},
        ]

        mock_pipeline = MagicMock()
        mock_pipeline.execute = AsyncMock(return_value=[True, True, "value1"])
        mock_pipeline.set = MagicMock(return_value=mock_pipeline)
        mock_pipeline.get = MagicMock(return_value=mock_pipeline)

        mock_redis.pipeline.return_value = mock_pipeline

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.pipeline_operations(operations)

            assert len(result) == 3
            assert result == [True, True, "value1"]
            mock_redis.pipeline.assert_called_once()
            assert mock_pipeline.set.call_count == 2
            assert mock_pipeline.get.call_count == 1

    @pytest.mark.asyncio
    async def test_delete_pattern_success(self, mock_redis, mock_config):
        mock_redis.scan.return_value = (0, [b"user:1", b"user:2"])
        mock_redis.delete.return_value = 2

        with patch("api.core.database.get_config", return_value=mock_config):
            backend = RedisBackend()
            backend.client = mock_redis
            backend._initialized = True

            result = await backend.delete_pattern("user:*")

            assert result == 2
            assert mock_redis.scan.await_args.kwargs["match"] == "user:*"
            mock_redis.keys.assert_not_called()
            mock_redis.delete.assert_called_once()


class TestUnifiedDatabaseEphemeralFallback:

    def _make_db(self, monkeypatch):
        from api.core.database import UnifiedDatabase

        db_inst = UnifiedDatabase()
        monkeypatch.setattr(
            db_inst, "_should_attempt_redis", AsyncMock(return_value=False)
        )
        db_inst.file_backend = None
        return db_inst

    @pytest.mark.asyncio
    async def test_get_returns_value_for_short_ttl_non_prefix_key(self, monkeypatch):
        db_inst = self._make_db(monkeypatch)
        key = "direct_passkey_challenge:test-id"
        payload = {"admin_username": "admin", "temp_user_uuid": "u-1"}

        assert await db_inst.set(key, payload, expire=300) is True
        assert await db_inst.get(key) == payload

    @pytest.mark.asyncio
    async def test_mget_returns_value_for_short_ttl_non_prefix_keys(self, monkeypatch):
        db_inst = self._make_db(monkeypatch)
        k1 = "session:abc"
        k2 = "csrf:xyz"
        v1 = {"user": "u1"}
        v2 = "token-abc"

        assert await db_inst.set(k1, v1, expire=600) is True
        assert await db_inst.set(k2, v2, expire=120) is True

        transient = "temporary:example"
        assert await db_inst.set(transient, "cached", expire=120) is True
        assert await db_inst.mget([k1, k2, transient, "missing:key"]) == [
            None,
            v2,
            "cached",
            None,
        ]
        assert await db_inst.get(k1) is None

    @pytest.mark.asyncio
    async def test_delete_purges_short_ttl_non_prefix_key(self, monkeypatch):
        db_inst = self._make_db(monkeypatch)
        key = "direct_passkey_challenge:test-id"

        assert await db_inst.set(key, {"v": 1}, expire=300) is True
        assert await db_inst.delete(key) is True
        assert await db_inst.get(key) is None

    @pytest.mark.asyncio
    async def test_exists_finds_short_ttl_non_prefix_key(self, monkeypatch):
        db_inst = self._make_db(monkeypatch)
        key = "rate_limit:1.2.3.4"

        assert await db_inst.set(key, 7, expire=60) is True
        assert await db_inst.exists(key) is True

    @pytest.mark.asyncio
    async def test_get_returns_none_for_unknown_key(self, monkeypatch):
        db_inst = self._make_db(monkeypatch)
        assert await db_inst.get("nothing:here") is None
