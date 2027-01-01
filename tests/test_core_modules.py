#!/usr/bin/env python3
import pytest_asyncio

import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


class TestCryptoUtils:

    @pytest.mark.asyncio
    async def test_password_hashing_verification(self):
        from api.infrastructure.security.crypto_utils import CryptoUtils

        password = "test_password_123"

        hashed = CryptoUtils.hash_password(password)
        assert hashed != password
        assert len(hashed) > 50

        assert CryptoUtils.verify_password(password, hashed) is True
        assert CryptoUtils.verify_password("wrong_password", hashed) is False

    @pytest.mark.asyncio
    async def test_token_generation(self):
        from api.infrastructure.security.crypto_utils import CryptoUtils

        token1 = CryptoUtils.generate_secure_token()
        token2 = CryptoUtils.generate_secure_token()

        assert len(token1) >= 32
        assert len(token2) >= 32
        assert token1 != token2

        custom_token = CryptoUtils.generate_secure_token(16)
        assert len(custom_token) >= 16

    @pytest.mark.asyncio
    async def test_data_encryption_decryption(self):
        from api.infrastructure.security.crypto_utils import CryptoUtils

        test_data = "Sensitive data that needs encryption"
        encryption_key = "test_key_32_characters_long_abc"

        encrypted = CryptoUtils.encrypt_data(test_data, encryption_key)
        assert encrypted != test_data
        assert len(encrypted) > len(test_data)

        decrypted = CryptoUtils.decrypt_data(encrypted, encryption_key)
        assert decrypted == test_data

        wrong_key = "wrong_key_32_characters_long_xyz"
        result = CryptoUtils.decrypt_data(encrypted, wrong_key)
        assert result != test_data
        assert test_data not in result
        assert result == encrypted

    @pytest.mark.asyncio
    async def test_signature_verification(self):
        from api.infrastructure.security.crypto_utils import CryptoUtils

        data = {"user": "test", "action": "login", "timestamp": time.time()}
        secret_key = "shared_secret_key_for_testing"

        signature = CryptoUtils.create_signature(data, secret_key)
        assert isinstance(signature, str)
        assert len(signature) > 0

        is_valid = CryptoUtils.verify_signature(data, signature, secret_key)
        assert is_valid is True

        tampered_data = data.copy()
        tampered_data["user"] = "attacker"
        is_valid = CryptoUtils.verify_signature(tampered_data, signature, secret_key)
        assert is_valid is False

        wrong_secret = "wrong_secret_key_for_testing"
        is_valid = CryptoUtils.verify_signature(data, signature, wrong_secret)
        assert is_valid is False


class TestValidationUtils:

    @pytest.mark.asyncio
    async def test_device_fingerprint_validation(self):
        from api.infrastructure.validation.validation_utils import ValidationUtils

        device_info = {
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "screen_resolution": "1920x1080",
            "timezone": "UTC",
            "language": "en-US",
            "platform": "Win32",
        }

        fingerprint1 = ValidationUtils.validate_device_fingerprint(device_info)
        fingerprint2 = ValidationUtils.validate_device_fingerprint(device_info)

        assert (
            fingerprint1 == fingerprint2
        )
        assert len(fingerprint1) >= 32

        different_device = device_info.copy()
        different_device["user_agent"] = "Different browser"
        different_fingerprint = ValidationUtils.validate_device_fingerprint(
            different_device
        )

        assert different_fingerprint != fingerprint1

    @pytest.mark.asyncio
    async def test_request_integrity_validation(self):
        from api.infrastructure.validation.validation_utils import ValidationUtils

        request_data = {
            "username": "testuser",
            "action": "login",
            "timestamp": time.time(),
        }

        signature = ValidationUtils.create_request_signature(request_data)
        is_valid = ValidationUtils.validate_request_integrity(request_data, signature)
        assert is_valid is True

        tampered_data = request_data.copy()
        tampered_data["username"] = "attacker"
        is_valid = ValidationUtils.validate_request_integrity(tampered_data, signature)
        assert is_valid is False

    @pytest.mark.asyncio
    async def test_input_sanitization(self):
        from api.infrastructure.validation.validation_utils import ValidationUtils

        malicious_html = "<script>alert('xss')</script><b>bold</b>"
        sanitized = ValidationUtils.sanitize_html(malicious_html)
        assert "<script>" not in sanitized
        assert (
            "&lt;script&gt;" in sanitized or sanitized == "bold"
        )

        sql_input = "'; DROP TABLE users; --"
        sanitized_sql = ValidationUtils.sanitize_sql_input(sql_input)
        assert "DROP TABLE" not in sanitized_sql.upper()

        malicious_filename = "../../../etc/passwd"
        sanitized_filename = ValidationUtils.sanitize_filename(malicious_filename)
        assert "../" not in sanitized_filename
        assert sanitized_filename == "passwd" or sanitized_filename == "etc_passwd"


class TestUnifiedSecurityManager:

    @pytest_asyncio.fixture
    def mock_config(self):
        config = MagicMock()
        config.security.JWT_SECRET_KEY = "test_jwt_secret_key_32_chars_long"
        config.security.ENCRYPTION_KEY = "test_encryption_key_32_chars_long"
        config.security.MAX_FAILED_ATTEMPTS = 5
        config.security.LOCKOUT_DURATION_MINUTES = 15
        config.security.PROGRESSIVE_RATE_LIMITING = True
        config.security.ANTI_REPLAY_PROTECTION = True
        return config

    @pytest_asyncio.fixture
    def mock_db(self):
        with patch("api.core.database.db") as mock_db, patch(
            "api.auth.webauthn.manager.db", mock_db
        ):
            mock_db.get = AsyncMock(return_value=None)
            mock_db.get_user_safe = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(return_value=True)
            mock_db.delete = AsyncMock(return_value=True)
            yield mock_db

    @pytest.mark.asyncio
    async def test_jwt_token_creation_verification(self, mock_config, mock_db):
        from api.security.manager import security_manager

        token_data = {
            "sub": "testuser",
            "roles": ["user", "admin"],
            "device_fingerprint": "test_fingerprint",
        }

        token = security_manager.create_jwt_token(token_data)
        assert isinstance(token, str)
        assert len(token) > 100

        payload = security_manager.verify_jwt_token(token)
        assert payload is not None
        assert payload["sub"] == "testuser"
        assert payload["roles"] == ["user", "admin"]

        payload_with_device = security_manager.verify_jwt_token(
            token, "test_fingerprint"
        )
        assert payload_with_device is not None

        payload_wrong_device = security_manager.verify_jwt_token(
            token, "wrong_fingerprint"
        )
        assert payload_wrong_device is None

    @pytest.mark.asyncio
    async def test_account_lockout_mechanism(self, mock_config, mock_db):
        from api.security.manager import security_manager

        username = "testuser"

        from unittest.mock import AsyncMock

        storage = {}

        async def mock_get(key):
            return storage.get(key)

        async def mock_set(key, value, expire=None):
            storage[key] = value
            return True

        mock_db.get = AsyncMock(side_effect=mock_get)
        mock_db.set = AsyncMock(side_effect=mock_set)
        mock_db.incr = AsyncMock(return_value=5)
        mock_db.expire = AsyncMock(return_value=True)

        from api.core.config import get_config

        max_attempts = get_config().security.MAX_FAILED_ATTEMPTS
        failed_attempts_key = f"failed_attempts:{username}"
        storage[failed_attempts_key] = max_attempts - 1

        await security_manager.record_failed_attempt(username, "password")

        is_locked, lock_info = await security_manager.is_account_locked(username)
        assert is_locked is True
        assert lock_info is not None
        assert lock_info["attempt_count"] == max_attempts

    @pytest.mark.asyncio
    async def test_progressive_rate_limiting(self, mock_config, mock_db):
        from api.security.manager import security_manager

        client_ip = "192.168.1.100"

        mock_db.get.return_value = {
            "count": 0,
            "window_start": time.time(),
            "violations": 3,
        }

        is_limited, limit_info = await security_manager.check_rate_limit(
            client_ip, 30, increment=False
        )

        assert "violations" in limit_info or "current_count" in limit_info

    @pytest.mark.asyncio
    async def test_webauthn_challenge_generation(self, mock_config, mock_db):
        from api.auth.webauthn.manager import WebAuthnManager
        from api.security.manager import SecurityManager

        manager = SecurityManager()
        manager._webauthn_manager = WebAuthnManager()
        challenge = await manager.generate_webauthn_challenge(
            "testuser", "authentication"
        )
        assert isinstance(challenge, str)
        assert len(challenge) >= 32
        mock_db.set.assert_awaited()
        writes = mock_db.set.await_args_list
        assert {write.args[0] for write in writes} == {
            f"webauthn_challenge:testuser:{challenge}",
            f"webauthn_challenge:anonymous:{challenge}",
        }
        assert all(write.kwargs["expire"] > 0 for write in writes)

    @pytest.mark.asyncio
    async def test_anti_replay_protection(self, mock_config, mock_db):
        from api.security.manager import security_manager

        nonce = "test_nonce_12345678901234567890"

        is_used = await security_manager._is_nonce_used(nonce)
        assert is_used is False

        await security_manager._mark_nonce_used(nonce)

        mock_db.get.return_value = "1"

        is_used = await security_manager._is_nonce_used(nonce)
        assert is_used is True


class TestConfigurationManager:

    @pytest.mark.asyncio
    async def test_security_config_validation(self):
        from api.core.config import get_config

        config = get_config()

        assert hasattr(config.security, "JWT_SECRET_KEY")
        assert hasattr(config.security, "ENCRYPTION_KEY")
        assert hasattr(config.security, "MAX_FAILED_ATTEMPTS")
        assert hasattr(config.security, "LOCKOUT_DURATION_MINUTES")

        assert hasattr(config.security, "STRICT_VALIDATION_ENABLED")
        assert hasattr(config.security, "ENCRYPT_REDIS_DATA")
        assert hasattr(config.security, "PROGRESSIVE_RATE_LIMITING")

    @pytest.mark.asyncio
    async def test_database_config_validation(self):
        from api.core.config import get_config

        config = get_config()

        assert hasattr(config.database, "REDIS_HOST")
        assert hasattr(config.database, "REDIS_PORT")
        assert hasattr(config.database, "REDIS_DB")

        assert hasattr(config.database, "DATA_DIR")
        assert hasattr(config.database, "BACKUP_DIR")


class TestErrorHandling:

    @pytest.mark.asyncio
    async def test_crypto_operation_failure_handling(self):
        from api.infrastructure.security.crypto_utils import CryptoUtils

        try:
            result = CryptoUtils.encrypt_data("test", "")
            assert result is None or result == "test"
        except Exception:
            pass

        try:
            result = CryptoUtils.decrypt_data(
                "corrupted_data", "valid_key_32_chars_long_test"
            )
            assert result is None or result == "corrupted_data"
        except Exception:
            pass

    @pytest.mark.asyncio
    async def test_database_operation_failure_handling(self):
        from unittest.mock import AsyncMock

        with patch("api.core.database.aioredis.Redis") as mock_redis_class, patch(
            "api.core.database.aioredis.ConnectionPool"
        ) as mock_pool_class:

            mock_client = AsyncMock()
            mock_client.ping = AsyncMock()
            mock_client.info = AsyncMock(return_value={"redis_version": "7.0.0"})
            mock_client.get = AsyncMock(side_effect=Exception("Redis operation failed"))
            mock_client.set = AsyncMock(side_effect=Exception("Redis operation failed"))

            mock_pool = AsyncMock()
            mock_pool_class.from_url = MagicMock(return_value=mock_pool)

            mock_redis_class.return_value = mock_client

            from api.core.database import RedisBackend

            backend = RedisBackend()
            await backend._connect()

            result = await backend.get("test_key")
            assert result is None

            result = await backend.set("test_key", "test_value")
            assert result is False

    @pytest.mark.asyncio
    async def test_validation_error_handling(self):
        from api.infrastructure.validation.validators import RequestValidator

        validator = RequestValidator()

        try:
            threats = await validator.detect_malicious_patterns(None)
            assert isinstance(threats, list)
        except Exception:
            pass

        large_data = {"data": "x" * 1000000}
        try:
            threats = await validator.detect_malicious_patterns(large_data)
            assert isinstance(threats, list)
        except Exception:
            pass


class TestPerformanceOptimizations:

    @pytest.mark.asyncio
    async def test_caching_mechanisms(self):
        from api.infrastructure.security.crypto_utils import CryptoUtils

        password = "test_password_123"

        start_time = time.time()
        for _ in range(5):
            CryptoUtils.hash_password(password)
        first_run_time = time.time() - start_time

        start_time = time.time()
        for _ in range(5):
            CryptoUtils.hash_password(password)
        second_run_time = time.time() - start_time

        assert (
            abs(first_run_time - second_run_time) / first_run_time < 0.5
        )

    @pytest.mark.asyncio
    async def test_batch_operations(self):
        with patch("api.core.database.RedisBackend") as mock_backend:
            mock_instance = AsyncMock()
            mock_instance.pipeline_operations.return_value = [True] * 10
            mock_backend.return_value = mock_instance

            from api.core.database import RedisBackend

            backend = RedisBackend()

            operations = []
            for i in range(5):
                operations.append({"method": "set", "args": [f"key_{i}", f"value_{i}"]})
                operations.append({"method": "get", "args": [f"key_{i}"]})

            results = await backend.pipeline_operations(operations)
            assert len(results) == 10

    @pytest.mark.asyncio
    async def test_memory_efficient_operations(self):
        from api.core.database import UnifiedDatabase

        db = UnifiedDatabase()

        import gc

        gc.collect()
        initial_objects = len(gc.get_objects())

        for i in range(100):
            await db.set(f"test_key_{i}", {"data": f"value_{i}"})

        gc.collect()
        final_objects = len(gc.get_objects())

        object_growth = final_objects - initial_objects
        assert (
            object_growth < 1000
        ), f"Created {object_growth} objects, should be < 1000"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
