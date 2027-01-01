#!/usr/bin/env python3
import pytest_asyncio

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.skip(
    reason="Integration/Performance tests - require functional backend infrastructure"
)


class TestAPIPerformance:

    @pytest_asyncio.fixture
    def mock_config(self):
        config = MagicMock()
        config.security.STRICT_VALIDATION_ENABLED = True
        config.security.ENCRYPT_REDIS_DATA = True
        config.security.ACCESS_TOKEN_EXPIRE_MINUTES = 30
        config.security.REFRESH_TOKEN_EXPIRE_DAYS = 7
        return config

    @pytest_asyncio.fixture
    def mock_fast_db(self):
        with patch("api.core.database.db") as mock:
            mock.get.return_value = {"test": "data"}
            mock.set.return_value = True
            mock.delete.return_value = True
            mock.keys.return_value = ["key1", "key2", "key3"]
            yield mock

    @pytest.mark.asyncio
    async def test_database_operation_performance(self, mock_config, mock_fast_db):
        with patch("api.core.database.get_config", return_value=mock_config):
            from api.core.database import db

            start_time = time.time()
            for _ in range(100):
                await db.get("test_key")
            get_duration = time.time() - start_time

            assert (
                get_duration < 1.0
            ), f"100 GET operations took {get_duration:.3f}s (should be < 1.0s)"

            start_time = time.time()
            for i in range(100):
                await db.set(f"test_key_{i}", {"data": f"value_{i}"})
            set_duration = time.time() - start_time

            assert (
                set_duration < 2.0
            ), f"100 SET operations took {set_duration:.3f}s (should be < 2.0s)"

    @pytest.mark.asyncio
    async def test_validation_performance(self, mock_config):
        with patch("api.core.validation.get_config", return_value=mock_config), patch(
            "api.core.validation.db"
        ) as mock_db, patch("api.core.validation.security_manager") as mock_security:

            from api.infrastructure.validation.validators import RequestValidator

            mock_db.get.return_value = None
            mock_db.set.return_value = True
            mock_security.check_rate_limit.return_value = (False, {"remaining": 10})

            validator = RequestValidator()

            mock_request = MagicMock()
            mock_request.client.host = "192.168.1.100"
            mock_request.url.path = "/api/test"
            mock_request.method = "POST"
            mock_request.headers = {
                "user-agent": "Mozilla/5.0 Test Browser",
                "content-type": "application/json",
            }
            mock_request.body = AsyncMock(return_value=b'{"test": "data"}')

            start_time = time.time()
            for _ in range(50):
                await validator.validate_api_request(mock_request)
            validation_duration = time.time() - start_time

            assert (
                validation_duration < 5.0
            ), f"50 validations took {validation_duration:.3f}s (should be < 5.0s)"

    @pytest.mark.asyncio
    async def test_encryption_performance(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config):
            from api.infrastructure.security.crypto_utils import CryptoUtils

            test_data = "This is test data for encryption performance testing" * 10

            start_time = time.time()
            encrypted_values = []
            for _ in range(100):
                encrypted = CryptoUtils.encrypt_data(test_data)
                encrypted_values.append(encrypted)
            encryption_duration = time.time() - start_time

            assert (
                encryption_duration < 2.0
            ), f"100 encryptions took {encryption_duration:.3f}s (should be < 2.0s)"

            start_time = time.time()
            for encrypted in encrypted_values:
                decrypted = CryptoUtils.decrypt_data(encrypted)
                assert decrypted == test_data
            decryption_duration = time.time() - start_time

            assert (
                decryption_duration < 2.0
            ), f"100 decryptions took {decryption_duration:.3f}s (should be < 2.0s)"

    @pytest.mark.asyncio
    async def test_concurrent_requests_performance(self, mock_config):
        with patch("api.core.validation.get_config", return_value=mock_config), patch(
            "api.core.validation.db"
        ) as mock_db, patch("api.core.validation.security_manager") as mock_security:

            from api.infrastructure.validation.validators import RequestValidator

            mock_db.get.return_value = None
            mock_db.set.return_value = True
            mock_security.check_rate_limit.return_value = (False, {"remaining": 10})

            validator = RequestValidator()

            async def single_validation():
                mock_request = MagicMock()
                mock_request.client.host = "192.168.1.100"
                mock_request.url.path = "/api/test"
                mock_request.method = "POST"
                mock_request.headers = {
                    "user-agent": "Mozilla/5.0 Test Browser",
                    "content-type": "application/json",
                }
                mock_request.body = AsyncMock(return_value=b'{"test": "data"}')
                return await validator.validate_api_request(mock_request)

            start_time = time.time()
            tasks = [single_validation() for _ in range(20)]
            results = await asyncio.gather(*tasks)
            concurrent_duration = time.time() - start_time

            assert len(results) == 20
            assert (
                concurrent_duration < 3.0
            ), f"20 concurrent validations took {concurrent_duration:.3f}s (should be < 3.0s)"


class TestDatabaseIntegration:

    @pytest_asyncio.fixture
    def mock_config(self):
        config = MagicMock()
        config.security.ENCRYPT_REDIS_DATA = True
        config.security.ENCRYPTION_KEY = "test_key_32_characters_long_abc"
        config.database.DATA_DIR = "/tmp/test_gadnet"
        config.database.BACKUP_DIR = "/tmp/test_gadnet/backups"
        config.database.BACKUP_RETENTION_DAYS = 30
        return config

    @pytest.mark.asyncio
    async def test_redis_failover_to_file(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.core.database.redis.Redis"
        ) as mock_redis_class:

            mock_redis_class.side_effect = Exception("Redis connection failed")

            from api.core.database import UnifiedDatabase

            db = UnifiedDatabase()

            assert db.use_redis is False

            result = await db.set("test_key", {"data": "value"})
            assert result is True

            value = await db.get("test_key")
            assert value == {"data": "value"}

    @pytest.mark.asyncio
    async def test_data_consistency_across_backends(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.core.database.RedisBackend"
        ) as mock_redis_backend, patch(
            "api.core.database.FileBackend"
        ) as mock_file_backend:

            mock_redis_instance = AsyncMock()
            mock_redis_instance.set.return_value = True
            mock_redis_instance.get.return_value = {"test": "data"}
            mock_redis_backend.return_value = mock_redis_instance
            mock_redis_instance.client = MagicMock()

            mock_file_instance = AsyncMock()
            mock_file_instance.set.return_value = True
            mock_file_instance.get.return_value = {"test": "data"}
            mock_file_backend.return_value = mock_file_instance

            from api.core.database import UnifiedDatabase

            db = UnifiedDatabase()
            db.use_redis = True
            db.redis_backend = mock_redis_instance
            db.file_backend = mock_file_instance

            await db.set("test_key", {"test": "data"})

            mock_redis_instance.set.assert_called_once()
            mock_file_instance.set.assert_called_once()

            result = await db.get("test_key")
            assert result == {"test": "data"}
            mock_redis_instance.get.assert_called_once()

    @pytest.mark.asyncio
    async def test_encryption_integrity_after_key_rotation(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.core.database.CryptoUtils"
        ) as mock_crypto:

            encrypted_data = {}
            current_key = mock_config.security.ENCRYPTION_KEY

            def mock_encrypt(data, key=None):
                key = key or current_key
                encrypted_data[key] = data
                return f"encrypted_with_{key[:8]}"

            def mock_decrypt(encrypted, key=None):
                key = key or current_key
                if f"encrypted_with_{key[:8]}" == encrypted:
                    return encrypted_data.get(key, "decryption_failed")
                return "decryption_failed"

            mock_crypto.encrypt_data.side_effect = mock_encrypt
            mock_crypto.decrypt_data.side_effect = mock_decrypt
            mock_crypto.generate_secure_token.return_value = (
                "new_test_key_32_characters_long"
            )

            from api.core.database import UnifiedDatabase

            db = UnifiedDatabase()

            await db.set("users:user1", {"sensitive": "data1"})
            await db.set("users:user2", {"sensitive": "data2"})

            with patch.object(db, "keys", return_value=["users:user1", "users:user2"]):
                with patch.object(db.redis_backend, "client") as mock_client:
                    mock_client.get.side_effect = [
                        f"encrypted_with_{current_key[:8]}",
                        f"encrypted_with_{current_key[:8]}",
                    ]
                    mock_client.set.return_value = True

                    result = await db.rotate_encryption_keys()
                    assert result is True

    @pytest.mark.asyncio
    async def test_backup_restore_cycle(self, mock_config):
        with patch("api.core.database.get_config", return_value=mock_config), patch(
            "api.core.database.CryptoUtils"
        ) as mock_crypto, patch("api.core.database.gzip") as mock_gzip, patch(
            "api.core.database.aiofiles"
        ) as mock_aiofiles, patch(
            "api.core.database.os.chmod"
        ), patch(
            "api.core.database.Path"
        ) as mock_path:

            mock_gzip.compress.return_value = b"compressed_data"
            mock_gzip.decompress.return_value = b'{"data": "test"}'
            mock_crypto.encrypt_data.return_value = "encrypted_compressed_data"
            mock_crypto.decrypt_data.return_value = "compressed_data"

            mock_file = AsyncMock()
            mock_aiofiles.open.return_value.__aenter__.return_value = mock_file
            mock_file.write = AsyncMock()
            mock_file.read = AsyncMock(return_value=b"encrypted_compressed_data")

            mock_backup_dir = MagicMock()
            mock_backup_path = MagicMock()
            mock_backup_path.exists.return_value = True
            mock_path.return_value = mock_backup_dir
            mock_backup_dir.__truediv__.return_value = mock_backup_path

            from api.core.database import UnifiedDatabase

            db = UnifiedDatabase()

            result = await db._create_encrypted_backup()
            assert result is True

            result = await db.restore_from_encrypted_backup(mock_backup_path)
            assert result is True


class TestSecurityIntegration:

    @pytest_asyncio.fixture
    def mock_config(self):
        config = MagicMock()
        config.security.STRICT_VALIDATION_ENABLED = True
        config.security.ENCRYPT_REDIS_DATA = True
        config.security.REQUEST_INTEGRITY_CHECK = True
        config.security.PROGRESSIVE_RATE_LIMITING = True
        config.security.MAX_FAILED_ATTEMPTS = 5
        config.security.LOCKOUT_DURATION_MINUTES = 15
        return config

    @pytest.mark.asyncio
    async def test_end_to_end_security_flow(self, mock_config):
        with patch("api.core.validation.get_config", return_value=mock_config), patch(
            "api.core.config.get_config", return_value=mock_config
        ), patch("api.core.validation.db") as mock_db, patch(
            "api.security.monitor.db"
        ) as mock_monitor_db:

            from api.infrastructure.validation.validators import RequestValidator
            from api.security.monitor import RealTimeSecurityMonitor

            mock_db.get.return_value = None
            mock_db.set.return_value = True
            mock_monitor_db.get.return_value = []
            mock_monitor_db.set.return_value = True

            validator = RequestValidator()
            monitor = RealTimeSecurityMonitor()

            mock_request = MagicMock()
            mock_request.client.host = "192.168.1.100"
            mock_request.url.path = "/api/users"
            mock_request.method = "POST"
            mock_request.headers = {
                "user-agent": "sqlmap/1.4.7",
                "content-type": "application/json",
            }
            mock_request.body = AsyncMock(
                return_value=b'{"query": "1=1; DROP TABLE users;"}'
            )

            validation_result = await validator.validate_api_request(mock_request)

            assert validation_result["valid"] is False
            assert len(validation_result["threats"]) > 0
            assert validation_result["security_score"] < 50

            threats = await monitor.analyze_request(
                mock_request.client.host,
                mock_request.url.path,
                mock_request.method,
                dict(mock_request.headers),
                validation_result,
            )

            assert len(threats) > 0
            high_severity_threats = [
                t for t in threats if t.threat_level.value in ["high", "critical"]
            ]
            assert len(high_severity_threats) > 0

            assert monitor.is_ip_blocked("192.168.1.100") is True

    @pytest.mark.asyncio
    async def test_rate_limiting_integration(self, mock_config):
        with patch("api.core.security.get_config", return_value=mock_config), patch(
            "api.core.security.db"
        ) as mock_db:

            from api.security.manager import security_manager

            mock_db.get.return_value = {
                "count": 0,
                "window_start": time.time(),
                "violations": 0,
            }
            mock_db.set.return_value = True

            client_ip = "192.168.1.100"

            for i in range(10):
                is_limited, limit_info = await security_manager.check_rate_limit(
                    client_ip, "auth", increment=True
                )

                if i < 5:
                    assert is_limited is False

    @pytest.mark.asyncio
    async def test_authentication_security_flow(self, mock_config):
        with patch(
            "api.auth.token_manager.get_config", return_value=mock_config
        ), patch("api.security.manager.get_config", return_value=mock_config), patch(
            "api.auth.token_manager.db"
        ) as mock_db, patch(
            "api.security.manager.db"
        ) as mock_security_db:

            from api.auth.tokens.manager import token_manager as AuthenticationManager

            mock_db.get.return_value = {
                "username": "testuser",
                "hashed_password": "$2b$12$test_hashed_password",
                "is_active": True,
                "roles": ["user"],
                "email": "test@example.com",
            }
            mock_db.set.return_value = True
            mock_security_db.get.return_value = None
            mock_security_db.set.return_value = True

            auth_manager = AuthenticationManager()

            with patch("api.security.manager.verify_password", return_value=False):
                user = await auth_manager.authenticate_user(
                    "testuser", "wrong_password"
                )
                assert user is None

                mock_security_db.set.assert_called()

            with patch("api.security.manager.verify_password", return_value=True):
                user = await auth_manager.authenticate_user(
                    "testuser", "correct_password"
                )
                assert user is not None
                assert user.username == "testuser"


class TestSystemResilience:

    @pytest.mark.asyncio
    async def test_database_connection_recovery(self):
        with patch("api.core.database.redis.Redis") as mock_redis_class:
            from api.core.database import RedisBackend

            mock_redis_class.side_effect = Exception("Connection failed")
            backend = RedisBackend()
            assert backend.client is None

            mock_client = MagicMock()
            mock_client.ping.return_value = True
            mock_client.info.return_value = {"redis_version": "6.4.0"}
            mock_redis_class.side_effect = None
            mock_redis_class.return_value = mock_client

            backend._connect()
            assert backend.client is not None

    @pytest.mark.asyncio
    async def test_partial_system_failure_handling(self):
        with patch(
            "api.core.validation.RequestValidator"
        ) as mock_validator_class, patch(
            "api.security.monitor.RealTimeSecurityMonitor"
        ) as mock_monitor_class:

            mock_validator = AsyncMock()
            mock_validator.validate_api_request.side_effect = Exception(
                "Validation failed"
            )
            mock_validator_class.return_value = mock_validator

            mock_monitor = AsyncMock()
            mock_monitor.analyze_request.return_value = []
            mock_monitor.is_ip_blocked.return_value = False
            mock_monitor_class.return_value = mock_monitor

    @pytest.mark.asyncio
    async def test_memory_usage_under_load(self):
        import gc
        import os

        import psutil

        process = psutil.Process(os.getpid())
        initial_memory = process.memory_info().rss

        large_objects = []
        for i in range(1000):
            large_objects.append(
                {"id": i, "data": "x" * 1000, "timestamp": time.time()}
            )

        gc.collect()
        peak_memory = process.memory_info().rss

        large_objects.clear()
        gc.collect()
        final_memory = process.memory_info().rss

        memory_increase = peak_memory - initial_memory
        memory_recovered = peak_memory - final_memory

        assert memory_increase < 100 * 1024 * 1024
        assert memory_recovered > memory_increase * 0.8


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
