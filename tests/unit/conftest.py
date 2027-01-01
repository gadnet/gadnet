#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

@pytest_asyncio.fixture
def mock_redis():
    mock = AsyncMock()

    mock.get = AsyncMock(return_value=None)
    mock.set = AsyncMock(return_value=True)
    mock.delete = AsyncMock(return_value=1)
    mock.expire = AsyncMock(return_value=True)
    mock.exists = AsyncMock(return_value=0)
    mock.keys = AsyncMock(return_value=[])

    mock.sadd = AsyncMock(return_value=1)
    mock.srem = AsyncMock(return_value=1)
    mock.smembers = AsyncMock(return_value=set())
    mock.sismember = AsyncMock(return_value=False)

    mock.info = AsyncMock(return_value={"redis_version": "7.0.0"})
    mock.ping = AsyncMock(return_value=True)

    mock_pipeline = AsyncMock()
    mock_pipeline.execute = AsyncMock(return_value=[True, True, True])
    mock.pipeline = MagicMock(return_value=mock_pipeline)

    return mock


@pytest_asyncio.fixture
def mock_redis_pool():
    mock = MagicMock()
    mock.max_connections = 10
    mock.connection_kwargs = {"host": "localhost", "port": 6379, "db": 0}
    return mock


@pytest.fixture
def mock_crypto():
    with patch("api.infrastructure.security.crypto_utils.CryptoUtils") as mock:
        mock.encrypt_data = MagicMock(return_value=b"encrypted_data")

        mock.decrypt_data = MagicMock(return_value='{"test": "data"}')

        mock.hash_password = MagicMock(return_value="hashed_password_string")
        mock.verify_password = MagicMock(return_value=True)

        mock.generate_secure_token = MagicMock(
            return_value="secure_random_token_32_chars"
        )

        yield mock


@pytest.fixture
def mock_config():
    config = MagicMock()

    config.is_production = False
    config.debug_mode = True

    config.security = MagicMock()
    config.security.ENCRYPT_REDIS_DATA = True
    config.security.ENCRYPTION_KEY = "test_encryption_key_32_characters_long_exactly"
    config.security.JWT_SECRET_KEY = "test_jwt_secret_key_minimum_32_characters_long"
    config.security.JWT_ALGORITHM = "HS256"
    config.security.ACCESS_TOKEN_EXPIRE_MINUTES = 30

    config.database = MagicMock()
    config.database.REDIS_HOST = "localhost"
    config.database.REDIS_PORT = 6379
    config.database.REDIS_DB = 0
    config.database.REDIS_PASSWORD = None
    config.database.REDIS_DECODE_RESPONSES = True
    config.database.REDIS_MAX_CONNECTIONS = 10
    config.database.REDIS_SOCKET_TIMEOUT = 5
    config.database.REDIS_SOCKET_CONNECT_TIMEOUT = 5
    config.database.FILE_STORAGE_PATH = "/tmp/test_gadnet_storage"

    config.logging = MagicMock()
    config.logging.LOG_LEVEL = "INFO"
    config.logging.LOG_DIR = "/tmp/test_gadnet_logs"

    return config


@pytest.fixture
def mock_logger():
    logger = MagicMock()
    logger.info = MagicMock()
    logger.warning = MagicMock()
    logger.error = MagicMock()
    logger.critical = MagicMock()
    logger.debug = MagicMock()
    return logger


@pytest.fixture
def sample_user_data():
    return {
        "username": "testuser",
        "email": "test@example.com",
        "role": "admin",
        "is_active": True,
        "created_at": "2025-01-01T00:00:00Z",
    }


@pytest.fixture
def sample_device_data():
    return {
        "mac": "00:11:22:33:44:55",
        "ip": "192.168.1.100",
        "hostname": "test-device",
        "zone": "trusted",
        "status": "active",
    }


@pytest.fixture
def sample_token_data():
    return {
        "sub": "testuser",
        "role": "admin",
        "exp": 1735689600,
        "iat": 1735603200,
    }


@pytest.fixture
def sample_session_data():
    return {
        "session_id": "test_session_abc123",
        "user_id": "testuser",
        "ip_address": "192.168.1.50",
        "user_agent": "Mozilla/5.0",
        "created_at": "2025-01-01T00:00:00Z",
        "expires_at": "2025-01-01T01:00:00Z",
    }


@pytest.fixture
def sample_sensitive_keys():
    return [
        "password:testuser",
        "token:abc123",
        "secret:api_key",
        "webauthn:challenge:xyz",
        "session:abc123",
        "jwt:refresh:def456",
    ]


@pytest.fixture
def sample_non_sensitive_keys():
    return [
        "cache:users",
        "config:app_settings",
        "stats:daily_users",
        "metrics:cpu_usage",
    ]


@pytest_asyncio.fixture
def mock_aiofiles():
    with patch("aiofiles.open") as mock_open:
        mock_file = AsyncMock()
        mock_file.read = AsyncMock(return_value='{"test": "data"}')
        mock_file.write = AsyncMock()
        mock_file.__aenter__ = AsyncMock(return_value=mock_file)
        mock_file.__aexit__ = AsyncMock()

        mock_open.return_value = mock_file
        yield mock_open


@pytest.fixture
def mock_pathlib(tmp_path):
    return tmp_path


@pytest_asyncio.fixture
def mock_redis_backend(mock_redis, mock_config):
    from api.core.database import RedisBackend

    with patch("api.core.database.aioredis.Redis") as mock_redis_class:
        mock_redis_class.return_value = mock_redis

        backend = RedisBackend()
        backend.client = mock_redis
        backend._initialized = True

        yield backend


@pytest_asyncio.fixture
def mock_file_backend(tmp_path):
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    with patch("api.core.database.get_config") as _get_config:
        mock_cfg = _get_config.return_value
        mock_cfg.database.FILE_STORAGE_PATH = str(tmp_path)
        mock_cfg.database.DATA_DIR = str(tmp_path)

        backend = EncryptedFileBackend()
        yield backend


def create_mock_async_context_manager(return_value=None):
    mock = AsyncMock()
    mock.__aenter__ = AsyncMock(return_value=return_value or mock)
    mock.__aexit__ = AsyncMock()
    return mock


@pytest.fixture
def async_context_manager():
    return create_mock_async_context_manager


@pytest.fixture(scope="function")
def event_loop():
    import asyncio

    loop = asyncio.new_event_loop()
    yield loop
    loop.close()
