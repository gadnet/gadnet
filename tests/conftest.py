#!/usr/bin/env python3

import atexit
import os
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

assert os.getenv("ZT_ENVIRONMENT") != "production", (
    "FATAL: Test suite must NEVER run in production environment. "
    "Unset ZT_ENVIRONMENT or set it to 'development'/'test'."
)

from tests.test_secrets import (
    TEST_API_SECRET_KEY,
    TEST_BACKUP_ENCRYPTION_KEY,
    TEST_ENCRYPTION_KEY,
    TEST_FILE_ENCRYPTION_KEY,
    TEST_FILE_STORAGE_SALT,
    TEST_JWT_SECRET_KEY,
    TEST_PIN_HMAC_SECRET,
    TEST_PIN_PEPPER,
)

os.environ["ZT_ENVIRONMENT"] = "development"
os.environ["ZT_DEBUG"] = "false"
_PIN_FIREWALL_BACKEND = "nftables"
os.environ["ZT_FILE_ENCRYPTION_KEY"] = TEST_FILE_ENCRYPTION_KEY
os.environ["ZT_FILE_STORAGE_SALT"] = TEST_FILE_STORAGE_SALT
os.environ["REDIS_HOST"] = "127.0.0.1"
os.environ["REDIS_PORT"] = "6379"
os.environ["ZT_ENHANCED_WEBAUTHN"] = "true"
os.environ["ZT_STRICT_VALIDATION"] = "true"
os.environ["ZT_CRYPTO_VERIFICATION"] = "true"
os.environ["ZT_ANTI_REPLAY"] = "true"
os.environ["ZT_CSRF_PROTECTION"] = "true"

os.environ["JWT_SECRET_KEY"] = TEST_JWT_SECRET_KEY
os.environ["ENCRYPTION_KEY"] = TEST_ENCRYPTION_KEY
os.environ["ZT_BACKUP_ENCRYPTION_KEY"] = TEST_BACKUP_ENCRYPTION_KEY
os.environ["API_SECRET_KEY"] = TEST_API_SECRET_KEY
os.environ["ZT_PIN_HMAC_SECRET"] = TEST_PIN_HMAC_SECRET
os.environ["ZT_PIN_PEPPER"] = TEST_PIN_PEPPER

_TEST_ENV_FD, _TEST_ENV_PATH = tempfile.mkstemp(
    prefix="gadnet-test-env-", suffix=".env"
)
with os.fdopen(_TEST_ENV_FD, "w", encoding="utf-8") as _test_env_fh:
    for _secret_name in (
        "JWT_SECRET_KEY",
        "ENCRYPTION_KEY",
        "ZT_FILE_ENCRYPTION_KEY",
        "ZT_FILE_STORAGE_SALT",
        "ZT_BACKUP_ENCRYPTION_KEY",
        "API_SECRET_KEY",
        "ZT_PIN_HMAC_SECRET",
        "ZT_PIN_PEPPER",
    ):
        _test_env_fh.write(f"{_secret_name}={os.environ[_secret_name]}\n")
os.environ["GADNET_DEV_ENV_FILE"] = _TEST_ENV_PATH

_TEST_DATA_ROOT = tempfile.TemporaryDirectory(prefix="gadnet-test-data-", dir="/tmp")
os.environ["ZT_DATA_DIR"] = _TEST_DATA_ROOT.name
os.environ["ZT_KEY_STORE_PATH"] = os.path.join(_TEST_DATA_ROOT.name, "keys")
atexit.register(_TEST_DATA_ROOT.cleanup)


def _remove_test_env_file() -> None:
    try:
        os.unlink(_TEST_ENV_PATH)
    except OSError:
        pass


atexit.register(_remove_test_env_file)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.core.startup_state import StartupPhase, get_startup_state_manager
from api.i18n.translator import init_i18n

init_i18n()

_startup_manager = get_startup_state_manager()
_startup_manager.set_phase(StartupPhase.ENV_LOADING)
_startup_manager.set_phase(StartupPhase.ENV_LOADED)
_startup_manager.set_phase(StartupPhase.CONFIG_INITIALIZING)
_startup_manager.set_phase(StartupPhase.CONFIG_READY)

from api.core.config import SYSTEM_CONFIG as _SYSTEM_CONFIG  # noqa: E402

_SYSTEM_CONFIG["FIREWALL_BACKEND"] = _PIN_FIREWALL_BACKEND
_SYSTEM_CONFIG["AI_ACCESS_USAGE_HISTORY_DIR"] = ""

from api.core.config import IS_PRODUCTION

assert (
    not IS_PRODUCTION
), "FATAL: IS_PRODUCTION is True - test suite must not run in production."


@pytest_asyncio.fixture
def mock_config():
    config = MagicMock()

    config.security.ENCRYPT_REDIS_DATA = True
    config.security.ENCRYPTION_KEY = "test_encryption_key_32_chars_long"
    config.security.JWT_SECRET_KEY = "test_jwt_secret_key_minimum_32_characters"
    config.security.JWT_ALGORITHM = "HS256"
    config.security.ACCESS_TOKEN_EXPIRE_MINUTES = 30

    config.database.REDIS_HOST = "localhost"
    config.database.REDIS_PORT = 6379
    config.database.REDIS_DB = 0
    config.database.REDIS_PASSWORD = None
    config.database.REDIS_DECODE_RESPONSES = True
    config.database.REDIS_MAX_CONNECTIONS = 10
    config.database.REDIS_HEALTH_CHECK_INTERVAL = 30
    config.database.DATABASE_BACKEND = "file"
    config.database.BACKUP_ENABLED = True

    config.app.APP_NAME = "gadnet.pl Zero Trust Network Router"
    config.app.APP_VERSION = "2.0.0"
    config.app.ENVIRONMENT = "development"
    config.app.DEBUG = False

    config.network.ROUTER_IP = "192.168.1.1"
    config.network.ROUTER_INTERFACE = "br0"

    return config


class _FakePipeline:

    def __init__(self, parent):
        self._parent = parent
        self._ops: list[tuple[str, tuple, dict]] = []

    def get(self, key):
        self._ops.append(("get", (key,), {}))
        return self

    def set(self, key, value, expire=None):
        self._ops.append(("set", (key, value), {"expire": expire}))
        return self

    def delete(self, key):
        self._ops.append(("delete", (key,), {}))
        return self

    def sadd(self, key, *members):
        self._ops.append(("sadd", (key, *members), {}))
        return self

    def srem(self, key, *members):
        self._ops.append(("srem", (key, *members), {}))
        return self

    def expire(self, key, seconds):
        self._ops.append(("expire", (key, seconds), {}))
        return self

    async def execute(self):
        results: list = []
        for op, args, kwargs in self._ops:
            method = getattr(self._parent, op)
            results.append(await method(*args, **kwargs))
        self._ops.clear()
        return results


@pytest_asyncio.fixture
async def mock_db():
    kv: dict[str, object] = {}
    sets: dict[str, set[str]] = {}
    ttl: dict[str, float] = {}

    def _empty():
        return not kv and not sets

    async def _get(key):
        if _empty():
            return {"test": "value"}
        return kv.get(key)

    async def _mget(keys):
        return [await _get(key) for key in keys]

    async def _set(key, value, expire=None, *, durable=True):
        kv[key] = value
        if expire is not None:
            ttl[key] = float(expire)
        return True

    async def _delete(key):
        removed = False
        if key in kv:
            del kv[key]
            removed = True
        if key in sets:
            del sets[key]
            removed = True
        ttl.pop(key, None)
        return removed

    async def _delete_many(keys):
        return [await _delete(key) for key in keys]

    async def _exists(key):
        return key in kv or key in sets

    async def _keys(pattern="*"):
        if _empty():
            return ["key1", "key2"]
        return list(kv.keys())

    async def _scan(pattern="*"):
        if _empty():
            return ["key1", "key2"]
        return list(kv.keys())

    async def _smembers(key):
        return set(sets.get(key, set()))

    async def _sadd(key, *members):
        bucket = sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(str(m) for m in members)
        return len(bucket) - before

    async def _srem(key, *members):
        bucket = sets.get(key)
        if not bucket:
            return 0
        before = len(bucket)
        for m in members:
            bucket.discard(str(m))
        if not bucket:
            del sets[key]
        return before - len(bucket)

    async def _expire(key, seconds):
        if key in kv or key in sets:
            ttl[key] = float(seconds)
            return True
        return False

    async def _execute_lua(script, keys, args):
        if not script.startswith("-- cache-tag-index-add"):
            return None
        key = keys[0]
        existed = key in sets
        await _sadd(key, args[0])
        requested = int(args[1])
        remaining = ttl.get(key)
        if requested <= 0:
            ttl.pop(key, None)
        elif not existed or (remaining is not None and remaining < requested):
            await _expire(key, requested)
        return 1

    db = AsyncMock()
    db.get = AsyncMock(side_effect=_get)
    db.mget = AsyncMock(side_effect=_mget)
    db.set = AsyncMock(side_effect=_set)
    db.delete = AsyncMock(side_effect=_delete)
    db.delete_many = AsyncMock(side_effect=_delete_many)
    db.exists = AsyncMock(side_effect=_exists)
    db.keys = AsyncMock(side_effect=_keys)
    db.scan = AsyncMock(side_effect=_scan)
    db.smembers = AsyncMock(side_effect=_smembers)
    db.sadd = AsyncMock(side_effect=_sadd)
    db.srem = AsyncMock(side_effect=_srem)
    db.expire = AsyncMock(side_effect=_expire)
    db.execute_lua = AsyncMock(side_effect=_execute_lua)
    db.pipeline = MagicMock(side_effect=lambda: _FakePipeline(db))
    db._kv = kv
    db._sets = sets
    db._ttl = ttl
    return db


@pytest_asyncio.fixture
async def mock_db_with_data():
    db = AsyncMock()

    data_store = {
        "users:testuser": '{"username": "testuser", "email": "test@example.com"}',
        "sessions:session123": '{"user_id": "testuser", "token": "abc123"}',
        "devices:device123": '{"device_id": "device123", "name": "Test Device"}',
    }

    async def mock_get(key):
        return data_store.get(key)

    async def mock_set(key, value):
        data_store[key] = value
        return True

    async def mock_delete(key):
        if key in data_store:
            del data_store[key]
            return True
        return False

    async def mock_exists(key):
        return key in data_store

    async def mock_keys(pattern="*"):
        return list(data_store.keys())

    async def mock_scan(pattern="*"):
        return list(data_store.keys())

    async def mock_rotate_encryption_keys():
        return True

    async def mock_verify_encryption_integrity():
        return {
            "total_keys": len(data_store),
            "encrypted_keys": len(data_store),
            "unencrypted_keys": 0,
            "integrity_check_passed": True,
        }

    def mock_get_encryption_statistics():
        return {
            "encryption_enabled": True,
            "total_encrypted_keys": len(data_store),
            "encryption_failures": 0,
            "last_key_rotation": None,
        }

    async def mock_secure_delete(key):
        if key in data_store:
            del data_store[key]
            return True
        return False

    db.get = mock_get
    db.set = mock_set
    db.delete = mock_delete
    db.exists = mock_exists
    db.keys = mock_keys
    db.scan = mock_scan
    db.rotate_encryption_keys = mock_rotate_encryption_keys
    db.verify_encryption_integrity = mock_verify_encryption_integrity
    db.get_encryption_statistics = mock_get_encryption_statistics
    db.secure_delete = mock_secure_delete
    db.data_store = data_store

    return db


@pytest_asyncio.fixture
def mock_crypto_utils():
    with patch("api.core.database.CryptoUtils") as mock:
        mock.encrypt_data.return_value = "encrypted_data"
        mock.decrypt_data.return_value = "decrypted_data"
        mock.generate_secure_token.return_value = "new_secure_key_32_chars_long"
        mock.derive_key.return_value = b"derived_key_32_bytes_long_string"
        yield mock


@pytest_asyncio.fixture
def mock_redis():
    with patch("redis.Redis") as mock_redis_class:
        mock_client = MagicMock()
        mock_client.ping.return_value = True
        mock_client.info.return_value = {"redis_version": "8.2.1"}

        mock_client.get = AsyncMock(return_value="encrypted_test_value")
        mock_client.set = AsyncMock(return_value=True)
        mock_client.delete = AsyncMock(return_value=True)
        mock_client.exists = AsyncMock(return_value=True)

        mock_client.scan.return_value = (0, ["test_key_1", "test_key_2"])
        mock_client.keys.return_value = ["test_key_1", "test_key_2"]

        mock_redis_class.return_value = mock_client
        yield mock_client


@pytest.fixture(autouse=True)
def patch_webauthn_rate_limit():
    from api.auth.webauthn import WebAuthnManager

    async def bypass_rate_limit(self, user_identifier: str, operation: str) -> bool:
        return True

    with patch.object(WebAuthnManager, "_check_rate_limit", bypass_rate_limit):
        yield


@pytest.fixture(autouse=True)
def unbound_reload_always_runs():
    from api.network.dns_filter import unbound_utils

    unbound_utils._reload_fingerprint = None
    unbound_utils._pending_reload = None
    with (
        patch.object(unbound_utils, "_reload_watch_paths", return_value=([], [])),
        patch.object(unbound_utils, "_reload_settle_seconds", return_value=0.0),
    ):
        yield
    unbound_utils._reload_fingerprint = None
    unbound_utils._pending_reload = None


@pytest.fixture(autouse=True)
def nft_state_cache_cleared():
    from api.monitoring import nft_state

    nft_state.clear_cache()
    yield
    nft_state.clear_cache()


@pytest.fixture(autouse=True)
def reset_singletons():
    return


class _InMemoryDb:

    def __init__(self) -> None:
        self.store: dict = {}
        self.sets: dict = {}
        self.lists: dict = {}
        self.redis_backend = SimpleNamespace(client=None)

    def get_circuit_breaker_status(self):
        return {"state": "closed", "failure_count": 0}

    def pipeline(self):
        return _FakePipeline(self)

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def get_user_by_username(self, username):
        from api.core.database import UnifiedDatabase

        return await UnifiedDatabase.get_user_by_username(self, username)

    async def get_user_safe(self, identifier):
        from api.core.database import UnifiedDatabase

        return await UnifiedDatabase.get_user_safe(self, identifier)

    async def set(self, key, value, expire=None, *, durable=True, expire_at=None):
        if expire_at is not None:
            import math
            import time

            if (
                isinstance(expire_at, bool)
                or not math.isfinite(expire_at)
                or expire_at <= time.time()
            ):
                return False
            if expire is not None:
                raise ValueError("Specify relative expiry or absolute expiry, not both")
        self.store[key] = value
        return True

    async def setex(self, key, ttl, value):
        self.store[key] = value
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def exists(self, key):
        return key in self.store

    async def keys(self, pattern="*"):
        import fnmatch

        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*"):
        return await self.keys(pattern)

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]

    async def expire(self, key, ttl):
        return key in self.store

    async def ttl(self, key):
        return -1 if key in self.store else -2

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def rpush(self, key, *values):
        self.lists.setdefault(key, []).extend(values)
        return len(self.lists[key])

    async def lpush(self, key, *values):
        for v in values:
            self.lists.setdefault(key, []).insert(0, v)
        return len(self.lists[key])

    async def lpop(self, key):
        lst = self.lists.get(key) or []
        return lst.pop(0) if lst else None

    async def llen(self, key):
        return len(self.lists.get(key, []))

    async def blpop(self, key, timeout=0):
        lst = self.lists.get(key) or []
        return (key, lst.pop(0)) if lst else None

    def __getattr__(self, name):
        from unittest.mock import AsyncMock

        return AsyncMock()


@pytest.fixture(autouse=True)
def default_in_memory_db():
    from api.core import database as _database

    previous = _database._db_instance
    if previous is None:
        _database.set_db(_InMemoryDb())
    try:
        yield
    finally:
        _database._db_instance = previous


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')"
    )
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "e2e: marks tests as end-to-end tests")
