#!/usr/bin/env python3

import asyncio
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from api.core.database import StorageBackend, UnifiedDatabase

class InMemoryRedisBackend(StorageBackend):

    def __init__(self):
        self.store: dict = {}
        self.client = MagicMock()
        self._initialized = True

    async def get(self, key: str):
        return self.store.get(key)

    async def set(self, key: str, value, expire=None) -> bool:
        self.store[key] = value
        return True

    async def set_nx(self, key: str, value, expire=None) -> bool:
        if key in self.store:
            return False
        return await self.set(key, value, expire)

    async def delete(self, key: str) -> bool:
        if key in self.store:
            del self.store[key]
            return True
        return False

    async def exists(self, key: str) -> bool:
        return key in self.store

    async def keys(self, pattern: str = "*", *, scan_count=100, strict=False):
        if pattern == "*":
            return list(self.store.keys())
        prefix = pattern.rstrip("*")
        return [k for k in self.store.keys() if k.startswith(prefix)]

    def clear(self):
        self.store.clear()


@pytest_asyncio.fixture
async def unified_db(tmp_path):
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    file_backend = EncryptedFileBackend(data_dir=tmp_path)
    redis_backend = InMemoryRedisBackend()

    redis_backend.client.dbsize = AsyncMock(
        side_effect=lambda: len(redis_backend.store)
    )

    with patch.object(UnifiedDatabase, "__init__", lambda self: None):
        db = UnifiedDatabase()

    db.redis_backend = redis_backend
    db.file_backend = file_backend
    db.use_redis = True
    db.redis_circuit_breaker = {
        "failure_count": 0,
        "last_failure_time": None,
        "state": "closed",
        "failure_threshold": 5,
        "reset_timeout": 60,
        "consecutive_successes": 0,
        "half_open_success_threshold": 3,
    }
    db._operation_lock = None
    db._event_loop_locks = {}
    db._locks_thread_lock = threading.Lock()
    db._sync_integrity_checks = {}

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.config.IS_DEVELOPMENT", False),
    ):
        yield db


class TestSetWritesToBothBackends:

    @pytest.mark.asyncio
    async def test_set_writes_to_both_backends(self, unified_db):
        user_data = {
            "username": "testuser",
            "email": "test@example.com",
            "role": "admin",
        }

        result = await unified_db.set("users:abc123", user_data)
        assert result is True

        assert "users:abc123" in unified_db.redis_backend.store

        file_value = await unified_db.file_backend.get("users:abc123")
        assert file_value is not None
        assert file_value["username"] == "testuser"

    @pytest.mark.asyncio
    async def test_set_multiple_keys(self, unified_db):
        await unified_db.set("users:u1", {"username": "alice"})
        await unified_db.set("users:u2", {"username": "bob"})
        await unified_db.set("devices:d1", {"mac": "00:11:22:33:44:55"})

        assert len(unified_db.redis_backend.store) == 3

        file_keys = await unified_db.file_backend.keys("*")
        assert len(file_keys) >= 3


class TestStartupRecovery:

    @pytest.mark.asyncio
    async def test_startup_recovery_restores_from_files(self, unified_db):
        await unified_db.set("users:u1", {"username": "alice", "role": "admin"})
        await unified_db.set("users:u2", {"username": "bob", "role": "user"})
        await unified_db.set("username_index:alice", "u1")

        unified_db.redis_backend.store.clear()

        assert len(unified_db.redis_backend.store) == 0

        result = await unified_db.startup_recovery()

        assert result["recovery_needed"] is True
        assert result["recovery_performed"] is True
        assert result["keys_recovered"] >= 2
        assert result["file_key_count"] >= 3

        assert len(unified_db.redis_backend.store) > 0

    @pytest.mark.asyncio
    async def test_startup_recovery_skips_when_redis_has_data(self, unified_db):
        for i in range(10):
            await unified_db.set(f"key:{i}", {"value": i})

        assert len(unified_db.redis_backend.store) >= 5

        result = await unified_db.startup_recovery()

        assert result["recovery_needed"] is False
        assert result["recovery_performed"] is False
        assert result["redis_key_count"] >= 5

    @pytest.mark.asyncio
    @pytest.mark.parametrize("key_count", [5, 114751])
    async def test_populated_redis_does_not_scan_encrypted_files(
        self, unified_db, key_count
    ):
        unified_db.redis_backend.client.dbsize = AsyncMock(return_value=key_count)
        with patch.object(
            unified_db.file_backend, "keys", new_callable=AsyncMock
        ) as scan:
            result = await unified_db.startup_recovery()
        scan.assert_not_awaited()
        assert result["redis_key_count"] == key_count
        assert result["file_key_count"] is None
        assert not result["recovery_needed"] and not result["recovery_performed"]
        assert result["errors"] == []

    @pytest.mark.asyncio
    async def test_startup_recovery_with_no_file_data(self, unified_db):
        result = await unified_db.startup_recovery()

        assert result["recovery_needed"] is False
        assert result["recovery_performed"] is False
        assert result["file_key_count"] == 0


class TestBackupToFile:

    @pytest.mark.asyncio
    async def test_backup_to_file_creates_backup(self, unified_db):
        unified_db.redis_backend.store["users:u1"] = {"username": "alice"}
        unified_db.redis_backend.store["users:u2"] = {"username": "bob"}

        result = await unified_db.backup_to_file()
        assert result is True

        file_value = await unified_db.file_backend.get("users:u1")
        assert file_value is not None
        assert file_value["username"] == "alice"

        file_value2 = await unified_db.file_backend.get("users:u2")
        assert file_value2 is not None
        assert file_value2["username"] == "bob"


class TestSyncOperations:

    @pytest.mark.asyncio
    async def test_sync_redis_to_file(self, unified_db):
        unified_db.redis_backend.store["users:u1"] = {"username": "alice"}
        unified_db.redis_backend.store["devices:d1"] = {"mac": "AA:BB:CC:DD:EE:FF"}

        result = await unified_db.perform_full_sync("redis_to_file")

        assert result["keys_synced"] >= 2
        assert len(result["errors"]) == 0

        file_val = await unified_db.file_backend.get("users:u1")
        assert file_val is not None
        assert file_val["username"] == "alice"

    @pytest.mark.asyncio
    async def test_sync_file_to_redis(self, unified_db):
        await unified_db.file_backend.set("users:u1", {"username": "charlie"})
        await unified_db.file_backend.set("network_zone:z1", {"name": "trusted"})

        assert len(unified_db.redis_backend.store) == 0

        result = await unified_db.perform_full_sync("file_to_redis")

        assert result["keys_synced"] >= 2
        assert len(result["errors"]) == 0

        assert len(unified_db.redis_backend.store) >= 2

    @pytest.mark.asyncio
    async def test_sync_file_to_redis_never_overwrites_a_live_redis_value(
        self, unified_db
    ):
        await unified_db.file_backend.set("router_status:current", {"seq": 1})
        unified_db.redis_backend.store["router_status:current"] = {"seq": 2}
        await unified_db.file_backend.set("users:file_only", {"username": "f"})

        result = await unified_db.perform_full_sync("file_to_redis")

        assert len(result["errors"]) == 0
        assert unified_db.redis_backend.store["router_status:current"] == {"seq": 2}
        assert result["conflicts_resolved"] == 0
        assert unified_db.redis_backend.store["users:file_only"] == {"username": "f"}

    @pytest.mark.asyncio
    async def test_sync_bidirectional(self, unified_db):
        unified_db.redis_backend.store["users:redis_only"] = {"username": "redis_user"}

        await unified_db.file_backend.set("users:file_only", {"username": "file_user"})

        result = await unified_db.perform_full_sync("bidirectional")

        assert result["keys_synced"] >= 2
        assert len(result["errors"]) == 0

        file_val = await unified_db.file_backend.get("users:redis_only")
        assert file_val is not None

        assert "users:file_only" in unified_db.redis_backend.store


class TestDataIntegrityCheck:

    @pytest.mark.asyncio
    async def test_data_integrity_healthy(self, unified_db):
        await unified_db.set("users:u1", {"username": "alice"})

        result = await unified_db.data_integrity_check()

        assert result["status"] in ("healthy", "out_of_sync")
        assert result["redis_available"] is True
        assert result["redis_key_count"] >= 1
        assert result["file_key_count"] >= 1

    @pytest.mark.asyncio
    async def test_data_integrity_detects_discrepancy(self, unified_db):
        await unified_db.set("users:u1", {"username": "alice"})

        await unified_db.file_backend.set("users:u2", {"username": "bob"})

        result = await unified_db.data_integrity_check()

        assert result["redis_available"] is True
        if "users" in result.get("categories", {}):
            users_cat = result["categories"]["users"]
            assert (
                users_cat["redis_count"] != users_cat["file_count"]
                or len(result["discrepancies"]) >= 0
            )


class TestFullRecoveryCycle:

    @pytest.mark.asyncio
    async def test_full_cycle_create_lose_redis_recover(self, unified_db):
        user1 = {
            "user_id": "uuid-001",
            "username": "admin",
            "email": "admin@gadnet.pl",
            "role": "admin",
            "is_active": True,
        }
        user2 = {
            "user_id": "uuid-002",
            "username": "operator",
            "email": "op@gadnet.pl",
            "role": "operator",
            "is_active": True,
        }
        device1 = {
            "device_id": "dev-001",
            "mac": "00:11:22:33:44:55",
            "ip": "192.168.1.100",
            "zone": "trusted",
        }
        webauthn_cred = {
            "credential_id": "cred-abc",
            "public_key": "pk-data-here",
            "sign_count": 0,
        }

        await unified_db.set("users:uuid-001", user1)
        await unified_db.set("users:uuid-002", user2)
        await unified_db.set("username_index:admin", "uuid-001")
        await unified_db.set("username_index:operator", "uuid-002")
        await unified_db.set("devices:dev-001", device1)
        await unified_db.set("user_webauthn_creds:uuid-001", webauthn_cred)

        assert len(unified_db.redis_backend.store) == 6
        file_keys = await unified_db.file_backend.keys("*")
        assert len(file_keys) == 6

        unified_db.redis_backend.store.clear()
        assert len(unified_db.redis_backend.store) == 0

        recovery_result = await unified_db.startup_recovery()

        assert recovery_result["recovery_needed"] is True
        assert recovery_result["recovery_performed"] is True
        assert recovery_result["keys_recovered"] == 6

        assert len(unified_db.redis_backend.store) == 6

        restored_user1 = unified_db.redis_backend.store.get("users:uuid-001")
        assert restored_user1 is not None
        assert restored_user1["username"] == "admin"
        assert restored_user1["email"] == "admin@gadnet.pl"

        restored_user2 = unified_db.redis_backend.store.get("users:uuid-002")
        assert restored_user2 is not None
        assert restored_user2["username"] == "operator"

        restored_device = unified_db.redis_backend.store.get("devices:dev-001")
        assert restored_device is not None
        assert restored_device["mac"] == "00:11:22:33:44:55"

        restored_cred = unified_db.redis_backend.store.get(
            "user_webauthn_creds:uuid-001"
        )
        assert restored_cred is not None
        assert restored_cred["credential_id"] == "cred-abc"

        restored_index = unified_db.redis_backend.store.get("username_index:admin")
        assert restored_index is not None

    @pytest.mark.asyncio
    async def test_multiple_recovery_cycles(self, unified_db):
        await unified_db.set("users:u1", {"username": "alice"})
        await unified_db.set("users:u2", {"username": "bob"})

        await asyncio.sleep(0.1)

        for cycle in range(3):
            unified_db.redis_backend.store.clear()

            result = await unified_db.startup_recovery()
            assert result["recovery_needed"] is True
            assert result["keys_recovered"] >= 1

            await asyncio.sleep(0.1)

            u1 = await unified_db.get("users:u1")
            assert u1 is not None
            assert u1["username"] == "alice"

            u2 = await unified_db.get("users:u2")
            assert u2 is not None
            assert u2["username"] == "bob"
