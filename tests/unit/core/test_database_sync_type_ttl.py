from __future__ import annotations

import asyncio
import threading
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

from api.core.database import StorageBackend, UnifiedDatabase


class TypedRedis(StorageBackend):

    def __init__(self) -> None:
        self.strings: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.pttl: dict[str, int] = {}
        self.client = MagicMock()
        self._initialized = True

    async def get(self, key: str) -> Any:
        return self.strings.get(key)

    async def set(self, key: str, value: Any, expire: int | None = None) -> bool:
        self.sets.pop(key, None)
        self.strings[key] = value
        self.pttl[key] = expire * 1000 if expire else -1
        return True

    async def set_nx(self, key: str, value: Any, expire: int | None = None) -> bool:
        if await self.exists(key):
            return False
        return await self.set(key, value, expire)

    async def restore_set_if_absent(self, key, members, expire=None):
        if await self.exists(key):
            return False
        await self.sadd(key, *members)
        if expire is not None:
            await self.expire(key, expire)
        return True

    async def delete(self, key: str) -> bool:
        self.pttl.pop(key, None)
        return (
            self.strings.pop(key, None) is not None
            or self.sets.pop(key, None) is not None
        )

    async def exists(self, key: str) -> bool:
        return key in self.strings or key in self.sets

    async def keys(self, pattern: str = "*") -> list[str]:
        prefix = pattern.rstrip("*")
        return [k for k in [*self.strings, *self.sets] if k.startswith(prefix)]

    async def sadd(self, key: str, *members: Any) -> int:
        if key in self.strings:
            raise RuntimeError(
                "WRONGTYPE Operation against a key holding the wrong kind of value"
            )
        target = self.sets.setdefault(key, set())
        before = len(target)
        target.update(members)
        self.pttl.setdefault(key, -1)
        return len(target) - before

    async def expire(self, key: str, seconds: int) -> bool:
        self.pttl[key] = seconds * 1000
        return True

    async def type_and_pttl_many(self, keys: list[str]) -> dict[str, tuple[str, int]]:
        out: dict[str, tuple[str, int]] = {}
        for key in keys:
            if key in self.strings:
                out[key] = ("string", self.pttl.get(key, -1))
            elif key in self.sets:
                out[key] = ("set", self.pttl.get(key, -1))
            else:
                out[key] = ("none", -2)
        return out


@pytest_asyncio.fixture
async def db(tmp_path):
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    redis = TypedRedis()
    redis.client.dbsize = AsyncMock(side_effect=lambda: len(redis.strings))
    with patch.object(UnifiedDatabase, "__init__", lambda self: None):
        unified = UnifiedDatabase()
    unified.redis_backend = redis
    unified.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    unified.use_redis = True
    unified.redis_circuit_breaker = {
        "failure_count": 0,
        "last_failure_time": None,
        "state": "closed",
        "failure_threshold": 5,
        "reset_timeout": 60,
        "consecutive_successes": 0,
        "half_open_success_threshold": 3,
    }
    unified._operation_lock = None
    unified._event_loop_locks = {}
    unified._locks_thread_lock = threading.Lock()
    unified._sync_integrity_checks = {}
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.config.IS_DEVELOPMENT", False),
    ):
        yield unified


@pytest.mark.asyncio
@pytest.mark.parametrize("key", ["roles:index", "some_future_index:x"])
async def test_file_to_redis_never_overwrites_a_live_set(db, key) -> None:
    db.redis_backend.sets[key] = {"child", "assisted"}
    await db.file_backend.set(key, ["child"])

    await db.perform_full_sync("file_to_redis")

    assert db.redis_backend.sets[key] == {"child", "assisted"}
    assert key not in db.redis_backend.strings


@pytest.mark.asyncio
async def test_lost_registered_set_is_restored_as_a_set(db) -> None:
    await db.file_backend.set("roles:index", ["child", "assisted"])

    result = await db.perform_full_sync("file_to_redis")

    assert not result["errors"], result
    assert db.redis_backend.sets["roles:index"] == {"child", "assisted"}
    assert "roles:index" not in db.redis_backend.strings


@pytest.mark.asyncio
async def test_native_notification_index_survives_redis_loss_and_repeated_sync(db):
    key = "browser:notification_index:paired-device"
    await db.file_backend.set(key, ["pending-alert", "pending-message"], 7200)

    for _ in range(2):
        result = await db.perform_full_sync("file_to_redis")
        assert not result["errors"], result
        assert db.redis_backend.sets[key] == {"pending-alert", "pending-message"}
        assert key not in db.redis_backend.strings
        assert 0 < db.redis_backend.pttl[key] <= 7200_000

    await db.redis_backend.sadd(key, "new-device-alert")
    assert "new-device-alert" in db.redis_backend.sets[key]


@pytest.mark.asyncio
async def test_redis_to_file_carries_the_ttl(db) -> None:
    await db.redis_backend.set("users:long", {"u": 1}, expire=7200)
    await db.redis_backend.set("sess:short", {"s": 1}, expire=600)
    await db.redis_backend.set("users:perm", {"p": 1})

    await db.perform_full_sync("redis_to_file")

    long_ttl = await db.file_backend.ttl_seconds("users:long")
    assert long_ttl is not None and 7100 < long_ttl <= 7200
    assert await db.file_backend.get("sess:short") is None
    assert await db.file_backend.ttl_seconds("users:perm") == -1


@pytest.mark.asyncio
async def test_same_value_file_copy_without_ttl_gets_one(db) -> None:
    await db.file_backend.set("users:old", {"u": 1})
    await db.redis_backend.set("users:old", {"u": 1}, expire=7200)

    await db.perform_full_sync("redis_to_file")

    ttl = await db.file_backend.ttl_seconds("users:old")
    assert ttl is not None and ttl > 7000


@pytest.mark.asyncio
async def test_file_to_redis_restores_with_the_remaining_ttl(db) -> None:
    await db.file_backend.set("users:ttl", {"u": 1}, 30)
    await db.file_backend.set("users:gone", {"u": 2}, 1)
    await asyncio.sleep(1.2)

    await db.perform_full_sync("file_to_redis")

    assert db.redis_backend.strings["users:ttl"] == {"u": 1}
    assert 0 < db.redis_backend.pttl["users:ttl"] <= 30_000
    assert "users:gone" not in db.redis_backend.strings


@pytest.mark.asyncio
async def test_ephemeral_sets_are_not_restored_from_file(db) -> None:
    await db.file_backend.set("cache_tags:dashboard", ["cache:admin:dashboard:x"])
    await db.file_backend.set("admin:active_last_5min", ["admin"])
    await db.file_backend.set("roles:index", ["child"])

    result = await db.perform_full_sync("file_to_redis")

    assert not result["errors"], result
    assert "cache_tags:dashboard" not in db.redis_backend.sets
    assert "admin:active_last_5min" not in db.redis_backend.sets
    assert db.redis_backend.sets["roles:index"] == {"child"}


@pytest.mark.asyncio
async def test_cache_values_are_neither_mirrored_nor_restored(db) -> None:
    await db.redis_backend.set("cache:asset:x", {"v": 1}, expire=7200)
    await db.file_backend.set("cache:asset:y", {"v": 2})

    await db.perform_full_sync("redis_to_file")
    await db.perform_full_sync("file_to_redis")

    assert await db.file_backend.get("cache:asset:x") is None
    assert "cache:asset:y" not in db.redis_backend.strings


@pytest.mark.asyncio
async def test_credentials_are_never_mirrored(db) -> None:
    await db.redis_backend.set("csrf_token:abc", {"t": 1}, expire=7200)

    await db.perform_full_sync("redis_to_file")

    assert await db.file_backend.get("csrf_token:abc") is None


@pytest.mark.asyncio
async def test_purge_removes_resurrected_credentials_once(db) -> None:
    await db.redis_backend.set("csrf_token:resurrected", {"t": 1})
    await db.redis_backend.set("csrf_token:live", {"t": 2}, expire=300)
    await db.redis_backend.set("access_token:resurrected", "sid")
    await db.file_backend.set("csrf_token:stale_copy", {"t": 3})

    await db._purge_resurrected_ephemera_once()

    assert "csrf_token:resurrected" not in db.redis_backend.strings
    assert "access_token:resurrected" not in db.redis_backend.strings
    assert db.redis_backend.strings["csrf_token:live"] == {"t": 2}
    assert await db.file_backend.get("csrf_token:stale_copy") is None

    await db.redis_backend.set("csrf_token:later", {"t": 4})
    await db._purge_resurrected_ephemera_once()
    assert "csrf_token:later" in db.redis_backend.strings


@pytest.mark.asyncio
async def test_role_index_is_rebuilt_from_definitions(monkeypatch) -> None:
    from api.auth.roles import store as store_mod

    fake_db = MagicMock()
    fake_db.smembers = AsyncMock(return_value=set())
    fake_db.keys = AsyncMock(
        return_value=["role:child", "role:assisted", "role:Bad Slug!"]
    )
    fake_db.sadd = AsyncMock(return_value=2)
    monkeypatch.setattr(store_mod, "db", fake_db)
    monkeypatch.setattr(store_mod, "_INDEX_REBUILD_ATTEMPTED", False)

    slugs = await store_mod.RoleStore()._index()

    assert slugs == {"child", "assisted"}
    fake_db.sadd.assert_awaited_once_with("roles:index", "assisted", "child")

    fake_db.keys.reset_mock()
    assert await store_mod.RoleStore()._index() == set()
    fake_db.keys.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["string", "set", "wrong_type"])
async def test_restore_preserves_key_created_after_metadata(db, monkeypatch, kind):
    key = "roles:index" if kind != "string" else "users:restore-race"
    backup = ["stale-member"] if kind != "string" else {"version": "stale"}
    await db.file_backend.set(key, backup)
    original = db._file_value_with_ttl

    async def read_then_publish(k):
        result = await original(k)
        if kind == "set":
            await db.redis_backend.sadd(k, "current-member")
        else:
            await db.redis_backend.set(k, {"version": "current"}, 120)
        return result

    monkeypatch.setattr(db, "_file_value_with_ttl", read_then_publish)
    result = await db.perform_full_sync("file_to_redis")
    assert result["success"] is True
    assert result["keys_synced"] == 0
    if kind == "set":
        assert db.redis_backend.sets[key] == {"current-member"}
    else:
        assert db.redis_backend.strings[key] == {"version": "current"}
        assert db.redis_backend.pttl[key] == 120000


@pytest.mark.parametrize(
    "prefix", ["session:", "access_token:", "refresh_token:", "refresh_replay:"]
)
async def test_session_records_are_excluded_from_automatic_replication(db, prefix):
    live = f"{prefix}live"
    saved = f"{prefix}saved"
    value = {"state": "synthetic"}
    await db.redis_backend.set(live, value, expire=7200)
    await db.file_backend.set(saved, value, 7200)

    assert not (await db.perform_full_sync("bidirectional"))["errors"]
    for key in (live, saved):
        await db._validate_sync_integrity(key, value)

    assert await db.file_backend.get(live) is None
    assert await db.redis_backend.get(saved) is None
    assert await db.redis_backend.get(live) == value
    assert await db.file_backend.get(saved) == value
