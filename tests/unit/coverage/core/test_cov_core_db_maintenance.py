from __future__ import annotations

import asyncio
import gzip
import importlib
import json
import os
import time

import pytest
from _cov_core_helpers import drain_background_tasks, make_db

from api.core import database
from api.core.config import get_config
from api.infrastructure.security.crypto_utils import CryptoUtils


@pytest.fixture
def db(monkeypatch):
    return make_db(monkeypatch)


@pytest.fixture
def file_only_db(monkeypatch):
    return make_db(monkeypatch, redis=False)


async def _no_sleep(*a, **kw):
    return None


async def test_redis_to_file_sync(db):
    r = db.redis_backend
    await r.set("plain:new", {"a": 1})
    await r.set("plain:conflict", {"a": 2})
    await r.set("plain:same", {"a": 3})
    await r.set("plain:short", 1, expire=60)
    await r.set("plain:long", 1, expire=7300)
    await r.set("csrf_token:x", "t")
    r.client.sets["roles:index"] = {b"a"}
    db.file_backend.data["plain:conflict"] = {"a": "old"}
    db.file_backend.data["plain:same"] = {"a": 3}
    db.file_backend.data["plain:long"] = 1
    for i in range(6):
        await r.set(f"plain:bulk{i}", i)
    result = await db.perform_full_sync("redis_to_file")
    assert result["success"] is True
    assert result["conflicts_resolved"] == 1
    assert result["keys_synced"] == 2 + 6
    assert db.file_backend.data["plain:conflict"] == {"a": 2}
    assert "plain:short" not in db.file_backend.data
    assert "csrf_token:x" not in db.file_backend.data
    assert "roles:index" not in db.file_backend.data
    assert db.file_backend.set_calls[-1][0] in {"plain:long"} or any(
        c[0] == "plain:long" and 7299 < c[2] <= 7300 for c in db.file_backend.set_calls
    )


async def test_redis_to_file_per_key_error(db, monkeypatch):
    await db.redis_backend.set("plain:x", 1)
    db.file_backend.fail_ops["get"] = RuntimeError("disk")
    result = await db._sync_redis_to_file()
    assert result["errors"] == ["Failed to sync key plain:x: disk"]


async def test_sync_preconditions(db, file_only_db, monkeypatch):
    res = await file_only_db.perform_full_sync("redis_to_file")
    assert res["success"] is False
    assert res["errors"][0].startswith("Redis not available for sync")
    res = await file_only_db.perform_full_sync("file_to_redis")
    assert res["errors"][0].startswith("Redis not available for sync")
    res = await file_only_db.perform_full_sync("bidirectional")
    assert len(res["errors"]) == 1
    db.file_backend = None
    assert (await db._sync_redis_to_file())["errors"] == [
        "File backend not available for sync"
    ]
    assert (await db._sync_file_to_redis())["errors"] == [
        "File backend not available for sync"
    ]


async def test_sync_top_level_errors(db, monkeypatch):
    async def boom(pattern="*"):
        raise RuntimeError("listing")

    monkeypatch.setattr(db.redis_backend, "keys", boom)
    assert (await db._sync_redis_to_file())["errors"] == [
        "Redis to file sync error: listing"
    ]
    db.file_backend.fail_ops["keys"] = RuntimeError("files")
    assert (await db._sync_file_to_redis())["errors"] == [
        "File to Redis sync error: files"
    ]

    async def gate():
        raise RuntimeError("gate")

    monkeypatch.setattr(db, "_should_attempt_redis", gate)
    res = await db.perform_full_sync("bidirectional")
    assert res["errors"] == ["Full sync failed: gate"]


async def test_file_to_redis_restore(db, monkeypatch):
    client = db.redis_backend.client
    original_eval = client.eval

    async def restore_eval(script, numkeys, *args):
        if "for i = 2, #ARGV, 128 do" not in script:
            return await original_eval(script, numkeys, *args)
        assert numkeys == 1
        key, ttl, *members = args
        if client._exists(key):
            return 0
        await client.sadd(key, *members)
        if int(ttl) > 0:
            await client.expire(key, int(ttl))
        return 1

    monkeypatch.setattr(client, "eval", restore_eval)
    f = db.file_backend
    f.data["plain:missing"] = {"m": 1}
    await f.set("plain:ttl", "x", 500)
    f.data["plain:held"] = "file"
    await db.redis_backend.set("plain:held", "redis")
    f.data["plain:expired"] = "x"
    f.expires["plain:expired"] = time.time() - 5
    f.data["role_members:r"] = ["a", "b"]
    f.data["role_members:scalar"] = "only"
    f.data["role_members:empty"] = []
    await f.set("role_members:ttl", ["z"], 100)
    f.data["cache_tags:x"] = ["skip"]
    f.data["plain:none"] = None
    result = await db.perform_full_sync("file_to_redis")
    assert result["success"] is True
    client = db.redis_backend.client
    assert await db.redis_backend.get("plain:missing") == {"m": 1}
    assert 0 < await client.ttl("plain:ttl") <= 500
    assert await db.redis_backend.get("plain:held") == "redis"
    assert "plain:expired" not in client.strings
    assert client.sets["role_members:r"] == {b"a", b"b"}
    assert client.sets["role_members:scalar"] == {b"only"}
    assert "role_members:empty" not in client.sets
    assert "role_members:ttl" in client.expiry
    assert "cache_tags:x" not in client.sets
    assert result["keys_synced"] == 5


async def test_file_to_redis_without_type_meta(db, monkeypatch):
    del_attr = "type_and_pttl_many"
    monkeypatch.setattr(db.redis_backend, del_attr, None)
    db.file_backend.data["plain:a"] = 1
    db.file_backend.data["plain:b"] = 2
    db.file_backend.data["role_members:s"] = ["x"]
    await db.redis_backend.set("plain:b", 2)
    result = await db._sync_file_to_redis()
    assert result["keys_synced"] == 1
    assert "role_members:s" not in db.redis_backend.client.sets


async def test_file_to_redis_per_key_error(db, monkeypatch):
    db.file_backend.data["plain:a"] = 1

    async def boom(*a):
        raise RuntimeError("w")

    monkeypatch.setattr(db.redis_backend, "set_nx", boom)
    result = await db._sync_file_to_redis()
    assert result["errors"] == ["Failed to sync key plain:a: w"]


async def test_bidirectional_runs_migrations_once(db):
    await db.redis_backend.set("plain:r", 1)
    db.file_backend.data["plain:f"] = 2
    result = await db.perform_full_sync("bidirectional")
    assert result["success"] is True
    assert result["keys_synced"] == 2
    assert await db.get(database._BYTES_MIGRATION_MARKER)
    assert await db.get(database._RESURRECTED_EPHEMERA_MARKER)
    await drain_background_tasks()


async def test_bytes_migration_converges(db):
    r = db.redis_backend
    db.file_backend.data["plain:fwin"] = {"blob": b"\x01\x02"}
    await r.client.set("plain:fwin", json.dumps({"blob": "b'\\x01\\x02'"}))
    await r.set("plain:rwin", {"blob": b"\x03"})
    db.file_backend.data["plain:rwin"] = {"blob": "b'\\x03'"}
    db.file_backend.data["plain:both"] = {"blob": "b'aa'"}
    await r.client.set("plain:both", json.dumps({"blob": "b'bb'"}))
    db.file_backend.data["plain:div"] = 1
    await r.set("plain:div", 2)
    db.file_backend.data["plain:eq"] = 1
    await r.set("plain:eq", 1)
    db.file_backend.data["csrf_token:x"] = "skip"
    db.file_backend.data["plain:none"] = None
    await db._migrate_bytes_serialization_once()
    marker = await db.get(database._BYTES_MIGRATION_MARKER)
    assert marker["converged"] == 2 and marker["both_leak"] == 1
    assert marker["examined"] == 4
    assert await r.get("plain:fwin") == {"blob": b"\x01\x02"}
    assert db.file_backend.data["plain:rwin"] == {"blob": b"\x03"}
    db.file_backend.data["plain:div"] = 99
    await db._migrate_bytes_serialization_once()
    assert db.file_backend.data["plain:div"] == 99
    await drain_background_tasks()


async def test_bytes_migration_guards(db, file_only_db, monkeypatch):
    await file_only_db._migrate_bytes_serialization_once()
    assert file_only_db.file_backend.data == {}

    async def marker_boom(key):
        raise RuntimeError("marker")

    monkeypatch.setattr(db, "get", marker_boom)
    db.file_backend.fail_ops["keys"] = RuntimeError("listing")
    await db._migrate_bytes_serialization_once()
    assert database._BYTES_MIGRATION_MARKER not in db.file_backend.data


async def test_bytes_migration_per_key_error(db, monkeypatch):
    db.file_backend.data["plain:a"] = 1

    async def boom(key):
        raise RuntimeError("x")

    monkeypatch.setattr(db.redis_backend, "get", boom)
    await db._migrate_bytes_serialization_once()
    marker = db.file_backend.data[database._BYTES_MIGRATION_MARKER]
    assert marker["examined"] == 0
    await drain_background_tasks()


async def test_purge_resurrected_ephemera(db, file_only_db, monkeypatch):
    r = db.redis_backend
    await r.client.set("csrf_token:perm", "x")
    await r.client.set("csrf_token:ttl", "x", ex=100)
    db.file_backend.data["access_token:perm"] = "x"
    await db.file_backend.set("access_token:ttl", "x", 100)
    await db._purge_resurrected_ephemera_once()
    assert "csrf_token:perm" not in r.client.strings
    assert "csrf_token:ttl" in r.client.strings
    assert "access_token:perm" not in db.file_backend.data
    assert "access_token:ttl" in db.file_backend.data
    marker = await db.get(database._RESURRECTED_EPHEMERA_MARKER)
    assert marker["redis_purged"] == 1 and marker["file_purged"] == 1
    await db._purge_resurrected_ephemera_once()
    await file_only_db._purge_resurrected_ephemera_once()
    assert file_only_db.file_backend.data == {}

    async def marker_boom(key):
        raise RuntimeError("marker")

    db2 = make_db(monkeypatch)
    monkeypatch.setattr(db2, "get", marker_boom)
    db2.file_backend.fail_ops["keys"] = RuntimeError("x")
    await db2._purge_resurrected_ephemera_once()
    assert database._RESURRECTED_EPHEMERA_MARKER not in db2.file_backend.data
    await drain_background_tasks()


async def test_periodic_sync_schedule_and_stop(db, monkeypatch):
    calls = []

    async def fake_sync(direction):
        calls.append(direction)
        if len(calls) == 1:
            return {"success": False, "errors": ["e"], "keys_synced": 0}
        if len(calls) == 2:
            raise RuntimeError("cycle failed")
        return {"success": True, "errors": [], "keys_synced": 3}

    monkeypatch.setattr(db, "perform_full_sync", fake_sync)
    assert await db.schedule_periodic_sync(interval_minutes=0) is True
    for _ in range(20):
        await asyncio.sleep(0)
        if len(calls) >= 3:
            break
    assert await db.stop_periodic_sync() is True
    assert calls[:3] == ["bidirectional"] * 3
    assert db._sync_task.done()
    fresh = make_db(monkeypatch)
    assert await fresh.stop_periodic_sync() is True


async def test_schedule_periodic_sync_failure(db, monkeypatch):
    def boom(coro):
        coro.close()
        raise RuntimeError("no loop")

    monkeypatch.setattr(database.asyncio, "create_task", boom)
    assert await db.schedule_periodic_sync() is False


async def test_startup_recovery(db, file_only_db, monkeypatch):
    assert (await file_only_db.startup_recovery())["redis_available"] is False
    db.file_backend.data["plain:a"] = 1
    db.file_backend.data["plain:b"] = 2
    result = await db.startup_recovery()
    assert result["recovery_needed"] is True
    assert result["recovery_performed"] is True
    assert result["keys_recovered"] == 2
    for i in range(6):
        await db.redis_backend.set(f"plain:k{i}", i)
    result = await db.startup_recovery()
    assert result["recovery_needed"] is False


async def test_startup_recovery_error_branches(db, monkeypatch):
    db.redis_backend.client.fail_ops["dbsize"] = RuntimeError("x")
    res = await db.startup_recovery()
    assert res["errors"] == ["Failed to check Redis DBSIZE: x"]
    db.redis_backend.client.fail_ops.clear()
    db.file_backend.fail_ops["keys"] = RuntimeError("y")
    res = await db.startup_recovery()
    assert res["errors"] == ["Failed to list file keys: y"]
    db.file_backend = None
    res = await db.startup_recovery()
    assert res["redis_available"] is True and res["recovery_needed"] is False

    db2 = make_db(monkeypatch)
    db2.file_backend.data["plain:a"] = 1

    async def sync_fail():
        return {"keys_synced": 0, "errors": ["broken"]}

    monkeypatch.setattr(db2, "_sync_file_to_redis", sync_fail)
    res = await db2.startup_recovery()
    assert res["errors"] == ["broken"] and res["recovery_performed"] is False

    async def gate():
        raise RuntimeError("gate")

    monkeypatch.setattr(db2, "_should_attempt_redis", gate)
    res = await db2.startup_recovery()
    assert res["errors"] == ["Startup recovery failed: gate"]


async def test_startup_recovery_client_missing(db, monkeypatch):
    async def gate():
        return True

    monkeypatch.setattr(db, "_should_attempt_redis", gate)
    db.redis_backend.client = None
    res = await db.startup_recovery()
    assert res["errors"] == ["Redis client not initialized"]


async def test_data_integrity_check(db, monkeypatch):
    await db.redis_backend.set("users:1", {"u": 1})
    db.file_backend.data["users:1"] = {"u": 1}
    res = await db.data_integrity_check()
    assert res["categories"]["users"] == {
        "redis_count": 1,
        "file_count": 1,
        "in_sync": True,
    }
    assert res["status"] == "healthy"
    db.file_backend.data["device_info:x"] = 1
    res = await db.data_integrity_check()
    assert res["status"] == "redis_empty"
    await db.redis_backend.set("device_info:x", 1)
    await db.redis_backend.set("device_info:y", 1)
    res = await db.data_integrity_check()
    assert res["status"] == "out_of_sync"


async def test_data_integrity_check_detects_different_keys_with_same_count(db):
    await db.redis_backend.set("users:redis", {"u": 1})
    db.file_backend.data["users:file"] = {"u": 1}

    result = await db.data_integrity_check()

    assert result["status"] == "out_of_sync"
    assert result["categories"]["users"] == {
        "redis_count": 1,
        "file_count": 1,
        "in_sync": False,
    }
    assert result["discrepancies"] == [
        "users: Redis and files have different keys despite equal counts"
    ]


async def test_data_integrity_check_degraded_paths(db, monkeypatch):
    db.redis_backend.client.fail_ops["dbsize"] = RuntimeError("d")
    db.file_backend.fail_ops["keys"] = RuntimeError("k")
    res = await db.data_integrity_check()
    assert res["status"] == "error"
    assert "Redis DBSIZE failed: d" in res["discrepancies"]
    db.file_backend = None
    res = await db.data_integrity_check()
    assert res["status"] == "degraded"

    async def gate():
        raise RuntimeError("g")

    monkeypatch.setattr(db, "_should_attempt_redis", gate)
    res = await db.data_integrity_check()
    assert res["status"] == "error"


async def test_data_integrity_category_errors(db, monkeypatch):
    calls = {"n": 0}
    real_keys = db.file_backend.keys

    async def flaky_keys(pattern="*", **_kwargs):
        calls["n"] += 1
        if pattern != "*":
            raise RuntimeError("x")
        return await real_keys(pattern)

    monkeypatch.setattr(db.file_backend, "keys", flaky_keys)

    async def redis_keys(pattern="*"):
        raise RuntimeError("y")

    monkeypatch.setattr(db.redis_backend, "keys", redis_keys)
    res = await db.data_integrity_check()
    assert res["status"] == "error"
    assert "File key listing failed" in res["discrepancies"][0]


async def test_rotate_encryption_keys_guards(db, monkeypatch):
    sec = get_config().security
    monkeypatch.setattr(sec, "ENCRYPT_REDIS_DATA", False)
    assert await db.rotate_encryption_keys() is True
    monkeypatch.setattr(sec, "ENCRYPT_REDIS_DATA", True)
    assert await db.rotate_encryption_keys() is False
    db.allow_unpersisted_rotation = True
    km = importlib.import_module("api.security.key_manager")

    async def boom(*a, **kw):
        raise RuntimeError("km down")

    monkeypatch.setattr(km.key_manager, "rotate_key", boom)
    assert await db.rotate_encryption_keys() is False


async def test_rotate_encryption_keys_no_sensitive_keys(db, monkeypatch):
    sec = get_config().security
    monkeypatch.setattr(sec, "ENCRYPTION_KEY", sec.ENCRYPTION_KEY)
    db.allow_unpersisted_rotation = True
    km = importlib.import_module("api.security.key_manager")

    async def rotate(name, length):
        return "n" * 64

    monkeypatch.setattr(km.key_manager, "rotate_key", rotate)
    await db.set("plain:only", 1)
    assert await db.rotate_encryption_keys() is True
    rotation_keys = [k for k in db.redis_backend.client.strings if "key_rotation:" in k]
    assert len(rotation_keys) == 1
    assert sec.ENCRYPTION_KEY == "n" * 64
    await drain_background_tasks()


async def test_rotate_encryption_keys_rotates_sensitive_key(db, monkeypatch):
    sec = get_config().security
    monkeypatch.setattr(sec, "ENCRYPTION_KEY", sec.ENCRYPTION_KEY)
    db.allow_unpersisted_rotation = True
    km = importlib.import_module("api.security.key_manager")

    async def rotate(name, length):
        return "n" * 64

    monkeypatch.setattr(km.key_manager, "rotate_key", rotate)
    await db.redis_backend.set("users:alice", {"username": "alice"})
    assert await db.rotate_encryption_keys() is True


async def test_verify_encryption_integrity(db, monkeypatch):
    await db.redis_backend.set("users:ok", {"u": 1})
    await db.redis_backend.set("plain:p", 1)
    report = await db.verify_encryption_integrity()
    assert report["status"] == "healthy"
    assert report["encrypted_keys"] == 1 and report["integrity_score"] == 100.0
    sec = get_config().security
    monkeypatch.setattr(sec, "ENCRYPT_REDIS_DATA", False)
    report = await db.verify_encryption_integrity()
    assert report["status"] == "encryption_disabled"


async def test_verify_encryption_integrity_errors(db, monkeypatch):
    for i in range(6):
        await db.redis_backend.set(f"users:{i}", {"u": i})

    async def boom(key):
        raise RuntimeError("decrypt")

    monkeypatch.setattr(db, "get", boom)
    report = await db.verify_encryption_integrity()
    assert report["status"] == "major_issues"
    assert report["corrupted_keys"] == 6 and report["integrity_score"] == 0.0

    async def keys_boom(*a, **kw):
        raise RuntimeError("keys")

    monkeypatch.setattr(db, "keys", keys_boom)
    report = await db.verify_encryption_integrity()
    assert report["status"] == "verification_failed"


async def test_verify_encryption_integrity_minor_and_empty(db, monkeypatch):
    report = await db.verify_encryption_integrity()
    assert report["integrity_score"] == 100.0 and report["status"] == "healthy"
    await db.redis_backend.set("users:a", {"u": 1})
    real_get = db.get

    async def flaky(key):
        if key == "users:a":
            raise RuntimeError("x")
        return await real_get(key)

    monkeypatch.setattr(db, "get", flaky)
    report = await db.verify_encryption_integrity()
    assert report["status"] == "minor_issues"


async def test_verify_encryption_integrity_absent_value_not_corrupted(db):
    db.file_backend.data["users:ghost"] = None
    report = await db.verify_encryption_integrity()
    assert report["corrupted_keys"] == 0


async def test_secure_delete(db, monkeypatch):
    await db.set("users:s", {"u": 1})
    await db.set("plain:s", 1)
    assert await db.secure_delete("users:s") is True
    assert await db.secure_delete("plain:s") is True
    assert await db.secure_delete("plain:missing") is True
    assert await db.get("users:s") is None

    async def boom(key):
        raise RuntimeError("x")

    monkeypatch.setattr(db, "exists", boom)
    assert await db.secure_delete("x") is False
    await drain_background_tasks()


async def test_encryption_statistics(db, monkeypatch):
    await db.redis_backend.set("users:1", 1)
    await db.redis_backend.set("csrf_token:1", 1)
    await db.redis_backend.set("plain:1", 1)
    await db.redis_backend.set("key_rotation:1", {"timestamp": "t1"})
    await db.redis_backend.set("key_rotation:2", {"timestamp": "t2"})
    stats = await db.get_encryption_statistics()
    assert stats["sensitive_keys"] == 2
    assert stats["encryption_by_level"]["critical"] == 1
    assert stats["encryption_by_level"]["high"] == 1
    assert stats["last_key_rotation"] == "t2"
    assert stats["encryption_coverage"] == 100.0

    async def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(db, "keys", boom)
    assert await db.get_encryption_statistics() == {"error": "x"}


async def test_encryption_statistics_no_sensitive(db):
    stats = await db.get_encryption_statistics()
    assert stats["encryption_coverage"] == 100.0 and stats["total_keys"] == 0


@pytest.fixture
def backup_dir(tmp_path, monkeypatch):
    target = tmp_path / "backups"
    monkeypatch.setattr(get_config().database, "BACKUP_DIR", str(target))
    return target


async def test_backup_to_file_and_restore(db, backup_dir, monkeypatch):
    r = db.redis_backend
    await r.set("users:1", {"username": "a"})
    await r.set("plain:ttl", "v", expire=120)
    r.client.sets["roles:index"] = {b"x"}
    assert await db.backup_to_file() is True
    assert db.file_backend.data["users:1"] == {"username": "a"}
    assert any(
        key == "plain:ttl" and value == "v" and 119 < ttl <= 120
        for key, value, ttl in db.file_backend.set_calls
    )
    archives = list(backup_dir.glob("gadnet_backup_*.json.gz.enc"))
    assert len(archives) == 1

    target = make_db(monkeypatch)
    assert await target.restore_from_encrypted_backup(archives[0]) is True
    assert await target.get("users:1") == {"username": "a"}
    await drain_background_tasks()


async def test_backup_skip_paths(db, file_only_db, monkeypatch):
    assert await file_only_db.backup_to_file() is True
    db.file_backend = None
    assert await db.backup_to_file() is False


async def test_backup_integrity_failure(db, backup_dir, monkeypatch):
    await db.redis_backend.set("users:1", {"u": 1})

    async def none_get(key):
        return None

    monkeypatch.setattr(db.redis_backend, "get", none_get)
    assert await db.backup_to_file() is False
    assert db.file_backend.data == {}


async def test_backup_invalid_value_and_key_error(db, backup_dir, monkeypatch):
    await db.redis_backend.set("plain:a", 1)
    await db.redis_backend.set("plain:b", 1)

    async def odd_get(key):
        if key == "plain:a":
            return object()
        raise RuntimeError("x")

    monkeypatch.setattr(db.redis_backend, "get", odd_get)
    assert await db.backup_to_file() is False
    assert db.file_backend.data == {}

    async def boom_bool():
        return True

    monkeypatch.setattr(db, "_verify_redis_data_integrity", boom_bool)

    async def keys_boom(pattern="*"):
        raise RuntimeError("keys")

    monkeypatch.setattr(db.redis_backend, "keys", keys_boom)
    assert await db.backup_to_file() is False


async def test_verify_redis_data_integrity_error(db, monkeypatch):
    async def boom(pattern="*"):
        raise RuntimeError("x")

    monkeypatch.setattr(db.redis_backend, "keys", boom)
    assert await db._verify_redis_data_integrity() is False


async def test_encrypted_backup_requires_encryption(db, backup_dir, monkeypatch):
    sec = get_config().security
    monkeypatch.setattr(sec, "ENCRYPT_REDIS_DATA", False)
    events = []

    async def fake_event(**kw):
        events.append(kw["failure_type"])

    monkeypatch.setattr(database, "_log_encryption_failure_event", fake_event)
    assert await db._create_encrypted_backup(data={"a": 1}) is False
    assert events == ["encryption_disabled"]
    assert list(backup_dir.glob("*.enc")) == []


async def test_encrypted_backup_encrypt_failure(db, backup_dir, monkeypatch):
    def boom(*a, **kw):
        raise ValueError("enc")

    monkeypatch.setattr(database.UnifiedDatabase, "_serialize_and_encrypt", boom)
    assert await db._create_encrypted_backup(data={"a": 1}) is False


async def test_encrypted_backup_walks_keyspace(db, backup_dir):
    await db.set("plain:z", {"z": 1})
    assert await db._create_encrypted_backup() is True
    archive = next(backup_dir.glob("*.enc"))
    blob = CryptoUtils.decrypt_data(
        archive.read_bytes().decode(), get_config().security.ENCRYPTION_KEY
    )
    payload = json.loads(gzip.decompress(blob.encode("latin-1")))
    assert payload["data"]["plain:z"] == {"z": 1}
    await drain_background_tasks()


async def test_cleanup_old_backups(db, tmp_path, monkeypatch):
    d = tmp_path / "old"
    await db._cleanup_old_backups(d)
    d.mkdir()
    old = d / "gadnet_backup_1.json.gz.enc"
    new = d / "gadnet_backup_2.json.gz.enc"
    old.write_bytes(b"x")
    new.write_bytes(b"x")
    past = time.time() - 400 * 86400
    os.utime(old, (past, past))
    await db._cleanup_old_backups(d)
    assert not old.exists() and new.exists()
    monkeypatch.setattr(get_config().database, "BACKUP_RETENTION_DAYS", "bad")
    await db._cleanup_old_backups(d)
    assert new.exists()


async def test_restore_failure_modes(db, tmp_path, monkeypatch):
    assert await db.restore_from_encrypted_backup(tmp_path / "none") is False
    bad = tmp_path / "bad.enc"
    bad.write_bytes(b"garbage")
    assert await db.restore_from_encrypted_backup(bad) is False

    key = get_config().security.ENCRYPTION_KEY

    def write(payload: bytes, name: str):
        p = tmp_path / name
        enc = CryptoUtils.encrypt_data(payload.decode("latin-1"), key)
        p.write_bytes(enc.encode() if isinstance(enc, str) else enc)
        return p

    assert await db.restore_from_encrypted_backup(write(b"notgz", "a")) is False
    p = write(gzip.compress(b"{not json"), "b")
    assert await db.restore_from_encrypted_backup(p) is False
    p = write(gzip.compress(b"[1, 2]"), "c")
    assert await db.restore_from_encrypted_backup(p) is False

    p = write(
        gzip.compress(
            json.dumps(
                {
                    "data": {"plain:x": 1},
                    "backup_version": "3.0.0",
                    "expires_at": {"plain:x": None},
                }
            ).encode()
        ),
        "d",
    )

    async def boom(*a, **kw):
        raise RuntimeError("w")

    monkeypatch.setattr(db, "set", boom)
    assert await db.restore_from_encrypted_backup(p) is False

    sec = get_config().security
    monkeypatch.setattr(sec, "ENCRYPT_REDIS_DATA", False)
    plain = tmp_path / "plain.gz"
    plain.write_bytes(
        gzip.compress(
            json.dumps(
                {"data": {}, "backup_version": "3.0.0", "expires_at": {}}
            ).encode()
        )
    )
    assert await db.restore_from_encrypted_backup(plain) is True


async def test_snapshot_to_disk(db, file_only_db, monkeypatch):
    assert await file_only_db.snapshot_to_disk() is True
    c = db.redis_backend.client
    c.persistence = [{"rdb_last_save_time": 1}, {"rdb_last_save_time": 2}]
    assert await db.snapshot_to_disk() is True
    c.persistence = [
        {"rdb_last_save_time": 5},
        {"rdb_last_save_time": 5, "rdb_bgsave_in_progress": 1},
        {
            "rdb_last_save_time": 5,
            "rdb_bgsave_in_progress": 0,
            "rdb_last_bgsave_status": "ok",
        },
    ]
    c.fail_ops["bgsave"] = RuntimeError("Background save already in progress")
    monkeypatch.setattr(database.asyncio, "sleep", _no_sleep)
    assert await db.snapshot_to_disk() is True
    c.persistence = [{"rdb_last_save_time": 5}]
    c.fail_ops["bgsave"] = RuntimeError("NOPERM")
    assert await db.snapshot_to_disk() is False


async def test_comprehensive_health_check(db, monkeypatch, tmp_path):
    monkeypatch.setattr(get_config().database, "DATA_DIR", str(tmp_path / "d"))
    database.set_db(db)
    try:
        report = await db.comprehensive_health_check()
    finally:
        database.set_db(None)
    assert report["components"]["redis"]["read_write_test"] is True
    assert report["components"]["file_backend"]["read_write_test"] is True
    assert report["components"]["database_operations"]["status"] == "healthy"
    assert report["overall_status"] == "healthy"
    await drain_background_tasks()


async def test_comprehensive_health_check_degraded(db, monkeypatch, tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(get_config().database, "DATA_DIR", str(blocker / "sub"))
    db.use_redis = False
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("down")
    for _ in range(database.CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        await db._record_redis_failure()
    monkeypatch.setattr(
        db,
        "get_encryption_statistics",
        _async_value({"encryption_coverage": 50}),
    )
    database.set_db(db)
    try:
        report = await db.comprehensive_health_check()
    finally:
        database.set_db(None)
    assert report["overall_status"] == "critical"
    assert "Redis unavailable - operating on file fallback" in report["warnings"]
    assert "Encryption coverage: 50%" in report["warnings"]
    assert report["components"]["redis"] == {
        "available": False,
        "reason": "redis_disabled",
    }
    await drain_background_tasks()


def _async_value(value):
    async def _f(*a, **kw):
        return value

    return _f


async def test_comprehensive_health_check_error(db, monkeypatch):
    monkeypatch.setattr(db, "_check_redis_health", _raise_async)
    database.set_db(db)
    try:
        report = await db.comprehensive_health_check()
    finally:
        database.set_db(None)
    assert report["overall_status"] == "error"
    await drain_background_tasks()


async def _raise_async(*a, **kw):
    raise RuntimeError("probe")


async def test_check_redis_health_failure(db):
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("x")
    res = await db._check_redis_health()
    assert res == {
        "available": False,
        "error": "x",
        "ping_successful": False,
        "read_write_test": False,
    }


def test_serialize_and_encrypt_roundtrip():
    key = get_config().security.ENCRYPTION_KEY
    blob = database.UnifiedDatabase._serialize_and_encrypt(
        {"data": {"a": 1}, "backup_version": "3.0.0", "expires_at": {"a": None}}, key
    )
    plain = CryptoUtils.decrypt_data(blob.decode(), key)
    assert json.loads(gzip.decompress(plain.encode("latin-1"))) == {
        "data": {"a": 1},
        "backup_version": "3.0.0",
        "expires_at": {"a": None},
    }


async def test_unified_log_encryption_failure(db, monkeypatch):
    seen = []

    async def fake_event(**kw):
        seen.append(kw)

    monkeypatch.setattr(database, "_log_encryption_failure_event", fake_event)
    await db._log_encryption_failure("users:x", "t", "m")
    assert seen == [
        {
            "key": "users:x",
            "failure_type": "t",
            "error_message": "m",
            "backend": "database",
            "is_sensitive": True,
        }
    ]


async def test_encrypted_archive_preserves_binary_and_literal_repr(db, tmp_path):
    key = get_config().security.ENCRYPTION_KEY
    original = {
        "nested": [b"\x00\xff", {"credential": b"\x01\x00"}],
        "empty": b"",
        "literal": "b'legitimate text'",
    }
    blob = database.UnifiedDatabase._serialize_and_encrypt(
        {
            "data": {"plain:binary": original},
            "backup_version": "3.0.0",
            "expires_at": {"plain:binary": None},
        },
        key,
    )
    path = tmp_path / "binary.enc"
    path.write_bytes(blob)
    assert await db.restore_from_encrypted_backup(path) is True
    assert await db.get("plain:binary") == original


async def test_encrypted_archive_rejected_write_is_failure(db, tmp_path, monkeypatch):
    key = get_config().security.ENCRYPTION_KEY
    path = tmp_path / "rejected.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "data": {"plain:one": 1},
                "backup_version": "3.0.0",
                "expires_at": {"plain:one": None},
            },
            key,
        )
    )

    async def reject(*args, **kwargs):
        return False

    monkeypatch.setattr(db, "set", reject)
    assert await db.restore_from_encrypted_backup(path) is False


async def test_encrypted_archive_exception_write_is_failure(db, tmp_path, monkeypatch):
    key = get_config().security.ENCRYPTION_KEY
    path = tmp_path / "exception.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "data": {"plain:one": 1},
                "backup_version": "3.0.0",
                "expires_at": {"plain:one": None},
            },
            key,
        )
    )

    async def reject(*args, **kwargs):
        raise OSError("synthetic write failure")

    monkeypatch.setattr(db, "set", reject)
    assert await db.restore_from_encrypted_backup(path) is False


async def test_versioned_archive_literal_repr_remains_text(db, tmp_path):
    key = get_config().security.ENCRYPTION_KEY
    plain = json.dumps(
        {
            "data": {"plain:legacy": {"value": "b'old literal'"}},
            "backup_version": "3.0.0",
            "expires_at": {"plain:legacy": None},
        }
    )
    blob = CryptoUtils.encrypt_data(
        gzip.compress(plain.encode()).decode("latin-1"), key
    )
    path = tmp_path / "legacy.enc"
    path.write_bytes(blob.encode())
    assert await db.restore_from_encrypted_backup(path) is True
    assert await db.get("plain:legacy") == {"value": "b'old literal'"}


async def test_archive_partial_failure_reports_false_and_keeps_other_attempts(
    db, tmp_path, monkeypatch
):
    key = get_config().security.ENCRYPTION_KEY
    path = tmp_path / "partial.enc"
    path.write_bytes(
        database.UnifiedDatabase._serialize_and_encrypt(
            {
                "data": {"plain:bad": 1, "plain:good": 2},
                "backup_version": "3.0.0",
                "expires_at": {"plain:bad": None, "plain:good": None},
            },
            key,
        )
    )
    seen = []

    async def save(name, value):
        seen.append((name, value))
        return name == "plain:good"

    monkeypatch.setattr(db, "set", save)
    assert await db.restore_from_encrypted_backup(path) is False
    assert seen == [("plain:bad", 1), ("plain:good", 2)]


async def test_archive_malformed_bytes_fails_before_any_write(
    db, tmp_path, monkeypatch
):
    key = get_config().security.ENCRYPTION_KEY
    plain = json.dumps(
        {
            "data": {"plain:good": 1, "plain:bad": {"__bytes__": True}},
            "backup_version": "3.0.0",
            "expires_at": {"plain:good": None, "plain:bad": None},
        }
    )
    blob = CryptoUtils.encrypt_data(
        gzip.compress(plain.encode()).decode("latin-1"), key
    )
    path = tmp_path / "malformed.enc"
    path.write_bytes(blob.encode())
    seen = []

    async def save(*args, **kwargs):
        seen.append(args)
        return True

    monkeypatch.setattr(db, "set", save)
    assert await db.restore_from_encrypted_backup(path) is False
    assert seen == []
