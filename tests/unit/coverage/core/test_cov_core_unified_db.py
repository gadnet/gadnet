from __future__ import annotations

import asyncio
import time
import types
from unittest.mock import AsyncMock

import pytest
import redis.asyncio as aioredis
from _cov_core_helpers import FakeFileBackend, drain_background_tasks, make_db

from api.core import database
from api.core.exceptions import StorageError


@pytest.fixture
def db(monkeypatch):
    instance = make_db(monkeypatch)
    return instance


@pytest.fixture
def file_only_db(monkeypatch):
    return make_db(monkeypatch, redis=False)


async def test_set_get_writes_both_backends(db):
    assert await db.set("plain:a", {"n": 1})
    await drain_background_tasks()
    assert await db.get("plain:a") == {"n": 1}
    assert db.file_backend.data["plain:a"] == {"n": 1}
    assert db.redis_backend.client.strings["plain:a"] == b'{"n": 1}'


async def test_ephemeral_write_skips_file_backend(db):
    assert await db.set("plain:short", 1, expire=60)
    assert await db.set("request_history:1.2.3.4", [1])
    assert await db.set("plain:hot", {"x": 1}, durable=False)
    assert db.file_backend.data == {}
    db.redis_backend.client.strings.clear()
    assert await db.get("plain:short") == 1
    assert await db.get("request_history:9.9.9.9") is None
    assert await db.mget(["plain:short", "request_history:9", "plain:hot"]) == [
        1,
        None,
        {"x": 1},
    ]


async def test_get_falls_back_to_file_when_redis_down(file_only_db):
    file_only_db.file_backend.data["k:1"] = "v"
    assert await file_only_db.get("k:1") == "v"
    assert file_only_db._last_redis_skip_reason.startswith("use_redis_false")
    file_only_db.file_backend = None
    assert await file_only_db.get("k:1") is None


async def test_get_redis_exception_records_failure(db, monkeypatch):
    async def boom(key):
        raise ConnectionError("down")

    monkeypatch.setattr(db.redis_backend, "get", boom)
    db.file_backend.data["k"] = 5
    assert await db.get("k") == 5
    assert db.redis_circuit_breaker["failure_count"] == 1


@pytest.mark.parametrize("error", [aioredis.ConnectionError, aioredis.TimeoutError])
async def test_get_transport_failures_open_breaker_while_using_file_fallback(db, error):
    db.redis_backend.client.fail_ops["get"] = error("Redis unreachable")
    db.file_backend.data["k"] = "saved"
    breaker = db.redis_circuit_breaker

    for count in range(1, breaker["failure_threshold"] + 1):
        assert await db.get("k") == "saved"
        assert breaker["failure_count"] == count
    assert breaker["state"] == "open"

    del db.redis_backend.client.fail_ops["get"]
    for _ in range(breaker["half_open_success_threshold"]):
        assert await db.get("k") == "saved"
    assert breaker["state"] == "closed"
    assert breaker["failure_count"] == 0


async def test_dev_mode_bypass(monkeypatch):
    from api.core import config as config_module

    instance = make_db(monkeypatch)
    monkeypatch.setattr(config_module, "IS_WINDOWS", True)
    assert await instance._should_attempt_redis() is False
    assert instance._last_redis_skip_reason == "windows_dev_mode"
    monkeypatch.setattr(config_module, "IS_WINDOWS", False)
    monkeypatch.setattr(config_module, "IS_DEVELOPMENT", True)
    assert await instance._should_attempt_redis() is False
    assert instance._last_redis_skip_reason == "development_mode"


async def test_should_attempt_connects_and_recovers(db, monkeypatch):
    db.redis_backend._initialized = False
    db.use_redis = False

    async def connect():
        db.redis_backend._initialized = True

    monkeypatch.setattr(db.redis_backend, "_connect", connect)
    assert await db._should_attempt_redis() is True
    assert db.use_redis is True


async def test_should_attempt_connect_failure(db, monkeypatch):
    db.redis_backend._initialized = False
    db.redis_backend.client = None

    async def connect():
        raise ConnectionError("refused")

    monkeypatch.setattr(db.redis_backend, "_connect", connect)
    assert await db._should_attempt_redis() is False
    assert db._last_redis_skip_reason == (
        "not_initialized_reconnect_failed: ConnectionError"
    )


async def test_should_attempt_probe_recovers_use_redis(db):
    db.use_redis = False
    assert await db._should_attempt_redis() is True
    assert db.use_redis is True
    db.use_redis = False
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("x")
    assert await db._should_attempt_redis() is False


async def test_breaker_open_half_open_and_close(db):
    for _ in range(database.CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        await db._record_redis_failure()
    assert db.redis_circuit_breaker["state"] == "open"
    status = db.get_circuit_breaker_status()
    assert status["using_file_fallback"] is True and status["redis_available"] is False
    assert await db._should_attempt_redis() is True
    assert db.redis_circuit_breaker["state"] == "half-open"
    assert await db._should_attempt_redis() is True
    for _ in range(database.CIRCUIT_BREAKER_HALF_OPEN_THRESHOLD):
        await db._record_redis_success()
    assert db.redis_circuit_breaker["state"] == "closed"


async def test_breaker_open_stays_open_when_ping_fails(db):
    for _ in range(database.CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        await db._record_redis_failure()
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("x")
    assert await db._should_attempt_redis() is False
    assert db._last_redis_skip_reason.startswith("circuit_breaker_open")
    db.redis_circuit_breaker["last_failure_time"] = time.time() - 10_000
    assert await db._should_attempt_redis() is True
    assert db.redis_circuit_breaker["state"] == "half-open"
    await db._record_redis_failure()
    assert db.redis_circuit_breaker["state"] == "open"


@pytest.mark.parametrize("concurrent_state", ["half-open", "closed"])
async def test_breaker_reopened_by_another_operation(db, monkeypatch, concurrent_state):
    for _ in range(database.CIRCUIT_BREAKER_FAILURE_THRESHOLD):
        await db._record_redis_failure()

    async def ping_after_other_operation():
        db.redis_circuit_breaker["state"] = concurrent_state
        return True

    monkeypatch.setattr(db, "_probe_client_ping", ping_after_other_operation)
    assert await db._should_attempt_redis() is True
    assert db.redis_circuit_breaker["state"] == concurrent_state


async def test_breaker_unknown_state_and_half_open_failure(db):
    db.redis_circuit_breaker["state"] = "weird"
    assert await db._should_attempt_redis() is False
    db.redis_circuit_breaker.update({"state": "half-open", "failure_count": 0})
    await db._record_redis_failure()
    assert db.redis_circuit_breaker["state"] == "open"


async def test_try_redis_operation(db):
    async def ok():
        return 7

    async def bad():
        raise RuntimeError("x")

    assert await db._try_redis_operation("op", ok) == (True, 7)
    assert await db._try_redis_operation("op", ok()) == (True, 7)
    assert await db._try_redis_operation("op", bad, log_key="k") == (False, None)
    db.use_redis = False
    db.redis_backend.client = None
    assert await db._try_redis_operation("op", ok) == (False, None)


async def test_mget_combines_backends(db, monkeypatch):
    await db.redis_backend.set("a", 1)
    db.file_backend.data["b"] = 2
    assert await db.mget(["a", "b", "c"]) == [1, 2, None]
    assert await db.mget([]) == []
    await db.redis_backend.set("b", 2)
    assert await db.mget(["a", "b"]) == [1, 2]

    async def boom(keys):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "mget", boom)
    assert await db.mget(["b"]) == [2]

    async def attr(keys):
        raise AttributeError("no mget")

    monkeypatch.setattr(db.redis_backend, "mget", attr)
    assert await db.mget(["b"]) == [2]


async def test_set_redis_false_and_exception(db, monkeypatch):
    async def false_set(*a):
        return False

    monkeypatch.setattr(db.redis_backend, "set", false_set)
    assert await db.set("x:1", 1) is True
    assert db.redis_circuit_breaker["failure_count"] == 1

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "set", boom)
    assert await db.set("x:2", 1) is True
    assert db.redis_circuit_breaker["failure_count"] == 2
    await drain_background_tasks()


async def test_update_fields_atomic(db, monkeypatch):
    out = await db.update_fields_atomic("dev:1", {"name": "n"}, {"mac": "m"})
    assert out == {"mac": "m", "name": "n"}
    out = await db.update_fields_atomic("dev:1", {"z": 1})
    assert out == {"mac": "m", "name": "n", "z": 1}
    assert await db.update_fields_atomic("dev:new", {"a": 1}) == {"a": 1}

    async def no_write(*a, **kw):
        return False

    monkeypatch.setattr(db, "set", no_write)
    with pytest.raises(StorageError):
        await db.update_fields_atomic("dev:1", {"x": 1})

    async def boom(key):
        raise RuntimeError("read failed")

    monkeypatch.setattr(db, "get", boom)
    monkeypatch.setattr(database.asyncio, "sleep", _no_sleep)
    with pytest.raises(StorageError, match="after 3 attempts"):
        await db.update_fields_atomic("dev:1", {"x": 1})
    await drain_background_tasks()


async def _no_sleep(*a, **kw):
    return None


async def test_set_nx_paths(db, file_only_db, monkeypatch):
    assert await db.set_nx("plain:n", {"v": 1}) is True
    assert db.file_backend.data["plain:n"] == {"v": 1}
    assert await db.set_nx("plain:n", {"v": 2}) is False
    assert await db.set_nx("lock:x", 1, expire=30) is True
    assert "lock:x" not in db.file_backend.data

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "set_nx", boom)
    assert await db.set_nx("plain:m", 1) is True
    assert await db.set_nx("plain:m", 1) is False

    assert await file_only_db.set_nx("f:1", 1) is True
    assert await file_only_db.set_nx("f:1", 2) is False
    assert await file_only_db.set_nx("f:2", 2, expire=5) is False


async def test_create_and_delete_user(db):
    ok, err = await db.create_user_atomic("u-1", "alice", "a@x", {"username": "alice"})
    assert (ok, err) == (True, None)
    assert await db.create_user_atomic("u-2", "alice", "b@x", {}) == (
        False,
        "Username already exists",
    )
    assert await db.create_user_atomic("u-2", "bob", "a@x", {}) == (
        False,
        "Email already exists",
    )
    assert await db.create_user_atomic("u-1", "carol", "c@x", {}) == (
        False,
        "User UUID collision - please retry",
    )
    await drain_background_tasks()
    user = await db.get_user_by_username("alice")
    assert user == {"username": "alice"}
    assert await db.get_user_by_username("nobody") is None
    assert await db.delete_user_with_indexes("missing") is False


async def test_create_user_exception_cleans_up(db, monkeypatch):
    async def boom(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(db, "set_nx", boom)
    ok, err = await db.create_user_atomic("u", "n", "e", {})
    assert ok is False and "boom" in err


async def test_delete_user_with_indexes(db, monkeypatch):
    from api.core.database_keys import DatabaseKeys

    await db.create_user_atomic(
        "u-9", "dave", "d@x", {"username": "dave", "email": "d@x"}
    )
    assert await db.delete_user_with_indexes("u-9") is True
    assert await db.get(DatabaseKeys.username_index_key("dave")) is None

    async def boom(key):
        raise RuntimeError("x")

    monkeypatch.setattr(db, "get", boom)
    assert await db.delete_user_with_indexes("u-9") is False
    assert await db.get_user_by_username("dave") is None
    await drain_background_tasks()


async def test_get_user_safe(db, monkeypatch):
    uid = "12345678-1234-1234-1234-123456789abc"
    await db.create_user_atomic(uid, "erin", "e@x", {"username": "erin"})
    await db.set("users:legacy_name", {"username": "legacy_name"})
    assert await db.get_user_safe("") is None
    assert await db.get_user_safe(uid) == {"username": "erin"}
    assert await db.get_user_safe("erin") == {"username": "erin"}
    assert await db.get_user_safe("legacy_name") == {"username": "legacy_name"}
    assert await db.get_user_safe("ffffffff-1234-1234-1234-123456789abc") is None

    async def boom(name):
        raise RuntimeError("x")

    monkeypatch.setattr(db, "get_user_by_username", boom)
    assert await db.get_user_safe("erin") is None
    await drain_background_tasks()


async def test_validate_sync_integrity_paths(db):
    db.file_backend.data["k:1"] = {"a": 1}
    assert await db._validate_sync_integrity("k:1", {"a": 1}) is True
    await db.redis_backend.set("k:2", {"a": 2})
    db.file_backend.data["k:2"] = {"a": "old"}
    assert await db._validate_sync_integrity("k:2") is True
    assert db.file_backend.data["k:2"] == {"a": 2}
    await db.redis_backend.set("k:3", "v")
    assert await db._validate_sync_integrity("k:3") is True
    assert db.file_backend.data["k:3"] == "v"
    db.file_backend.data["k:4"] = {"r": 1}
    assert await db._validate_sync_integrity("k:4") is True
    assert await db.redis_backend.get("k:4") == {"r": 1}
    await db.file_backend.set("k:5", "t", 100)
    assert await db._validate_sync_integrity("k:5") is True
    assert 0 < await db.redis_backend.client.ttl("k:5") <= 100


async def test_validate_sync_integrity_conflict_file_wins(db, monkeypatch):
    await db.redis_backend.set("k:c", {"a": 2})
    db.file_backend.data["k:c"] = {"a": "file"}
    answers = iter([True, False])

    async def gate():
        return next(answers)

    monkeypatch.setattr(db, "_should_attempt_redis", gate)
    assert await db._validate_sync_integrity("k:c") is True
    assert await db.redis_backend.get("k:c") == {"a": "file"}


async def test_validate_sync_integrity_errors(db, monkeypatch):
    db.file_backend.fail_ops["get"] = RuntimeError("x")

    async def boom(key):
        raise RuntimeError("redis")

    monkeypatch.setattr(db.redis_backend, "get", boom)
    assert await db._validate_sync_integrity("k:e") is True

    async def gate():
        raise RuntimeError("gate")

    monkeypatch.setattr(db, "_should_attempt_redis", gate)
    assert await db._validate_sync_integrity("k:e") is False


async def test_delete_and_delete_many(db, monkeypatch):
    await db.set("k:a", 1)
    await db.set("k:b", 2)
    await db.set("k:eph", 3, expire=10)
    assert await db.delete("k:a") is True
    assert await db.delete("k:eph") is True
    assert await db.delete_many(["k:b"]) == [True]
    assert await db.delete_many([]) == []

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "delete", boom)
    monkeypatch.setattr(db.redis_backend, "delete_many", boom)
    db.file_backend.data["k:c"] = 1
    assert await db.delete("k:c") is True
    db.file_backend.data["k:d"] = 1
    assert await db.delete_many(["k:d", "k:x"]) == [True, False]
    await drain_background_tasks()


async def test_exists_paths(db, file_only_db):
    await db.redis_backend.set("k", 1)
    assert await db.exists("k") is True
    assert await db.exists("nope") is False
    db._ephemeral_cache.set("local-only", 1, 30)
    assert await db.exists("local-only") is False
    assert await db.exists("local-only", include_fallback_on_miss=True) is True
    file_only_db._ephemeral_cache.set("e", 1, 30)
    assert await file_only_db.exists("e") is True
    assert await file_only_db.exists("request_history:x") is False
    file_only_db.file_backend.data["f"] = 1
    assert await file_only_db.exists("f") is True
    file_only_db.file_backend = None
    assert await file_only_db.exists("f") is False


async def test_fixed_window_reset_removes_local_expiring_counter(
    file_only_db, monkeypatch
):
    from api.infrastructure.middleware.rate_limiting import limiter

    monkeypatch.setattr(limiter, "db", file_only_db)
    strategy = limiter.FixedWindowStrategy()
    result = await strategy.check_rate_limit("router", 1, 60)
    assert result.result == limiter.RateLimitResult.ALLOWED
    start = int(result.reset_time.timestamp()) - 60
    key = f"rate_limit:fixed:router:{start}"
    assert await file_only_db.exists(key)
    assert not file_only_db.file_backend.data
    assert await strategy.reset_rate_limit("router") is True
    assert not await file_only_db.exists(key)


async def test_incr_expire_and_passthroughs(db, file_only_db):
    assert await db.incr("ctr", 2) == 2
    assert await file_only_db.incr("ctr") is None
    await db.redis_backend.set("ttl:k", 1)
    assert await db.expire("ttl:k", 5) is True
    assert await file_only_db.expire("ttl:k", 5) is False
    assert await db.zadd("z", "a", 1) == 1
    await db.zadd("z", "b", 2)
    assert await db.zrevrange("z", 0, -1) == ["b", "a"]
    assert await db.zrevrangebyscore("z", 0, 5, withscores=True) == [
        ("b", 2.0),
        ("a", 1.0),
    ]
    assert await db.zcard("z") == 2
    assert await db.zcount("z", 0, 1) == 1
    assert await db.zrem("z", "a") == 1
    assert await db.zremrangebyscore("z", 0, 5) == 1


async def test_keys_access_control(db):
    await db.set("users:1", 1)
    await db.set("plain:1", 1)
    db._ephemeral_cache.set("users:local-only", 1, 30)
    db._ephemeral_cache.set("plain:local-only", 1, 30)
    assert set(await db.keys("*")) >= {"users:1", "plain:1"}
    admin = {"username": "adm", "roles": ["admin"]}
    assert "users:1" not in await db.keys("*", user_context=admin)
    local_keys = await db.keys("*", user_context=admin, include_ephemeral=True)
    assert "plain:local-only" in local_keys
    assert "users:local-only" not in local_keys
    assert "plain:local-only" not in await db.keys("*")
    with pytest.raises(PermissionError):
        await db.keys("*", user_context={"username": "u", "roles": ["user"]})
    with pytest.raises(PermissionError):
        await db.keys("*secret*", user_context=admin)
    await drain_background_tasks()


async def test_keys_scan_count_is_opt_in_and_preserves_file_redis_union(db):
    db.redis_backend.client.strings["retention:redis-only"] = b"1"
    db.file_backend.data["retention:file-only"] = 2
    counts = []
    real_scan = db.redis_backend.client.scan

    async def tracking_scan(cursor=0, match="*", count=100):
        counts.append(count)
        return await real_scan(cursor=cursor, match=match, count=count)

    db.redis_backend.client.scan = tracking_scan

    assert set(await db.keys("retention:*")) == {
        "retention:redis-only",
        "retention:file-only",
    }
    assert counts and set(counts) == {100}

    counts.clear()
    assert set(await db.keys("retention:*", scan_count=500)) == {
        "retention:redis-only",
        "retention:file-only",
    }
    assert counts and set(counts) == {500}


@pytest.mark.parametrize("scan_count", [0, 501, True, 100.0])
async def test_keys_scan_count_rejects_invalid_value(db, scan_count):
    with pytest.raises(ValueError, match="scan_count"):
        await db.keys("*", scan_count=scan_count)


async def test_count_keys_cached(db, monkeypatch):
    await db.set("cnt:1", 1)
    await db.set("cnt:2", 1)
    assert await db.count_keys("cnt:*") == 2
    await db.set("cnt:3", 1)
    assert await db.count_keys("cnt:*") == 2
    assert await db.count_keys("cnt:*", ttl_seconds=0) == 3

    async def boom(*a, **kw):
        raise RuntimeError("x")

    monkeypatch.setattr(db, "keys", boom)
    assert await db.count_keys("cnt:*", ttl_seconds=0) == 3
    assert await db.count_keys("other:*") == 0
    await drain_background_tasks()


async def test_scan_redis_and_file(db, file_only_db, monkeypatch):
    for k in ("s:1", "s:2", "s:3"):
        await db.redis_backend.set(k, 1)
    cursor, keys = await db.scan(0, "s:*", 10)
    assert keys == ["s:1", "s:2"] and cursor == 2
    for k in ("f:1", "f:2", "f:3"):
        file_only_db.file_backend.data[k] = 1
    cursor, keys = await file_only_db.scan(0, "f:*", 2)
    assert cursor < 0 and keys == ["f:1", "f:2"]
    assert await file_only_db.scan(cursor, "f:*", 2) == (0, ["f:3"])
    file_only_db.file_backend = None
    with pytest.raises(ConnectionError, match="No storage backend"):
        await file_only_db.scan(0, "*")

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "scan", boom)
    db.file_backend.data["s:9"] = 1
    assert await db.scan(0, "s:*") == (0, ["s:9"])
    db.file_backend.fail_ops["keys"] = RuntimeError("x")
    with pytest.raises(RuntimeError, match="x"):
        await db.scan(0, "s:*")


async def test_scan_iter(db, file_only_db, monkeypatch):
    for k in ("i:1", "i:2", "i:3"):
        await db.redis_backend.set(k, 1)
    assert [k async for k in db.scan_iter("i:*")] == ["i:1", "i:2", "i:3"]
    file_only_db.file_backend.data.update({"i:a": 1, "i:b": 2})
    assert [k async for k in file_only_db.scan_iter("i:*")] == ["i:a", "i:b"]

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "scan", boom)
    db.file_backend.data["i:f"] = 1
    assert [k async for k in db.scan_iter("i:*")] == ["i:f"]


async def test_delete_pattern(db, monkeypatch):
    for k in ("dp:1", "dp:2"):
        await db.set(k, 1)
    assert await db.delete_pattern("dp:*") == 4

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "delete_pattern", boom)
    db.file_backend.fail_ops["delete_pattern"] = RuntimeError("x")
    assert await db.delete_pattern("dp:*") == 0
    await drain_background_tasks()


async def test_set_ops_across_backends(db, file_only_db, monkeypatch):
    assert await db.sadd("role_members:r", "a", "b") == 2
    assert db.file_backend.sets["role_members:r"] == {"a", "b"}
    assert await db.smembers("role_members:r") == {"a", "b"}
    assert await db.sismember("role_members:r", "a") is True
    assert await db.srem("role_members:r", "a") == 1
    assert await db.sadd("unregistered:fam:1", "x") == 1
    assert "unregistered:fam:" in database._UNREGISTERED_SET_WARNED
    database._UNREGISTERED_SET_WARNED.discard("unregistered:fam:")

    file_only_db.file_backend.sets["role_members:f"] = {"z"}
    assert await file_only_db.smembers("role_members:f") == {"z"}
    assert await file_only_db.sismember("role_members:f", "z") is True
    file_only_db.file_backend = None
    assert await file_only_db.smembers("role_members:f") == set()
    assert await file_only_db.sismember("role_members:f", "z") is False

    async def boom(*a):
        raise ConnectionError("x")

    for name in ("sadd", "srem"):
        monkeypatch.setattr(db.redis_backend, name, boom)
    db.file_backend.fail_ops["sadd"] = RuntimeError("x")
    db.file_backend.fail_ops["srem"] = RuntimeError("x")
    assert await db.sadd("role_members:r", "c") == 0
    assert await db.srem("role_members:r", "c") == 0


async def test_increment_paths(db, file_only_db, monkeypatch):
    assert await db.increment("inc:a", 3) == 3
    assert await file_only_db.increment("inc:b", 2) == 2
    file_only_db.file_backend.data["inc:c"] = "5"
    assert await file_only_db.increment("inc:c") == 6

    async def none_incr(*a):
        return None

    monkeypatch.setattr(db.redis_backend, "incr", none_incr)
    db.file_backend.data["inc:d"] = 1
    assert await db.increment("inc:d") == 2

    async def boom(*a):
        raise ConnectionError("x")

    monkeypatch.setattr(db.redis_backend, "incr", boom)
    assert await db.increment("inc:d") >= 2
    file_only_db.file_backend.data["inc:e"] = "not-a-number"
    assert await file_only_db.increment("inc:e") == 0
    await drain_background_tasks()


async def test_rpush_and_blpop(db, file_only_db, monkeypatch):
    assert await db.rpush("q:1", {"a": 1}, "b") == 2
    assert await db.blpop("q:1") == ("q:1", {"a": 1})
    assert await db.blpop("q:1") == ("q:1", "b")
    assert await db.blpop("q:1") is None

    monkeypatch.setattr(database.asyncio, "sleep", _no_sleep)
    assert await file_only_db.rpush("q:f", 1) == 1
    file_only_db.file_backend.data["q:s"] = "scalar"
    assert await file_only_db.rpush("q:s", 2) == 2
    assert await file_only_db.blpop("q:f", timeout=1) == ("q:f", 1)
    assert await file_only_db.blpop("q:empty", timeout=2) is None
    assert await file_only_db.blpop("q:empty", timeout=0) is None

    db.redis_backend.client.fail_ops["rpush"] = ConnectionError("x")
    db.redis_backend.client.fail_ops["blpop"] = ConnectionError("x")
    assert await db.rpush("q:x", 1) == 1
    assert await db.blpop("q:x", timeout=1) == ("q:x", 1)

    async def boom(key):
        raise RuntimeError("x")

    monkeypatch.setattr(file_only_db, "get", boom)
    assert await file_only_db.rpush("q:y", 1) == 0
    assert await file_only_db.blpop("q:y", timeout=1) is None
    await drain_background_tasks()


async def test_execute_lua(db, file_only_db, monkeypatch):
    assert await db.execute_lua("return 1", ["k"], ["a"]) == 2
    assert await file_only_db.execute_lua("return 1", [], []) is None

    async def boom(*a):
        raise RuntimeError("x")

    monkeypatch.setattr(db.redis_backend, "execute_lua", boom)
    assert await db.execute_lua("return 1", [], []) is None


async def test_ping(db, file_only_db, monkeypatch):
    assert await db.ping() is True
    db.redis_backend.client.fail_ops["ping"] = RuntimeError("Event loop is closed")
    assert await db.ping() is False
    db.redis_backend.client.fail_ops["ping"] = ConnectionError("x")
    fallback_ping = AsyncMock(return_value=True)
    monkeypatch.setattr(db.file_backend, "ping", fallback_ping, raising=False)
    assert await db.ping() is True
    fallback_ping.assert_awaited_once_with()
    assert await db.ping(primary_only=True) is False
    fallback_ping.assert_awaited_once_with()
    monkeypatch.setattr(
        file_only_db.file_backend, "ping", AsyncMock(return_value=False), raising=False
    )
    assert await file_only_db.ping() is False


async def test_operation_lock_per_loop(db):
    lock1 = db._get_operation_lock()
    assert db._get_operation_lock() is lock1
    loop_id = id(asyncio.get_running_loop())
    assert db._event_loop_locks[loop_id] is lock1


def test_operation_lock_without_loop(monkeypatch):
    instance = make_db(monkeypatch)
    assert isinstance(instance._get_operation_lock(), asyncio.Lock)


def test_deprecated_properties_and_pipeline(db):
    with pytest.warns(DeprecationWarning, match="deprecated"):
        assert db.client is db.redis_backend.client
    with pytest.warns(DeprecationWarning, match="deprecated"):
        assert db.sqlite_backend is db.file_backend
    db.redis_backend.client = None
    with pytest.warns(DeprecationWarning, match="deprecated"):
        assert db.client is None
    assert isinstance(db.pipeline(), database.DatabasePipeline)
    assert db.get_current_timestamp().endswith("+00:00")
    assert db._get_encryption_level("users:1") == "critical"


def test_init_without_file_backend(monkeypatch):
    import builtins

    real_import = builtins.__import__

    for exc in (ImportError("x"), PermissionError("x"), RuntimeError("x")):

        def fake_import(name, *a, _exc=exc, **kw):
            if name.endswith("encrypted_file_backend"):
                raise _exc
            return real_import(name, *a, **kw)

        monkeypatch.setattr(builtins, "__import__", fake_import)
        instance = database.UnifiedDatabase()
        monkeypatch.setattr(builtins, "__import__", real_import)
        assert instance.file_backend is None
        assert instance.use_redis is False


def test_ephemeral_cache_semantics(monkeypatch):
    cache = database._EphemeralCache()
    assert cache.set("a", 1, 10) is True
    assert cache.get("a") == 1 and cache.exists("a") is True
    cache._data["b"] = (2, time.time() - 1)
    assert cache.get("b") is None
    cache._data["c"] = (3, time.time() - 1)
    assert cache.exists("c") is False
    assert cache.exists("zzz") is False
    assert cache.delete("a") is True and cache.delete("a") is False
    cache._data["old"] = (1, time.time() - 1)
    cache.set("online", 1, 30)
    assert cache.keys("o*") == ["online"]
    cache.delete("online")
    cache._last_prune = 0
    cache.get("x")
    assert "old" not in cache._data
    monkeypatch.setattr(database._EphemeralCache, "_MAX_ENTRIES", 2)
    cache.set("k1", 1, 5)
    cache.set("k2", 2, 50)
    cache.set("k3", 3, 50)
    assert "k1" not in cache._data and set(cache._data) == {"k2", "k3"}


def test_module_helpers():
    assert database._tree_has_real_bytes({"a": [b"x"]}) is True
    assert database._tree_has_real_bytes({"a": ["x"]}) is False
    assert database._tree_has_bytes_repr({"a": ["b'abc'"]}) is True
    assert database._tree_has_bytes_repr(["plain"]) is False
    assert database._tree_has_bytes_repr(5) is False
    assert database._is_sync_excluded("csrf_token:x") is True
    assert database._is_sync_excluded("roles:index") is True
    assert database._is_sync_excluded("device_info:x") is False
    assert database._is_set_keyspace("role_members:x") is True
    assert database.UnifiedDatabase._file_mirror_plan(None) == (True, None)
    assert database.UnifiedDatabase._file_mirror_plan(("set", -1)) == (False, None)
    assert database.UnifiedDatabase._file_mirror_plan(("string", 5000)) == (
        False,
        None,
    )
    assert database.UnifiedDatabase._file_mirror_plan(("string", 7_200_001)) == (
        True,
        7201,
    )
    assert database.UnifiedDatabase._file_mirror_plan(("string", -1)) == (True, None)


async def test_redis_key_meta_and_file_ttl(db, monkeypatch):
    assert await db._redis_key_meta([]) == {}

    async def boom(keys):
        raise RuntimeError("x")

    monkeypatch.setattr(db.redis_backend, "type_and_pttl_many", boom)
    assert await db._redis_key_meta(["a"]) == {}

    async def weird(keys):
        return ["not", "a", "dict"]

    monkeypatch.setattr(db.redis_backend, "type_and_pttl_many", weird)
    assert await db._redis_key_meta(["a"]) == {}

    async def ttl_boom(key):
        raise RuntimeError("x")

    monkeypatch.setattr(db.file_backend, "ttl_seconds", ttl_boom)
    assert await db._file_ttl_seconds("a") is None
    db.file_backend = types.SimpleNamespace()
    assert await db._file_ttl_seconds("a") is None
    db.file_backend = FakeFileBackend()
    await db.file_backend.set("a", 1, 50)
    assert 0 < await db._file_ttl_seconds("a") <= 50


async def test_delete_many_matches_delete_for_missing_key(db):
    assert await db.delete("k:never") is False
    assert await db.delete_many(["k:never"]) == [False]


@pytest.mark.parametrize("redis_available", [True, False])
async def test_session_reads_do_not_use_fallbacks(db, monkeypatch, redis_available):
    key = "session:stale"
    db.file_backend.data[key] = {"status": "active"}
    db._ephemeral_cache.set(key, {"status": "active"}, 300)
    db.file_backend.data["plain:fallback"] = "keep"
    monkeypatch.setattr(
        db, "_should_attempt_redis", AsyncMock(return_value=redis_available)
    )

    assert await db.get(key) is None
    assert await db.mget([key, "plain:fallback"]) == [None, "keep"]
    if redis_available:
        await db.redis_backend.set(key, {"status": "revoked"})
        assert await db.get(key) == {"status": "revoked"}
        assert await db.mget([key]) == [{"status": "revoked"}]
    else:
        with pytest.raises(StorageError, match="Redis scan unavailable"):
            await db.scan_primary(match="session:*")


async def test_primary_mget_distinguishes_misses_from_failed_redis_read(
    db, monkeypatch
):
    assert await db.mget_primary(["session:missing"]) == [None]
    monkeypatch.setattr(
        db.redis_backend.client, "mget", AsyncMock(side_effect=OSError("offline"))
    )
    with pytest.raises(StorageError, match="Redis batch read unavailable"):
        await db.mget_primary(["session:missing"])
