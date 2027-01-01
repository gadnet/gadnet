from __future__ import annotations

import json
from unittest.mock import AsyncMock

import pytest
import redis.asyncio as aioredis
from _cov_core_helpers import FakeRedis, drain_background_tasks, make_backend

from api.core import database
from api.core.database import RedisBackend
from api.core.exceptions import SecurityError, StorageError
from api.infrastructure.security.crypto_utils import CryptoUtils


@pytest.fixture
def backend():
    return make_backend()


async def test_plain_json_roundtrip_and_exists(backend):
    assert await backend.set("device_info:aa", {"a": 1, "b": [1, 2]}, expire=30)
    assert await backend.get("device_info:aa") == {"a": 1, "b": [1, 2]}
    assert await backend.exists("device_info:aa") is True
    assert await backend.exists("nope") is False
    assert ("set", "device_info:aa", 30, False) in backend.client.calls


@pytest.mark.parametrize(
    ("key", "record", "ttl"),
    [
        ("users:abc", {"username": "alice"}, None),
        ("rate_limit_event:100:example", {"identifier": "auth:alice"}, 86400),
    ],
)
async def test_sensitive_key_is_encrypted_at_rest(backend, key, record, ttl):
    assert await backend.set(key, record, expire=ttl)
    raw = backend.client.strings[key]
    assert b"alice" not in raw
    assert await backend.get(key) == record
    assert ("set", key, ttl, False) in backend.client.calls


async def test_old_rate_limit_event_can_be_read_with_encryption_enabled(
    backend, monkeypatch
):
    key = "rate_limit_event:100"
    record = {"identifier": "auth:alice", "limit": 5}
    raw = json.dumps(record).encode()
    backend.client.strings[key] = raw
    rewrite = AsyncMock(return_value=True)
    monkeypatch.setattr(backend, "_rewrite_observed_value", rewrite)

    assert await backend.get(key) == record
    await drain_background_tasks()
    rewrite.assert_awaited_once_with(key, record, raw)
    database._LEGACY_PLAINTEXT_KEYS_LOGGED.discard(key)


async def test_cache_key_stored_raw(backend):
    assert await backend.set("cache:asset:main.css", b"\x00\x01binary")
    assert await backend.get("cache:asset:main.css") == b"\x00\x01binary"


async def test_audit_chain_and_zone_hash_returned_as_string(backend):
    backend.client.strings["audit_chain:head"] = b"0abc123def"
    backend.client.strings["reconciler:zone_hash:x"] = b"deadbeef"
    assert await backend.get("audit_chain:head") == "0abc123def"
    assert await backend.get("reconciler:zone_hash:x") == "deadbeef"
    backend.client.strings["audit_chain:bad"] = b"\xff\xfe"
    assert await backend.get("audit_chain:bad") == b"\xff\xfe"


async def test_get_missing_and_invalid_utf8(backend):
    assert await backend.get("missing") is None
    backend.client.strings["plain:bin"] = b"\xff\xfe"
    assert await backend.get("plain:bin") is None


async def test_keys_scan_count_is_bounded_hint_and_keeps_full_traversal(backend):
    for index in range(7):
        backend.client.strings[f"retention:{index}"] = b"{}"
    scan_counts = []
    real_scan = backend.client.scan

    async def tracking_scan(cursor=0, match="*", count=100):
        scan_counts.append(count)
        return await real_scan(cursor=cursor, match=match, count=count)

    backend.client.scan = tracking_scan

    result = await backend.keys("retention:*", scan_count=500)

    assert set(result) == {f"retention:{index}" for index in range(7)}
    assert len(scan_counts) == 4
    assert scan_counts == [500] * 4


async def test_keys_scan_count_keeps_oversized_and_empty_intermediate_pages(backend):
    first_page = [f"retention:{index}" for index in range(501)]
    expected = set(first_page) | {"retention:last"}
    pages = iter([(17, first_page), (29, []), (0, ["retention:last"])])
    cursors = []

    async def scripted_scan(cursor=0, match="*", count=100):
        cursors.append((cursor, count))
        return next(pages)

    backend.client.scan = scripted_scan

    assert set(await backend.keys("retention:*", scan_count=500)) == expected
    assert cursors == [(0, 500), (17, 500), (29, 500)]


@pytest.mark.parametrize("scan_count", [0, -1, 501, True, 1.5])
async def test_keys_rejects_invalid_scan_count_before_scanning(backend, scan_count):
    with pytest.raises(ValueError, match="scan_count"):
        await backend.keys("*", scan_count=scan_count)


async def test_get_wrongtype_reports_and_returns_none(backend):
    backend.client.sets["roles:index"] = {b"a"}
    backend.client.sets["unexpected:set"] = {b"a"}
    assert await backend.get("roles:index") is None
    assert await backend.get("unexpected:set") is None


async def test_get_other_response_error_returns_none(backend):
    backend.client.fail_ops["get"] = aioredis.ResponseError("ERR something")
    assert await backend.get("x") is None
    backend.client.fail_ops["get"] = RuntimeError("WRONGTYPE in generic error")
    assert await backend.get("x") is None


async def test_report_wrong_key_type_handles_type_failure(backend):
    backend.client.fail_ops["type"] = ConnectionError("down")
    assert await backend._report_wrong_key_type("k") is None


async def test_stale_cache_meta_deleted(backend):
    backend.client.strings["cache_meta:x"] = b"A" * 40
    assert await backend.get("cache_meta:x") is None
    assert "cache_meta:x" not in backend.client.strings
    backend.client.strings["cache_meta:y"] = b'{"v": 1}'
    assert await backend.get("cache_meta:y") == {"v": 1}


@pytest.mark.parametrize(
    "key,value",
    [
        ("username_index:bob", "12345678-1234-1234-1234-123456789012"),
        ("access_token:abc", "sess_0123456789abcdef"),
        ("config:system:default_timezone", "UTC"),
        ("dns:ptr:1.1.1.1", "one.one.one.one"),
        ("setup:admin_connection_type", "wifi"),
        ("admin:prewarm:debounce", "admin"),
        ("browser:token_ip:x", "10.0.0.1"),
        ("some:other", "plain text value"),
    ],
)
async def test_non_json_strings_returned_verbatim(backend, key, value):
    backend.client.strings[key] = value.encode()
    assert await backend.get(key) == value


async def test_empty_string_value_is_none(backend):
    assert backend._parse_json_value("k", "   ") is None


async def test_decrypt_failure_on_cache_meta_deletes_key(backend, monkeypatch):
    monkeypatch.setattr(backend, "_is_sensitive_key", lambda k: True)
    backend.client.strings["cache_meta:z"] = b"not-a-ciphertext"

    def boom(*a, **kw):
        raise ValueError("bad tag")

    monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(boom))
    assert await backend._decrypt_value("cache_meta:z", b"xx") is None
    assert "cache_meta:z" not in backend.client.strings


async def test_decrypt_failure_on_sensitive_key_raises(backend, monkeypatch):
    def boom(*a, **kw):
        raise ValueError("bad tag")

    monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(boom))
    with pytest.raises(StorageError):
        await backend._decrypt_value("users:x", b"xx")

    from api.core.config import get_config

    monkeypatch.setattr(type(get_config()), "is_production", property(lambda s: True))
    with pytest.raises(SecurityError):
        await backend._decrypt_value("users:x", b"xx")


async def test_decrypt_returns_non_string_and_plain_string(backend, monkeypatch):
    monkeypatch.setattr(
        CryptoUtils, "decrypt_data", staticmethod(lambda v, meta_out=None: b"raw")
    )
    assert await backend._decrypt_value("users:x", b"zz") == b"raw"


async def test_decrypt_large_payload_offloaded(backend, monkeypatch):
    monkeypatch.setattr(database, "_crypto_offload_min_bytes", lambda: 1)
    big = {"blob": "x" * 2000}
    assert await backend.set("users:big", big)
    assert await backend.get("users:big") == big


async def test_kdf_and_plaintext_upgrade_scheduled(backend, monkeypatch):
    def fake_decrypt(value, meta_out=None):
        meta_out["legacy_kdf"] = True
        meta_out["legacy_plaintext"] = "no_envelope"
        return json.dumps({"x": 1})

    monkeypatch.setattr(CryptoUtils, "decrypt_data", staticmethod(fake_decrypt))
    backend.client.strings["users:legacy"] = b"opaque"
    database._LEGACY_PLAINTEXT_KEYS_LOGGED.discard("users:legacy")
    rewrite = AsyncMock(return_value=True)
    monkeypatch.setattr(backend, "_rewrite_observed_value", rewrite)
    assert await backend.get("users:legacy") == {"x": 1}
    await drain_background_tasks()
    assert rewrite.await_count == 2
    assert all(
        call.args == ("users:legacy", {"x": 1}, b"opaque")
        for call in rewrite.await_args_list
    )
    assert "users:legacy" in database._LEGACY_PLAINTEXT_KEYS_LOGGED
    database._LEGACY_PLAINTEXT_KEYS_LOGGED.discard("users:legacy")


async def test_legacy_plaintext_rewrite_passes_original_observations(
    backend, monkeypatch
):
    rewrite = AsyncMock(return_value=True)
    monkeypatch.setattr(backend, "_rewrite_observed_value", rewrite)
    backend._schedule_legacy_plaintext_rewrite(
        "users:t", "not json", "r", expected_raw=b"x"
    )
    backend._schedule_legacy_plaintext_rewrite(
        "users:gone", '{"a": 1}', "r", expected_raw=b"gone"
    )
    await drain_background_tasks()
    assert [call.args for call in rewrite.await_args_list] == [
        ("users:t", "not json", b"x"),
        ("users:gone", {"a": 1}, b"gone"),
    ]
    for key in ("users:t", "users:gone"):
        database._LEGACY_PLAINTEXT_KEYS_LOGGED.discard(key)


async def test_kdf_upgrade_non_json_string(backend, monkeypatch):
    rewrite = AsyncMock(return_value=True)
    monkeypatch.setattr(backend, "_rewrite_observed_value", rewrite)
    backend._schedule_kdf_upgrade("refresh_token:x", "sess_abc", expected_raw=b"legacy")
    await drain_background_tasks()
    rewrite.assert_awaited_once_with("refresh_token:x", "sess_abc", b"legacy")


async def test_double_encrypt_recovery(backend, monkeypatch):
    inner = CryptoUtils.encrypt_data(json.dumps({"cred": 1}))
    outer = CryptoUtils.encrypt_data(inner)
    backend.client.strings["webauthn_challenge:x"] = _b(outer)
    rewrite = AsyncMock(return_value=True)
    monkeypatch.setattr(backend, "_rewrite_observed_value", rewrite)
    database._DOUBLE_ENCRYPT_RECOVERY_PREFIXES_LOGGED.discard("webauthn_challenge:")
    assert await backend.get("webauthn_challenge:x") == {"cred": 1}
    await drain_background_tasks()
    rewrite.assert_awaited_once_with("webauthn_challenge:x", {"cred": 1}, _b(outer))
    database._log_double_encrypt_recovery_once("webauthn_challenge:y")
    assert "webauthn_challenge:" in database._DOUBLE_ENCRYPT_RECOVERY_PREFIXES_LOGGED


def _b(v):
    return v if isinstance(v, bytes) else v.encode()


def test_double_encrypt_recovery_returns_none_for_plain(backend, monkeypatch):
    assert backend._try_double_encrypt_recovery("refresh_token:x", "sess_1") is None
    monkeypatch.setattr(
        CryptoUtils, "decrypt_data", staticmethod(lambda v, meta_out=None: "other")
    )
    assert backend._try_double_encrypt_recovery("k", "orig") is None
    monkeypatch.setattr(
        CryptoUtils, "decrypt_data", staticmethod(lambda v, meta_out=None: 5)
    )
    assert backend._try_double_encrypt_recovery("k", "orig") is None


async def test_mget_mixed_keys(backend):
    await backend.set("users:u1", {"n": 1})
    await backend.set("plain:j", [1, 2])
    backend.client.strings["cache:a"] = b"\x00raw"
    backend.client.strings["audit_chain:h"] = b"abc"
    backend.client.strings["audit_chain:bad"] = b"\xff"
    backend.client.strings["bin:bad"] = b"\xff"
    backend.client.strings["cache_meta:stale"] = b"Z" * 40
    backend.client.strings["plain:s"] = b"hello"
    keys = [
        "users:u1",
        "plain:j",
        "cache:a",
        "audit_chain:h",
        "audit_chain:bad",
        "bin:bad",
        "cache_meta:stale",
        "plain:s",
        "missing",
    ]
    assert await backend.mget(keys) == [
        {"n": 1},
        [1, 2],
        b"\x00raw",
        "abc",
        b"\xff",
        None,
        None,
        "hello",
        None,
    ]
    assert await backend.mget([]) == []


async def test_mget_error_and_no_client(backend):
    backend.client.fail_ops["mget"] = ConnectionError("x")
    assert await backend.mget(["a", "b"]) == [None, None]
    backend.client = None
    assert await backend.mget(["a"]) == [None]
    assert await backend.get("a") is None
    assert await backend.set("a", 1) is False
    assert await backend.set_nx("a", 1) is False
    assert await backend.delete("a") is False
    assert await backend.exists("a") is False
    assert await backend.incr("a") is None
    assert await backend.expire("a", 1) is False
    assert await backend.zadd("z", "m", 1) is None
    assert await backend.zrevrange("z", 0, -1) == []
    assert await backend.zrevrangebyscore("z", 0, 1) == []
    assert await backend.zcard("z") == 0
    assert await backend.zrem("z", "m") is None
    assert await backend.zcount("z", 0, 1) == 0
    assert await backend.zremrangebyscore("z", 0, 1) == 0
    assert await backend.keys() == []
    with pytest.raises(ConnectionError, match="scan client unavailable"):
        await backend.scan()
    assert await backend.delete_pattern("*") == 0
    assert await backend.sadd("s", 1) == 0
    assert await backend.srem("s", 1) == 0
    assert await backend.smembers("s") == set()
    assert await backend.sismember("s", 1) is False
    assert await backend.pipeline_operations([]) == []
    assert await backend.execute_lua("return 1", [], []) is None
    assert await backend.delete_many(["a"]) == 0
    assert await backend.type_and_pttl_many(["a"]) == {}


async def test_set_errors(backend, monkeypatch):
    backend.client.fail_ops["set"] = ConnectionError("down")
    assert await backend.set("plain:x", 1) is False
    assert await backend.set_nx("plain:x", 1) is False

    def boom(*a, **kw):
        raise ValueError("no key")

    backend.client.fail_ops.clear()
    monkeypatch.setattr(CryptoUtils, "encrypt_data", staticmethod(boom))
    with pytest.raises(SecurityError):
        await backend.set("users:x", {"a": 1})
    with pytest.raises(SecurityError):
        await backend.set_nx("users:x", {"a": 1})

    from api.core.config import get_config

    monkeypatch.setattr(type(get_config()), "is_production", property(lambda s: True))
    with pytest.raises(SecurityError):
        await backend.set("users:x", {"a": 1})
    with pytest.raises(SecurityError):
        await backend.set_nx("users:x", {"a": 1})


async def test_set_large_sensitive_value_offloaded(backend, monkeypatch):
    monkeypatch.setattr(database, "_crypto_offload_min_bytes", lambda: 1)
    assert await backend.set("users:off", "x" * 600)
    assert await backend.get("users:off") == "x" * 600


async def test_set_nx_semantics(backend):
    assert await backend.set_nx("plain:n", {"v": 1}, expire=5) is True
    assert await backend.set_nx("plain:n", {"v": 2}) is False
    assert await backend.get("plain:n") == {"v": 1}
    assert await backend.set_nx("users:n", {"v": 1}) is True
    assert await backend.get("users:n") == {"v": 1}
    assert await backend.set_nx("cache:n", b"raw") is True
    assert backend.client.strings["cache:n"] == b"raw"


def test_sensitivity_and_levels(backend):
    assert backend._is_sensitive_key("users:x") is True
    assert backend._is_sensitive_key("cache:x") is False
    assert backend._is_sensitive_key("plain:x") is False
    assert backend._get_encryption_level("users:x") == "critical"
    assert backend._get_encryption_level("csrf_token:x") == "high"
    assert backend._get_encryption_level("failed_attempts:x") == "medium"
    assert backend._get_encryption_level("plain:x") == "low"


async def test_delete_and_delete_many(backend):
    for i in range(3):
        await backend.set(f"plain:{i}", i)
    assert await backend.delete("plain:0") is True
    assert await backend.delete_many(["plain:1", "plain:2", "plain:9"]) == 2
    backend.client.fail_ops["delete"] = ConnectionError("x")
    assert await backend.delete("plain:1") is False
    assert await backend.delete_many(["plain:1"]) == 0


async def test_exists_error(backend):
    backend.client.fail_ops["exists"] = ConnectionError("x")
    assert await backend.exists("a") is False


async def test_type_and_pttl_many(backend):
    await backend.client.set("s1", "v", ex=50)
    await backend.client.set("s2", "v")
    backend.client.sets["set1"] = {b"a"}
    meta = await backend.type_and_pttl_many(["s1", "s2", "set1", "gone"])
    assert meta["s2"] == ("string", -1)
    assert meta["set1"] == ("set", -1)
    assert meta["gone"] == ("none", -2)
    assert meta["s1"][0] == "string" and 0 < meta["s1"][1] <= 50000
    assert await backend.type_and_pttl_many([]) == {}
    backend.client.pipeline_fails = True
    assert await backend.type_and_pttl_many(["s1"]) == {}


async def test_incr_and_expire(backend):
    assert await backend.incr("ctr") == 1
    assert await backend.incr("ctr", 5) == 6
    await backend.client.set("ctr2", "1")
    assert await backend.expire("ctr2", 10) is True
    assert await backend.expire("missing", 10) is False
    backend.client.fail_ops["incrby"] = ConnectionError("x")
    backend.client.fail_ops["expire"] = ConnectionError("x")
    assert await backend.incr("ctr") is None
    assert await backend.expire("ctr2", 1) is False


async def test_sorted_set_ops(backend):
    assert await backend.zadd("z", "a", 1.0) == 1
    await backend.zadd("z", "b", 2.0)
    await backend.zadd("z", "c", 3.0)
    assert await backend.zrevrange("z", 0, -1) == ["c", "b", "a"]
    assert await backend.zrevrange("z", 0, 0, withscores=True) == [("c", 3.0)]
    assert await backend.zrevrange("empty", 0, -1) == []
    assert await backend.zrevrangebyscore("z", 1.5, 3.0) == ["c", "b"]
    assert await backend.zrevrangebyscore("z", 0, 3, offset=1, count=1) == ["b"]
    assert await backend.zrevrangebyscore("z", 0, 3, withscores=True) == [
        ("c", 3.0),
        ("b", 2.0),
        ("a", 1.0),
    ]
    assert await backend.zrevrangebyscore("z", 10, 20) == []
    assert await backend.zcard("z") == 3
    assert await backend.zcount("z", 2, 3) == 2
    assert await backend.zrem("z", "a") == 1
    assert await backend.zremrangebyscore("z", 0, 2.5) == 1
    assert await backend.zcard("z") == 1


@pytest.mark.parametrize(
    "op,call,expected",
    [
        ("zadd", lambda b: b.zadd("z", "m", 1), None),
        ("zrevrange", lambda b: b.zrevrange("z", 0, 1), []),
        ("zrevrangebyscore", lambda b: b.zrevrangebyscore("z", 0, 1), []),
        ("zcard", lambda b: b.zcard("z"), 0),
        ("zrem", lambda b: b.zrem("z", "m"), None),
        ("zcount", lambda b: b.zcount("z", 0, 1), 0),
        ("zremrangebyscore", lambda b: b.zremrangebyscore("z", 0, 1), 0),
        ("eval", lambda b: b.execute_lua("return 1", ["k"], ["a"]), None),
        ("sismember", lambda b: b.sismember("s", "m"), False),
    ],
)
async def test_redis_errors_return_safe_defaults(backend, op, call, expected):
    backend.client.fail_ops[op] = ConnectionError("down")
    assert await call(backend) == expected


async def test_scan_error_is_not_successful_eof(backend):
    backend.client.fail_ops["scan"] = ConnectionError("down")
    with pytest.raises(ConnectionError, match="down"):
        await backend.scan()


async def test_keys_scan_and_fallback(backend):
    for k in ("a:1", "a:2", "a:3", "b:1"):
        await backend.set(k, 1)
    assert sorted(await backend.keys("a:*")) == ["a:1", "a:2", "a:3"]
    cursor, page = await backend.scan(0, "a:*", 2)
    assert cursor == 2 and page == ["a:1", "a:2"]
    backend.client.fail_ops["scan"] = ConnectionError("x")
    assert sorted(await backend.keys("a:*")) == ["a:1", "a:2", "a:3"]
    backend.client.fail_ops["keys"] = ConnectionError("x")
    assert await backend.keys("a:*") == []


async def test_delete_pattern(backend):
    for k in ("p:1", "p:2", "q:1"):
        await backend.set(k, 1)
    assert await backend.delete_pattern("p:*") == 2
    assert await backend.delete_pattern("none:*") == 0
    backend.client.fail_ops["scan"] = ConnectionError("x")
    backend.client.fail_ops["keys"] = ConnectionError("x")
    assert await backend.delete_pattern("q:*") == 0
    backend.client.fail_ops.clear()

    async def boom(pattern):
        raise RuntimeError("x")

    backend.keys = boom
    assert await backend.delete_pattern("q:*") == 0


async def test_set_operations_and_self_heal(backend):
    assert await backend.sadd("role_members:x", "alice", {"n": 1}) == 2
    members = await backend.smembers("role_members:x")
    assert members == {"alice", json.dumps({"n": 1})}
    assert await backend.sismember("role_members:x", "alice") is True
    assert await backend.srem("role_members:x", "alice") == 1
    backend.client.strings["role_members:y"] = b"old"
    assert await backend.sadd("role_members:y", "bob") == 1
    assert backend.client.sets["role_members:y"] == {b"bob"}
    backend.client.strings["role_members:z"] = b"old"
    assert await backend.srem("role_members:z", "bob") == 0
    assert "role_members:z" not in backend.client.strings
    backend.client.strings["role_members:w"] = b"old"
    assert await backend.smembers("role_members:w") == set()
    assert "role_members:w" not in backend.client.strings
    backend.client.strings["other:k"] = b"old"
    assert await backend.sadd("other:k", "x") == 0
    assert await backend.srem("other:k", "x") == 0
    assert await backend.smembers("other:k") == set()
    assert backend.client.strings["other:k"] == b"old"


async def test_set_self_heal_retry_failures(backend):
    backend.client.strings["role_members:a"] = b"old"
    backend.client.fail_ops["delete"] = ConnectionError("x")
    assert await backend.sadd("role_members:a", "m") == 0
    assert await backend.srem("role_members:a", "m") == 0
    assert await backend.smembers("role_members:a") == set()


async def test_pipeline_operations_and_lua(backend):
    calls = []

    class Pipe:
        def set(self, *a, **kw):
            calls.append(("set", a))

        async def execute(self):
            return ["OK"]

    backend.client.pipeline = lambda: Pipe()
    result = await backend.pipeline_operations(
        [{"method": "set", "args": ["k", "v"]}, {"method": "nope"}]
    )
    assert result == ["OK"] and calls == [("set", ("k", "v"))]

    def broken():
        raise RuntimeError("x")

    backend.client.pipeline = broken
    assert await backend.pipeline_operations([{"method": "set"}]) == []
    backend.client = FakeRedis()
    assert await backend.execute_lua("return 1", ["k1"], ["a", "b"]) == 3


def test_serialize_and_deserialize_helpers(backend):
    assert backend._serialize_members(("a", 1, {"b": 2})) == ["a", "1", '{"b": 2}']
    assert backend._deserialize_value(b'{"a": 1}') == {"a": 1}
    assert backend._deserialize_value("[1") == "[1"
    assert backend._deserialize_value("plain") == "plain"


async def test_log_encryption_failure_event_audits(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_mod

    events = []

    async def fake_log(**kw):
        events.append(kw)

    monkeypatch.setattr(audit_mod.audit_logger, "log_security_event", fake_log)
    await database._log_encryption_failure_event("users:x", "decryption_failed", "e")
    await database._log_encryption_failure_event(
        "plain:x", "t", "e", backend="redis", is_sensitive=False
    )
    assert events[0]["severity"] == "critical"
    assert events[0]["details"]["is_sensitive"] is True
    assert events[1]["severity"] == "high"

    async def broken(**kw):
        raise RuntimeError("audit down")

    monkeypatch.setattr(audit_mod.audit_logger, "log_security_event", broken)
    assert await database._log_encryption_failure_event("a", "b", "c") is None


def test_crypto_offload_floor_cached(monkeypatch):
    monkeypatch.setattr(database, "_CRYPTO_OFFLOAD_MIN_BYTES", None)
    assert database._crypto_offload_min_bytes() == 512
    monkeypatch.setattr(database, "_CRYPTO_OFFLOAD_MIN_BYTES", 77)
    assert database._crypto_offload_min_bytes() == 77


def test_storage_backend_is_abstract():
    with pytest.raises(TypeError):
        database.StorageBackend()
    assert issubclass(RedisBackend, database.StorageBackend)
