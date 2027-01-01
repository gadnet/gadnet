import ast
import asyncio
import copy
import importlib.util
import logging
import math
import time
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location(
    "cycle_definitions", ROOT / "scripts/tools/benchmark_full_scan_firewall.py"
)
loader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loader)
spec = importlib.util.spec_from_file_location(
    "cycle_bytes_json", ROOT / "router/api/core/db_utils/bytes_json.py"
)
bytes_json = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bytes_json)


def storage(data):
    clock = SimpleNamespace(now=1000.0)
    namespace = {
        "Any": Any,
        "math": math,
        "StorageError": RuntimeError,
        "UTC": UTC,
        "asyncio": asyncio,
        "__name__": __name__,
        "datetime": SimpleNamespace(
            now=lambda _: SimpleNamespace(timestamp=lambda: clock.now)
        ),
        "sync_values_equal": bytes_json.sync_values_equal,
        "get_module_logger": lambda _: logging.getLogger(__name__),
    }
    cls = loader.definitions(
        ROOT / "router/api/infrastructure/persistence/encrypted_file_backend.py",
        "EncryptedFileBackend",
        {
            "get",
            "get_with_ttl",
            "_value_with_ttl",
            "_archive_value_with_expiry",
            "_record_deadline",
            "_record_deadline_live",
            "set",
            "set_if_changed",
        },
        namespace,
    )
    obj = cls()
    obj._key_mismatch_detected = False
    obj._get_file_path = lambda _: "file"
    obj._load_encrypted_file = AsyncMock(side_effect=lambda _: copy.deepcopy(data))
    obj._load_encrypted_file_unlocked = AsyncMock(
        side_effect=lambda _: copy.deepcopy(data)
    )
    obj._get_file_lock = AsyncMock(return_value=asyncio.Lock())
    obj._save_encrypted_file_unlocked = AsyncMock(return_value=True)
    return obj, clock


@pytest.mark.parametrize(
    "data,value,ttl",
    [
        (None, None, None),
        ({}, {}, -1),
        (False, False, -1),
        ([1], [1], -1),
        ({"key": b"bytes"}, b"bytes", -1),
        ({"legacy": 1}, {"legacy": 1}, -1),
        ({"key": 0, "key:expires": 1005}, 0, 5),
        ({"key": "expired", "key:expires": 999}, None, -1),
        ({"key": "expired", "key:expires": 1000}, None, 0),
    ],
)
def test_value_and_ttl_share_one_read_and_match_get(data, value, ttl):
    obj, _ = storage(data)
    assert asyncio.run(obj.get_with_ttl("key")) == (value, ttl)
    obj._load_encrypted_file.assert_awaited_once()
    assert asyncio.run(obj.get("key")) == value


@pytest.mark.parametrize(
    "data,expiry,writes",
    [
        ({"key": {"x": b"a"}}, None, 0),
        ({"key": {"x": b"a"}, "key:expires": 1059.99}, 60, 0),
        ({"key": {"x": b"a"}, "key:expires": 1060.01}, 60, 0),
        ({"key": {"x": b"a"}, "key:expires": 1059.5}, 60, 1),
        ({"key": {"x": b"a"}, "key:expires": 1060.5}, 60, 1),
        ({"key": {"x": b"a"}, "key:expires": 1040}, 60, 1),
        ({"key": {"x": b"a"}}, 60, 1),
        ({"key": {"x": b"a"}, "key:expires": 1059.5}, None, 1),
        ({"key": {"x": b"other"}}, None, 1),
    ],
)
def test_mirror_skips_only_unchanged_value_and_conservative_expiry(
    data, expiry, writes
):
    obj, _ = storage(data)
    assert asyncio.run(obj.set_if_changed("key", {"x": b"a"}, expiry)) is True
    assert obj._save_encrypted_file_unlocked.await_count == writes
    if expiry is None and writes:
        assert "key:expires" not in obj._save_encrypted_file_unlocked.call_args.args[1]


def test_ordinary_set_refreshes_ttl_and_clears_old_expiry():
    obj, _ = storage({"key": "same", "key:expires": 1059.5})
    assert asyncio.run(obj.set("key", "same", 60)) is True
    assert obj._save_encrypted_file_unlocked.call_args.args[1]["key:expires"] == 1060
    assert asyncio.run(obj.set("key", "same")) is True
    assert "key:expires" not in obj._save_encrypted_file_unlocked.call_args.args[1]


def database(keys=None):
    clock = SimpleNamespace(now=0.0)
    namespace = {
        "Any": Any,
        "Callable": Callable,
        "Awaitable": Awaitable,
        "AbstractAsyncContextManager": AbstractAsyncContextManager,
        "nullcontext": nullcontext,
        "asyncio": asyncio,
        "datetime": datetime,
        "UTC": UTC,
        "time": SimpleNamespace(monotonic=lambda: clock.now),
        "get_module_logger": lambda _: logging.getLogger(__name__),
        "__name__": __name__,
        "sync_values_equal": bytes_json.sync_values_equal,
        "EPHEMERAL_TTL_THRESHOLD_SECONDS": 300,
    }
    tree = ast.parse((ROOT / "router/api/core/database.py").read_text())
    names = {
        "EXPECTED_NON_STRING_PREFIXES",
        "SET_TYPE_PREFIXES",
        "_SYNC_EXCLUDED_STRING_PREFIXES",
        "_SESSION_BACKUP_EXCLUDED_PREFIXES",
        "_SYNC_RESTORE_EXCLUDED_SET_PREFIXES",
        "_is_sync_excluded",
        "_is_pin_state_key",
        "_is_set_keyspace",
        "_is_non_string_keyspace",
    }
    nodes = [
        n
        for n in tree.body
        if getattr(n, "name", "") in names
        or (isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") in names)
    ]
    exec(  # noqa: S102
        compile(ast.Module(body=nodes, type_ignores=[]), "policy", "exec"), namespace
    )
    methods = {
        "_file_set",
        "_file_ttl_seconds",
        "_file_value_with_ttl",
        "_file_ttl_matches",
        "_aged_redis_meta",
        "_file_mirror_plan",
        "_sync_redis_to_file",
        "_sync_redis_key_to_file",
        "_webauthn_mirror_guard",
        "_sync_file_to_redis",
        "_restore_missing_file_key",
        "backup_to_file",
        "_mirror_backup_records",
        "_mirror_backup_record",
    }
    cls = loader.definitions(
        ROOT / "router/api/core/database.py", "UnifiedDatabase", methods, namespace
    )
    obj = cls()
    keys = keys or ["users:a"]
    obj.file_backend = SimpleNamespace(
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=True),
        keys=AsyncMock(return_value=keys),
        ttl_seconds=AsyncMock(return_value=-1),
    )
    obj.redis_backend = SimpleNamespace(
        client=object(),
        keys=AsyncMock(return_value=keys),
        get=AsyncMock(return_value={"new": True}),
        set=AsyncMock(return_value=True),
    )
    obj._should_attempt_redis = AsyncMock(return_value=True)
    obj._verify_redis_data_integrity = AsyncMock(return_value=True)
    obj._create_encrypted_backup = AsyncMock(return_value=True)
    obj._redis_key_meta = AsyncMock(
        side_effect=lambda batch: dict.fromkeys(batch, ("string", 600000))
    )
    return obj, clock


@pytest.mark.parametrize(
    "elapsed,expected",
    [
        (0, ("string", 1000)),
        (0.5, ("string", 500)),
        (1, ("none", -2)),
        (100, ("none", -2)),
    ],
)
def test_metadata_lifetime_is_aged(elapsed, expected):
    obj, clock = database()
    clock.now = elapsed
    assert obj._aged_redis_meta(("string", 1000), 0) == expected
    assert obj._aged_redis_meta(("string", -1), 0) == ("string", -1)
    assert obj._aged_redis_meta(None, 0) is None


def test_metadata_is_bounded_and_aged_after_reads():
    obj, clock = database([f"users:{i}" for i in range(257)])

    async def get(_):
        clock.now += 1
        return "value"

    obj.redis_backend.get.side_effect = get
    result = asyncio.run(obj._sync_redis_to_file())
    assert result["errors"] == [] and result["keys_synced"] == 257
    assert [len(call.args[0]) for call in obj._redis_key_meta.call_args_list] == [
        256,
        1,
    ]
    writes = obj.file_backend.set.call_args_list
    assert writes[0].args[2] == 599
    assert writes[255].args[2] == 344
    assert writes[256].args[2] == 599


def test_fractional_metadata_is_not_rounded_into_repeated_ttl_repairs():
    obj, clock = database()

    async def get(_):
        clock.now += 0.123
        return "value"

    obj.redis_backend.get.side_effect = get
    result = asyncio.run(obj._sync_redis_to_file())
    assert result["errors"] == []
    assert obj.file_backend.set.call_args.args[2] == pytest.approx(599.877)
    assert obj._file_ttl_matches(599.875, 599.877)
    assert obj._file_ttl_matches(599.879, 599.877)
    assert not obj._file_ttl_matches(600.5, 599.877)


def test_combined_read_avoids_second_file_read():
    obj, _ = database()

    class Combined:
        get_with_ttl = AsyncMock(return_value=({"new": True}, 599.999))
        get = AsyncMock()
        ttl_seconds = AsyncMock()

    obj.file_backend = Combined()
    result = asyncio.run(obj._sync_redis_to_file())
    assert result["errors"] == [] and result["keys_synced"] == 0
    obj.file_backend.get_with_ttl.assert_awaited_once()
    obj.file_backend.get.assert_not_awaited()
    obj.file_backend.ttl_seconds.assert_not_awaited()


def test_sync_write_false_is_not_counted_as_success():
    obj, _ = database()
    obj.file_backend.set.return_value = False
    result = asyncio.run(obj._sync_redis_to_file())
    assert result["keys_synced"] == 0 and len(result["errors"]) == 1


def test_sync_uses_bounded_batches_without_skipping_redis_or_metadata_checks():
    keys = [f"users:{i}" for i in range(17)]
    obj, _ = database(keys)
    groups = []
    fetched = []

    class Batched:
        set = AsyncMock(return_value=True)

        @asynccontextmanager
        async def value_read_batch(self, batch):
            groups.append(list(batch))

            async def read(key):
                fetched.append(key)
                assert obj.redis_backend.get.await_args.args == (key,)
                return {"new": True}, 600

            yield read

    obj.file_backend = Batched()
    result = asyncio.run(obj._sync_redis_to_file())
    assert result == {"keys_synced": 0, "conflicts_resolved": 0, "errors": []}
    assert [len(group) for group in groups] == [8, 8, 1]
    assert fetched == keys
    assert obj.redis_backend.get.await_count == 17


def test_sync_prefetch_failure_keeps_individual_reads():
    obj, _ = database()

    class Broken:
        get_with_ttl = AsyncMock(return_value=({"new": True}, 600))

        @asynccontextmanager
        async def value_read_batch(self, batch):
            raise OSError("prefetch unavailable")
            yield  # pragma: no cover

    obj.file_backend = Broken()
    assert asyncio.run(obj._sync_redis_to_file())["errors"] == []
    obj.file_backend.get_with_ttl.assert_awaited_once()


def test_sync_batch_delay_does_not_resurrect_expiring_redis_value():
    obj, clock = database()
    obj._redis_key_meta = AsyncMock(return_value={"users:a": ("string", 301000)})
    reads = []

    class Delayed:
        @asynccontextmanager
        async def value_read_batch(self, batch):
            clock.now += 2

            async def read(key):
                reads.append(key)
                return "stale", -1

            yield read

    obj.file_backend = Delayed()
    result = asyncio.run(obj._sync_redis_to_file())
    assert result["errors"] == [] and result["keys_synced"] == 0
    obj.redis_backend.get.assert_not_awaited()
    assert reads == []


@pytest.mark.parametrize(
    "file_ok,archive_ok,expected",
    [
        (True, True, True),
        (False, True, False),
        (True, False, False),
        (False, False, False),
    ],
)
def test_backup_failure_propagates_and_archive_keeps_read_values(
    file_ok, archive_ok, expected
):
    obj, _ = database()
    obj.file_backend.set.return_value = file_ok
    obj._create_encrypted_backup.return_value = archive_ok
    assert asyncio.run(obj.backup_to_file()) is expected
    obj._create_encrypted_backup.assert_awaited_once_with(
        data={"users:a": {"new": True}}
    )


def test_backup_does_not_persist_a_key_that_expired_during_read():
    obj, clock = database()
    obj._redis_key_meta.side_effect = lambda batch: dict.fromkeys(
        batch, ("string", 1000)
    )

    async def slow_get(_):
        clock.now += 2
        return "stale"

    obj.redis_backend.get.side_effect = slow_get
    assert asyncio.run(obj.backup_to_file()) is True
    obj.file_backend.set.assert_not_awaited()
    obj._create_encrypted_backup.assert_awaited_once_with(data={})


@pytest.mark.parametrize("wait_at", ["lock", "read"])
def test_mirror_expiry_does_not_drift_while_waiting_for_io(wait_at):
    data = {"key": {"x": 1}, "key:expires": 1030.0}
    obj, clock = storage(data)
    if wait_at == "lock":

        async def lock(_):
            clock.now += 0.1
            return asyncio.Lock()

        obj._get_file_lock = lock
    else:

        async def read(_):
            clock.now += 0.1
            return copy.deepcopy(data)

        obj._load_encrypted_file_unlocked = read
    assert asyncio.run(obj.set_if_changed("key", {"x": 1}, 30.0)) is True
    obj._save_encrypted_file_unlocked.assert_not_awaited()


def test_changed_mirror_retains_original_expiry_deadline_after_read():
    obj, clock = storage({"key": {"x": 0}, "key:expires": 1030.0})

    async def read(_):
        clock.now += 0.1
        return {"key": {"x": 0}, "key:expires": 1030.0}

    obj._load_encrypted_file_unlocked = read
    assert asyncio.run(obj.set_if_changed("key", {"x": 1}, 30.0)) is True
    snapshot = obj._save_encrypted_file_unlocked.await_args.args[1]
    assert snapshot["key:expires"] == 1030.0


def test_mirror_that_expires_during_read_is_not_resurrected():
    obj, clock = storage({"key": {"x": 0}})

    async def read(_):
        clock.now += 0.1
        return {"key": {"x": 0}}

    obj._load_encrypted_file_unlocked = read
    assert asyncio.run(obj.set_if_changed("key", {"x": 1}, 0.05)) is True
    snapshot = obj._save_encrypted_file_unlocked.await_args.args[1]
    value, ttl = obj._value_with_ttl("key", snapshot)
    assert value is None and ttl <= 0


def test_ordinary_set_keeps_its_existing_post_load_expiry_semantics():
    obj, clock = storage({"key": {"x": 0}})

    async def read(_):
        clock.now += 0.1
        return {"key": {"x": 0}}

    obj._load_encrypted_file_unlocked = read
    assert asyncio.run(obj.set("key", {"x": 1}, 30.0)) is True
    assert obj._save_encrypted_file_unlocked.await_args.args[1]["key:expires"] == 1030.1


def test_invalid_mirror_expiry_keeps_false_return_error_contract():
    obj, _ = storage({"key": "value"})
    assert asyncio.run(obj.set_if_changed("key", "value", "invalid")) is False
    obj._save_encrypted_file_unlocked.assert_not_awaited()
