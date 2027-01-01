import ast
import asyncio
import importlib.util
import json
import logging
import threading
from contextlib import AbstractAsyncContextManager, nullcontext
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location(
    "full_scan_benchmark", ROOT / "scripts/tools/benchmark_full_scan_firewall.py"
)
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)


def state_subject():
    gate = asyncio.Event()
    started = asyncio.Event()
    calls = []
    generation = [0]

    async def listing(**kwargs):
        assert kwargs == {"terse": True}
        calls.append(len(calls))
        started.set()
        await gate.wait()
        return {"nftables": [{"chain": {"name": "forward"}}]}

    nft = SimpleNamespace(
        write_generation=lambda: generation[0],
        list_table=listing,
        rules_from=lambda _: [],
    )
    return (
        benchmark.load_state(ROOT / "router/api/monitoring/nft_state.py", nft),
        nft,
        gate,
        started,
        calls,
        generation,
    )


def test_concurrent_readers_share_one_listing_and_sequential_force_is_fresh():
    async def scenario():
        state, _, gate, started, calls, _ = state_subject()
        tasks = [asyncio.create_task(state.read_table(max_age=0)) for _ in range(8)]
        await started.wait()
        await asyncio.sleep(0)
        assert len(calls) == 1
        gate.set()
        views = await asyncio.gather(*tasks)
        assert all(view is views[0] for view in views)
        assert await state.read_table() is views[0]
        await state.read_table(max_age=0)
        assert len(calls) == 2

    asyncio.run(scenario())


def test_cancelled_reader_does_not_cancel_other_readers():
    async def scenario():
        state, _, gate, started, calls, _ = state_subject()
        first = asyncio.create_task(state.read_table())
        second = asyncio.create_task(state.read_table())
        await started.wait()
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        gate.set()
        assert (await second).chains == ["forward"]
        assert len(calls) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize("invalidate", ["write", "clear"])
def test_invalidation_during_pending_read_starts_a_new_listing(invalidate):
    async def scenario():
        state, _, gate, started, calls, generation = state_subject()
        first = asyncio.create_task(state.read_table())
        await started.wait()
        if invalidate == "write":
            generation[0] += 1
        else:
            state.clear_cache()
        second = asyncio.create_task(state.read_table())
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert len(calls) == 2
        gate.set()
        views = await asyncio.gather(first, second)
        assert await state.read_table() is views[1]

    asyncio.run(scenario())


def test_failure_is_shared_but_next_read_retries():
    async def scenario():
        state, nft, _, _, _, _ = state_subject()
        nft.list_table = AsyncMock(side_effect=RuntimeError("refused"))
        results = await asyncio.gather(
            *(state.read_table() for _ in range(4)), return_exceptions=True
        )
        assert all(isinstance(result, RuntimeError) for result in results)
        assert nft.list_table.await_count == 1
        with pytest.raises(RuntimeError):
            await state.read_table()
        assert nft.list_table.await_count == 2

    asyncio.run(scenario())


def test_clear_while_loading_prevents_old_read_from_caching():
    async def scenario():
        state, _, gate, started, calls, _ = state_subject()
        first = asyncio.create_task(state.read_table())
        await started.wait()
        state.clear_cache()
        gate.set()
        await first
        await state.read_table()
        assert len(calls) == 2

    asyncio.run(scenario())


def test_expired_cache_and_write_generation_remain_enforced():
    async def scenario():
        state, _, gate, _, calls, generation = state_subject()
        gate.set()
        await state.read_table()
        generation[0] += 1
        await state.read_table()
        await state.read_table(max_age=0)
        assert len(calls) == 3

    asyncio.run(scenario())


def test_file_read_and_decrypt_run_in_one_worker_job(tmp_path):
    reader = benchmark.load_reader(
        ROOT / "router/api/infrastructure/persistence/encrypted_file_backend.py"
    )()
    reader._failed_files = set()
    reader._recovered_dirs = set()
    thread_ids = []

    def decrypt(raw):
        thread_ids.append(threading.get_ident())
        return json.loads(raw)

    reader._decrypt_data_sync = decrypt
    path = tmp_path / "test.enc"
    path.write_bytes(b'{"value": [1, 2]}')
    assert asyncio.run(reader._load_encrypted_file_unlocked(path)) == {"value": [1, 2]}
    assert thread_ids and thread_ids[0] != threading.get_ident()
    path.write_bytes(b"")
    assert asyncio.run(reader._load_encrypted_file_unlocked(path)) is None
    path.unlink()
    assert asyncio.run(reader._load_encrypted_file_unlocked(path)) is None
    assert reader._failed_files == set()


def db_subject():
    namespace = {
        "AbstractAsyncContextManager": AbstractAsyncContextManager,
        "nullcontext": nullcontext,
        "asyncio": asyncio,
        "Any": object,
        "datetime": datetime,
        "UTC": UTC,
        "get_module_logger": lambda _: logging.getLogger(__name__),
        "__name__": __name__,
        "_audit_silent_logger": logging.getLogger(__name__),
    }
    policy_names = {
        "EXPECTED_NON_STRING_PREFIXES",
        "SET_TYPE_PREFIXES",
        "_SYNC_EXCLUDED_STRING_PREFIXES",
        "_SESSION_BACKUP_EXCLUDED_PREFIXES",
        "_SYNC_RESTORE_EXCLUDED_SET_PREFIXES",
        "_is_sync_excluded",
        "_is_set_keyspace",
        "_is_non_string_keyspace",
    }
    tree = ast.parse((ROOT / "router/api/core/database.py").read_text(encoding="utf-8"))
    policy = [
        n
        for n in tree.body
        if getattr(n, "name", "") in policy_names
        or (
            isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") in policy_names
        )
    ]
    exec(  # noqa: S102
        compile(ast.Module(body=policy, type_ignores=[]), "database-policy", "exec"),
        namespace,
    )  # noqa: S102
    cls = benchmark.definitions(
        ROOT / "router/api/core/database.py",
        "UnifiedDatabase",
        {
            "_sync_file_to_redis",
            "_restore_missing_file_key",
            "_webauthn_mirror_guard",
            "data_integrity_check",
            "_file_value_with_ttl",
        },
        namespace,
    )
    db = cls()
    db._should_attempt_redis = AsyncMock(return_value=True)
    db.file_backend = SimpleNamespace(
        keys=AsyncMock(return_value=["users:a", "roles:index", "cache:x"]),
        get=AsyncMock(return_value={"value": 1}),
    )
    db.redis_backend = SimpleNamespace(
        get=AsyncMock(return_value=None),
        set=AsyncMock(),
        set_nx=AsyncMock(return_value=True),
        restore_set_if_absent=AsyncMock(return_value=True),
        exists=AsyncMock(return_value=False),
        sadd=AsyncMock(),
        expire=AsyncMock(),
        client=SimpleNamespace(dbsize=AsyncMock(return_value=2)),
        keys=AsyncMock(return_value=[]),
    )
    db._file_ttl_seconds = AsyncMock(return_value=30)
    db._redis_key_meta = AsyncMock(
        return_value={"users:a": ("string", -1), "roles:index": ("set", -1)}
    )
    return db


def test_sync_skips_file_reads_for_live_strings_and_sets():
    db = db_subject()
    result = asyncio.run(db._sync_file_to_redis())
    assert result["errors"] == [] and result["keys_synced"] == 0
    db.file_backend.get.assert_not_awaited()
    db._file_ttl_seconds.assert_not_awaited()


@pytest.mark.parametrize(
    "meta,existing,reads,synced",
    [
        ({"users:a": ("none", -2)}, None, 1, 1),
        ({}, {"primary": True}, 0, 0),
        ({}, None, 1, 1),
    ],
)
def test_missing_restore_and_fallback_keep_ttl(meta, existing, reads, synced):
    db = db_subject()
    db.file_backend.keys.return_value = ["users:a"]
    db._redis_key_meta.return_value = meta
    db.redis_backend.get.return_value = existing
    result = asyncio.run(db._sync_file_to_redis())
    assert result["errors"] == [] and result["keys_synced"] == synced
    assert db.file_backend.get.await_count == reads
    if synced:
        db.redis_backend.set_nx.assert_awaited_once_with("users:a", {"value": 1}, 30)
    db.redis_backend.set.assert_not_awaited()


def test_integrity_reads_only_the_critical_categories():
    db = db_subject()
    keys = [
        "users:a",
        "users:b",
        "username_index:a",
        "device_info:a",
        "network_zone:a",
    ]
    db.file_backend.keys.side_effect = lambda pattern, **_kwargs: [
        key for key in keys if key.startswith(pattern[:-1])
    ]
    result = asyncio.run(db.data_integrity_check())
    assert [call.args[0] for call in db.file_backend.keys.await_args_list] == [
        "users:*",
        "username_index:*",
        "device_info:*",
        "network_zone:*",
    ]
    assert result["file_key_count"] == 5
    assert result["file_key_count_scope"] == "critical_categories"
    assert result["categories"]["users"]["file_count"] == 2
    assert result["categories"]["device_info"]["file_count"] == 1


def test_missing_registered_set_restores_atomically_with_ttl():
    db = db_subject()
    db.file_backend.keys.return_value = ["roles:index"]
    db.file_backend.get.return_value = ["admin", "user"]
    db._redis_key_meta.return_value = {"roles:index": ("none", -2)}
    result = asyncio.run(db._sync_file_to_redis())
    assert result["keys_synced"] == 1 and result["errors"] == []
    db.redis_backend.restore_set_if_absent.assert_awaited_once_with(
        "roles:index", ["admin", "user"], 30
    )
    db.redis_backend.sadd.assert_not_awaited()
    db.redis_backend.expire.assert_not_awaited()
    db.redis_backend.set.assert_not_awaited()


@pytest.mark.parametrize("exists", [False, True])
def test_rejected_atomic_restore_never_overwrites_live_data(exists):
    db = db_subject()
    db.file_backend.keys.return_value = ["users:a"]
    db._redis_key_meta.return_value = {"users:a": ("none", -2)}
    db.redis_backend.set_nx.return_value = False
    db.redis_backend.exists.return_value = exists
    result = asyncio.run(db._sync_file_to_redis())
    assert result["keys_synced"] == 0
    assert bool(result["errors"]) is not exists
    db.redis_backend.set.assert_not_awaited()


def test_unavailable_type_metadata_never_restores_a_registered_set():
    db = db_subject()
    db.file_backend.keys.return_value = ["roles:index"]
    db._redis_key_meta.return_value = {}
    assert asyncio.run(db._sync_file_to_redis())["keys_synced"] == 0
    db.file_backend.get.assert_not_awaited()


def test_credentials_and_ephemeral_sets_never_read_for_restore():
    db = db_subject()
    db.file_backend.keys.return_value = [
        "csrf_token:x",
        "access_token:x",
        "cache:x",
        "cache_tags:x",
        "admin:active_last_5min",
    ]
    assert asyncio.run(db._sync_file_to_redis())["keys_synced"] == 0
    db._redis_key_meta.assert_awaited_once_with([])
    db.file_backend.get.assert_not_awaited()
