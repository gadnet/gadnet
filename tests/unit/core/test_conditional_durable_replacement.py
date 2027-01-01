import asyncio
import json
import threading
import time
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db
from tests.unit.core.test_redis_writeback_cas import WatchedRedis

from api.core import database as module
from api.core.database import RedisBackend, UnifiedDatabase, _EphemeralCache
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend
from api.infrastructure.security.crypto_utils import CryptoUtils

KEY = "conditional:record"
OLD = {"revision": "old", "attempts": 1}
NEW = {"revision": "new", "attempts": 2}


@pytest.fixture
def redis_backend(monkeypatch):
    backend = object.__new__(RedisBackend)
    backend._connect = AsyncMock()
    backend.client = WatchedRedis(KEY, json.dumps(OLD).encode(), 1000.5)
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=False)),
    )
    return backend


async def test_redis_replace_matches_and_keeps_absolute_deadline(redis_backend):
    assert await redis_backend.replace_matching_confirmed(KEY, OLD, NEW) is True
    assert await redis_backend.get(KEY) == NEW
    assert redis_backend.client.deadlines[KEY] == 1000.5
    redis_backend.client.clock = 1001
    assert await redis_backend.get(KEY) is None


async def test_redis_replace_renews_value_and_ttl_together(redis_backend):
    assert await redis_backend.replace_matching_confirmed(KEY, OLD, NEW, expire=30)
    assert await redis_backend.get(KEY) == NEW
    assert redis_backend.client.deadlines[KEY] == 1030.0


async def test_redis_renew_cannot_resurrect_a_revision_that_expires(redis_backend):
    redis_backend.client.before_commit = lambda: setattr(
        redis_backend.client, "clock", 1001
    )
    assert not await redis_backend.replace_matching_confirmed(KEY, OLD, NEW, expire=30)
    assert await redis_backend.get(KEY) is None


@pytest.mark.parametrize(
    "current", [None, {"revision": "foreign"}, {"revision": "old", "attempts": True}]
)
async def test_redis_replace_does_not_claim_missing_or_foreign_record(
    redis_backend, current
):
    if current is None:
        redis_backend.client.remove(KEY)
    else:
        redis_backend.client.apply_set(KEY, json.dumps(current), ex=10)
    writes = len(redis_backend.client.writes)
    assert await redis_backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert await redis_backend.get(KEY) == current
    assert len(redis_backend.client.writes) == writes


@pytest.mark.parametrize("action", ["replace", "delete", "expire"])
async def test_redis_replace_watch_rejects_intervening_mutation(redis_backend, action):
    def change():
        if action == "replace":
            redis_backend.client.apply_set(
                KEY, json.dumps({"revision": "foreign"}), ex=10
            )
        elif action == "delete":
            redis_backend.client.remove(KEY)
        else:
            redis_backend.client.clock = 1001
            redis_backend.client.purge(KEY)

    redis_backend.client.before_commit = change
    assert await redis_backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert await redis_backend.get(KEY) == (
        {"revision": "foreign"} if action == "replace" else None
    )


@pytest.mark.parametrize("offload", [False, True])
async def test_redis_replace_uses_real_sensitive_codec(
    redis_backend, monkeypatch, offload
):
    key = "cert_pin:conditional"
    redis_backend.client = WatchedRedis(
        key, CryptoUtils.encrypt_data(json.dumps(OLD)).encode(), 1000.5
    )
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=True)),
    )
    monkeypatch.setattr(
        module, "_crypto_offload_min_bytes", lambda: 1 if offload else 10**6
    )
    assert await redis_backend.replace_matching_confirmed(key, OLD, NEW) is True
    assert await redis_backend.get(key) == NEW
    assert redis_backend.client.deadlines[key] == 1000.5


@pytest.mark.parametrize(
    "current,matched",
    [
        (OLD, True),
        ({"revision": "foreign"}, False),
        ({"revision": "old", "attempts": True}, False),
        (None, False),
    ],
)
async def test_file_replace_requires_expected_revision(tmp_path, current, matched):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    if current is not None:
        assert await backend.set(KEY, current)
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is matched
    assert await backend.get(KEY) == (NEW if matched else current)


async def test_file_replace_preserves_neighbor_and_absolute_deadline(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    deadline = time.time() + 60.25
    original = {KEY: OLD, KEY + ":expires": deadline, "neighbor": {"keep": True}}
    assert await backend._save_encrypted_file(path, original)
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is True
    raw = await backend._load_encrypted_file(path)
    assert raw == {**original, KEY: NEW}


@pytest.mark.parametrize("expiry", [0, False, None, "invalid"])
async def test_file_replace_rejects_expired_or_malformed_deadline(tmp_path, expiry):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    assert await backend._save_encrypted_file(
        path, {KEY: OLD, KEY + ":expires": expiry}
    )
    before = path.read_bytes()
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert path.read_bytes() == before


async def test_file_replace_preserves_corruption_and_symlink_target(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    path.write_bytes(b"corrupt")
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert path.read_bytes() == b"corrupt"
    path.unlink()
    target = tmp_path / "target"
    target.write_bytes(b"protected")
    path.symlink_to(target)
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert path.is_symlink()
    assert target.read_bytes() == b"protected"


async def test_file_replace_serializes_two_instances(tmp_path):
    first, second = EncryptedFileBackend(data_dir=tmp_path), EncryptedFileBackend(
        data_dir=tmp_path
    )
    assert await first.set(KEY, OLD)
    other = {"revision": "other"}
    results = await asyncio.gather(
        first.replace_matching_confirmed(KEY, OLD, NEW),
        second.replace_matching_confirmed(KEY, OLD, other),
    )
    assert sum(result is True for result in results) == 1
    assert await first.get(KEY) in [NEW, other]


async def test_file_replace_waits_for_ordinary_writer(tmp_path, monkeypatch):
    first, second = EncryptedFileBackend(data_dir=tmp_path), EncryptedFileBackend(
        data_dir=tmp_path
    )
    assert await first.set(KEY, OLD)
    entered, release = threading.Event(), threading.Event()
    original = first._write_atomic_sync

    def pause(*args):
        entered.set()
        assert release.wait(3)
        return original(*args)

    monkeypatch.setattr(first, "_write_atomic_sync", pause)
    foreign = {"revision": "foreign"}
    writer = asyncio.create_task(first.set(KEY, foreign))
    replacement = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        replacement = asyncio.create_task(
            second.replace_matching_confirmed(KEY, OLD, NEW)
        )
        await asyncio.sleep(0.02)
        assert not replacement.done()
    finally:
        release.set()
        assert await asyncio.wait_for(writer, 3)
        if replacement is not None:
            result = await asyncio.wait_for(replacement, 3)
    assert result is False
    assert await second.get(KEY) == foreign


@pytest.fixture
def unified():
    database = object.__new__(UnifiedDatabase)
    database._get_operation_lock = lambda: None
    database._should_attempt_redis = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database._record_redis_failure = AsyncMock()
    database.redis_backend = fingerprint_db(initial={KEY: OLD})
    database.file_backend = fingerprint_db(initial={KEY: OLD})
    for backend in [database.redis_backend, database.file_backend]:

        async def replace(key, expected, value, *, store=backend):
            from api.core.db_utils.bytes_json import sync_values_equal

            if not sync_values_equal(store.store.get(key), expected):
                return False
            store.store[key] = deepcopy(value)
            return True

        backend.replace_matching_confirmed = AsyncMock(side_effect=replace)
    return database


async def test_unified_replace_confirms_two_copies(unified):
    assert await unified.replace_matching_durable(KEY, OLD, NEW) is True
    assert unified.redis_backend.store[KEY] == unified.file_backend.store[KEY] == NEW
    unified.redis_backend.set.assert_not_awaited()
    unified.file_backend.set.assert_not_awaited()


def _mask_revision(record):
    return {**record, "revision": "masked"}


async def test_transform_keeps_independent_copies_and_deadlines(
    unified, redis_backend, tmp_path
):
    unified.redis_backend = redis_backend
    raw = await redis_backend.client.get(KEY)
    redis_backend.client.mget = AsyncMock(return_value=[raw])
    unified.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    saved = {"revision": "old-file", "attempts": 3}
    assert await unified.file_backend.set(KEY, saved, ex=120)
    path = unified.file_backend._get_file_path(KEY)
    before = await unified.file_backend._load_encrypted_file(path)
    unified._ephemeral_cache = _EphemeralCache()
    cached = {"revision": "old-memory", "attempts": 4}
    assert unified._ephemeral_cache.set(KEY, cached, expire=90)
    memory_deadline = unified._ephemeral_cache._data[KEY][1]

    assert await unified.transform_existing_records(KEY, _mask_revision) is True

    assert await redis_backend.get(KEY) == _mask_revision(OLD)
    assert redis_backend.client.deadlines[KEY] == 1000.5
    after = await unified.file_backend._load_encrypted_file(path)
    assert after[KEY] == _mask_revision(saved)
    assert after[f"{KEY}:expires"] == before[f"{KEY}:expires"]
    assert unified._ephemeral_cache._data[KEY] == (
        _mask_revision(cached),
        memory_deadline,
    )


async def test_transform_retries_only_copy_that_failed(unified, tmp_path):
    unified._ephemeral_cache = _EphemeralCache()
    unified.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await unified.file_backend.set(KEY, OLD)

    async def read_primary(keys):
        return [await unified.redis_backend.get(key) for key in keys]

    unified.mget_primary = read_primary
    replace_file = unified.file_backend.replace_matching_confirmed
    unified.file_backend.replace_matching_confirmed = AsyncMock(return_value=False)
    assert await unified.transform_existing_records(KEY, _mask_revision) is False
    assert unified.redis_backend.store[KEY] == _mask_revision(OLD)
    assert await unified.file_backend.get(KEY) == OLD
    unified.file_backend.replace_matching_confirmed = replace_file

    assert await unified.transform_existing_records(KEY, _mask_revision) is True
    assert await unified.file_backend.get(KEY) == _mask_revision(OLD)
    unified.redis_backend.replace_matching_confirmed.assert_awaited_once()


async def test_transform_refuses_unknown_primary_record(unified):
    unified.mget_primary = AsyncMock(return_value=[None])
    unified.redis_backend.absence_confirmed = AsyncMock(return_value=False)

    assert await unified.transform_existing_records(KEY, _mask_revision) is False
    unified.file_backend.replace_matching_confirmed.assert_not_awaited()


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_unified_replace_requires_exact_backend_ack(unified, backend, ack):
    getattr(unified, backend).replace_matching_confirmed = AsyncMock(return_value=ack)
    assert await unified.replace_matching_durable(KEY, OLD, NEW) is False
    if backend == "redis_backend":
        unified.file_backend.replace_matching_confirmed.assert_not_awaited()


@pytest.mark.parametrize("kind", ["redis", "file", "unified"])
@pytest.mark.parametrize("invalid", [None, "text", 1])
async def test_replace_requires_structured_expected_and_value(
    redis_backend, unified, tmp_path, kind, invalid
):
    backend = {
        "redis": redis_backend,
        "file": EncryptedFileBackend(data_dir=tmp_path),
        "unified": unified,
    }[kind]
    method = (
        backend.replace_matching_durable
        if kind == "unified"
        else backend.replace_matching_confirmed
    )
    with pytest.raises(ValueError, match="structured"):
        await method(KEY, invalid, NEW)
    with pytest.raises(ValueError, match="structured"):
        await method(KEY, OLD, invalid)


async def test_redis_replace_works_with_one_available_connection(
    redis_backend, monkeypatch
):
    from tests.unit.core.test_redis_writeback_cas import WatchedPipeline

    client = redis_backend.client
    original_get = client.get
    watched = [False]
    rejected = []

    async def exclusive_get(key):
        if watched[0]:
            rejected.append(key)
            raise ConnectionError("pool has no second connection")
        return await original_get(key)

    class ExclusivePipeline(WatchedPipeline):
        async def watch(self, key):
            await super().watch(key)
            watched[0] = True

        async def get(self, key):
            return await original_get(key)

        async def __aexit__(self, *args):
            watched[0] = False
            return False

    monkeypatch.setattr(client, "get", exclusive_get)
    monkeypatch.setattr(
        client, "pipeline", lambda transaction=True: ExclusivePipeline(client)
    )
    assert await redis_backend.replace_matching_confirmed(KEY, OLD, NEW) is True
    assert not rejected
    assert watched[0] is False
    assert await original_get(KEY) == json.dumps(NEW).encode()


async def test_file_replace_requires_independent_readback(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, OLD)
    monkeypatch.setattr(
        backend, "_save_encrypted_file_unlocked", AsyncMock(return_value=True)
    )
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert await backend.get(KEY) == OLD


async def test_file_replace_cannot_extend_deadline_expiring_during_write(
    tmp_path, monkeypatch
):
    from datetime import UTC, datetime

    from api.infrastructure.persistence import encrypted_file_backend as file_module

    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    instant = [datetime.now(UTC)]
    deadline = instant[0].timestamp() + 60
    assert await backend._save_encrypted_file(
        path, {KEY: OLD, KEY + ":expires": deadline}
    )

    class Clock(datetime):
        @classmethod
        def now(cls, _tz=None):
            return instant[0]

    monkeypatch.setattr(file_module, "datetime", Clock)
    save = backend._save_encrypted_file_unlocked

    async def expire_and_save(*args):
        instant[0] = datetime.fromtimestamp(deadline + 1, UTC)
        return await save(*args)

    monkeypatch.setattr(backend, "_save_encrypted_file_unlocked", expire_and_save)
    assert await backend.replace_matching_confirmed(KEY, OLD, NEW) is False
    assert await backend.get(KEY) is None
    assert (await backend._load_encrypted_file(path))[KEY + ":expires"] == deadline


async def test_unified_replace_requires_both_new_values_after_ack(unified):
    unified.file_backend.replace_matching_confirmed = AsyncMock(return_value=True)
    assert await unified.replace_matching_durable(KEY, OLD, NEW) is False
    assert unified.redis_backend.store[KEY] == NEW
    assert unified.file_backend.store[KEY] == OLD


async def test_cancelled_file_replace_retains_mutex_until_worker_finishes(
    tmp_path, monkeypatch
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, OLD)
    entered, release = threading.Event(), threading.Event()
    original = backend._write_atomic_sync

    def pause(*args):
        entered.set()
        assert release.wait(3)
        return original(*args)

    monkeypatch.setattr(backend, "_write_atomic_sync", pause)
    task = asyncio.create_task(backend.replace_matching_confirmed(KEY, OLD, NEW))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        task.cancel()
        await asyncio.sleep(0.02)
        assert not task.done()
        mutex = await backend._get_file_lock(backend._get_file_path(KEY))
        assert mutex.locked()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 3)
    assert not mutex.locked()
    assert await backend.get(KEY) == NEW
