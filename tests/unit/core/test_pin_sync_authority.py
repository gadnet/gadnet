from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.core import database as module
from api.core.database import UnifiedDatabase

KEYS = ["cert_pin:SERIAL", "cert_pin:device:UUID", "member_cert_pin:SERIAL"]
BASE = {
    "username": "boss",
    "pin_hash": "$argon2id$old",
    "attempts": 1,
    "locked_until": None,
    "status": "active",
}


@pytest.fixture
def storage():
    def build(key, live=None, saved=None):
        live = deepcopy(BASE if live is None else live)
        saved = deepcopy(BASE if saved is None else saved)
        database = object.__new__(UnifiedDatabase)
        database._get_operation_lock = lambda: None
        database._should_attempt_redis = AsyncMock(return_value=True)
        database._record_redis_success = AsyncMock()
        database._record_redis_failure = AsyncMock()
        database._ephemeral_cache = SimpleNamespace(get=lambda key: None)
        database.redis_backend = fingerprint_db(initial={key: live})
        database.file_backend = fingerprint_db(initial={key: saved})
        database.redis_backend.keys = AsyncMock(
            side_effect=lambda pattern: list(database.redis_backend.store)
        )
        database.file_backend.keys = AsyncMock(
            side_effect=lambda pattern: list(database.file_backend.store)
        )
        database._redis_key_meta = AsyncMock(
            side_effect=lambda keys: {
                k: ("string", -1) if k in database.redis_backend.store else ("none", -2)
                for k in keys
            }
        )

        async def file_value(key):
            return await database.file_backend.get(key), -1

        async def file_set(key, value, expire=None):
            return await database.file_backend.set(key, value)

        async def set_nx(key, value, expire=None):
            if key in database.redis_backend.store:
                return False
            return await database.redis_backend.set(key, value)

        async def authoritative_set(key, value, *args, **kwargs):
            await database.redis_backend.set(key, value)
            await database.file_backend.set(key, value)
            return True

        database._file_value_with_ttl = AsyncMock(side_effect=file_value)
        database._file_set = AsyncMock(side_effect=file_set)
        database.redis_backend.set_nx = AsyncMock(side_effect=set_nx)
        database.redis_backend.exists = AsyncMock(
            side_effect=lambda key: key in database.redis_backend.store
        )
        database.set = AsyncMock(side_effect=authoritative_set)
        return database

    return build


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize(
    "field,value",
    [
        ("status", "revoked"),
        ("pin_hash", "$argon2id$new"),
        ("username", "replacement"),
        ("attempts", 2),
        ("locked_until", "2099-01-01T00:00:00+00:00"),
    ],
)
@pytest.mark.parametrize("mode", ["periodic", "integrity", "redis_hint", "file_hint"])
async def test_conflicting_pin_values_are_not_heuristically_repaired(
    storage, key, field, value, mode
):
    database = storage(key, saved={**BASE, field: value})
    before = (
        deepcopy(database.redis_backend.store),
        deepcopy(database.file_backend.store),
    )
    if mode == "periodic":
        result = await database._sync_redis_to_file()
        assert result["errors"]
        assert result["keys_synced"] == result["conflicts_resolved"] == 0
    else:
        if mode == "integrity":
            result = await database._validate_sync_integrity(key)
        else:
            hint = (
                database.redis_backend.store[key]
                if mode == "redis_hint"
                else database.file_backend.store[key]
            )
            result = await database._validate_sync_integrity(key, hint)
        assert result is False
    database.redis_backend.set.assert_not_awaited()
    database.file_backend.set.assert_not_awaited()
    assert (database.redis_backend.store, database.file_backend.store) == before


@pytest.mark.parametrize("key", KEYS)
async def test_late_periodic_snapshot_does_not_revert_completed_pin_write(storage, key):
    database = storage(key)
    current = {**BASE, "attempts": 3, "status": "revoked"}

    async def file_read(key):
        database.redis_backend.store[key] = deepcopy(current)
        database.file_backend.store[key] = deepcopy(current)
        return deepcopy(current), -1

    database._file_value_with_ttl.side_effect = file_read
    result = await database._sync_redis_to_file()
    assert result["errors"] == []
    assert result["keys_synced"] == result["conflicts_resolved"] == 0
    assert (
        database.redis_backend.store[key] == database.file_backend.store[key] == current
    )
    database.file_backend.set.assert_not_awaited()


@pytest.mark.parametrize("key", KEYS)
async def test_pin_sync_does_not_change_deadline_when_values_agree(storage, key):
    database = storage(key)
    database._file_value_with_ttl = AsyncMock(return_value=(deepcopy(BASE), 60))
    result = await database._sync_redis_to_file()
    assert result["errors"] == []
    database._file_set.assert_not_awaited()


@pytest.mark.parametrize("key", KEYS)
async def test_bytes_migration_does_not_choose_pin_authority(storage, key):
    live = {**BASE, "status": "revoked", "public_key": repr(b"binary")}
    saved = {**BASE, "public_key": b"binary"}
    database = storage(key, live, saved)
    await database._migrate_bytes_serialization_once()
    assert database.redis_backend.store[key] == live
    assert database.file_backend.store[key] == saved
    assert all(
        call.args[0] != key for call in database.redis_backend.set.await_args_list
    )
    assert all(
        call.args[0] != key for call in database.file_backend.set.await_args_list
    )


@pytest.mark.parametrize("key", KEYS)
async def test_stable_legacy_missing_copy_restore_contract_is_preserved(storage, key):
    database = storage(key)
    database.redis_backend.store.pop(key)
    result = await database._sync_file_to_redis()
    assert result["errors"] == []
    assert result["keys_synced"] == 1
    assert database.redis_backend.store[key] == database.file_backend.store[key] == BASE


@pytest.mark.parametrize("key", KEYS)
async def test_stable_missing_file_mirror_contract_is_preserved(storage, key):
    database = storage(key)
    database.file_backend.store.pop(key)
    result = await database._sync_redis_to_file()
    assert result["errors"] == []
    assert result["keys_synced"] == 1
    assert database.redis_backend.store[key] == database.file_backend.store[key] == BASE


async def test_generic_conflicts_and_bytes_migration_keep_their_contract(storage):
    database = storage("plain:record", saved={"other": 1})
    assert (await database._sync_redis_to_file())["conflicts_resolved"] == 1
    key = "webauthn_credential:record"
    database = storage(key, {"public_key": repr(b"binary")}, {"public_key": b"binary"})
    await database._migrate_bytes_serialization_once()
    assert database.redis_backend.store[key] == {"public_key": b"binary"}
