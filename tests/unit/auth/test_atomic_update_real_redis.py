from __future__ import annotations

import asyncio
import json
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from api.auth.webauthn import atomic
from api.core.database import RedisBackend, UnifiedDatabase

pytestmark = pytest.mark.asyncio

KEY = "user_webauthn_creds:atomic-test-" + uuid4().hex


async def test_passkey_removal_waits_for_confirmed_file_deletion(
    redis_client, monkeypatch, tmp_path
):
    from api.auth.models import User
    from api.auth.webauthn.manager import WebAuthnManager

    user = User(
        uuid="account-id",
        username="test-admin",
        full_name="Test Admin",
        email="admin@example.com",
        hashed_password="x",
    )
    credential_id = uuid4().hex
    key = f"webauthn_credential:{credential_id}"
    record = {
        "credential_id": credential_id,
        "user_id": user.username,
        "account_uuid": user.uuid,
    }
    await redis_client.set(key, json.dumps(record))
    database = object.__new__(UnifiedDatabase)
    database.redis_backend = RedisBackend()
    database.redis_backend.client = redis_client
    database.get = AsyncMock(return_value=record)
    database.file_backend = SimpleNamespace(
        delete_confirmed=AsyncMock(side_effect=[False, True])
    )
    database._ephemeral_cache = SimpleNamespace(delete=lambda _key: None)
    database._is_ephemeral = lambda _key: False

    async def attempt_redis(_name, operation):
        return True, await operation()

    database._try_redis_operation = attempt_redis
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr("api.auth.webauthn.manager.db", database)

    try:
        assert not await WebAuthnManager._delete_credential_record(
            user, credential_id, listed=True
        )
        assert await redis_client.exists(key)
        assert await WebAuthnManager._delete_credential_record(
            user, credential_id, listed=True
        )
        assert not await redis_client.exists(key)
    finally:
        await redis_client.delete(key)


@pytest.fixture
async def redis_client():
    import redis.asyncio as aioredis

    explicit_url = os.getenv("GADNET_TEST_REDIS_URL")
    client = aioredis.Redis.from_url(
        explicit_url or "redis://127.0.0.1:6379/0",
        socket_connect_timeout=1,
        max_connections=4,
    )
    try:
        await client.ping()
    except Exception:
        await client.aclose()
        if explicit_url:
            raise
        pytest.skip("no Redis on 127.0.0.1:6379")
    try:
        await client.delete(KEY)
        yield client
    finally:
        try:
            await client.delete(KEY)
        finally:
            await client.aclose()


def _fake_db(client, sensitive: bool = False):
    backend = RedisBackend()
    backend.client = client
    return SimpleNamespace(
        redis_backend=backend,
        file_backend=None,
        _is_sensitive_key=lambda _key: sensitive,
    )


async def test_a_list_of_credentials_is_written(redis_client):
    redis_client.connection_pool.max_connections = 1
    await redis_client.set(KEY, json.dumps([{"id": "first"}]), ex=30)

    with patch.object(atomic, "db", _fake_db(redis_client)):
        await atomic.atomic_update_with_retry(
            KEY, lambda current: [*current, {"id": "second"}], retry_delay_base=0
        )

    stored = json.loads(await redis_client.get(KEY))
    assert [c["id"] for c in stored] == ["first", "second"]
    assert 0 < await redis_client.pttl(KEY) <= 30_000


async def test_a_caller_encrypted_string_is_stored_unchanged(redis_client):
    await redis_client.set(KEY, json.dumps({"sign_count": 1}))

    with patch.object(atomic, "db", _fake_db(redis_client, sensitive=True)):
        await atomic.atomic_update_with_retry(
            KEY, lambda _current: "already-encrypted-blob", retry_delay_base=0
        )

    assert await redis_client.get(KEY) == b"already-encrypted-blob"


async def test_a_sensitive_structured_value_is_encrypted(redis_client):
    from api.infrastructure.security.crypto_utils import CryptoUtils

    await redis_client.set(KEY, json.dumps({"n": 1}))

    with (
        patch.object(atomic, "db", _fake_db(redis_client, sensitive=True)),
        patch.object(CryptoUtils, "encrypt_data", side_effect=lambda s: f"enc({s})"),
    ):
        await atomic.atomic_update_with_retry(
            KEY, lambda _current: {"n": 2}, retry_delay_base=0
        )

    assert await redis_client.get(KEY) == b'enc({"n": 2})'


@pytest.mark.parametrize("cancelled", [False, True])
async def test_rejected_or_cancelled_update_releases_real_connection(
    redis_client, cancelled
):
    from api.core.exceptions import WebAuthnError

    await redis_client.set(KEY, json.dumps({"n": 1}))

    def reject(current):
        if cancelled:
            raise asyncio.CancelledError()
        raise WebAuthnError("Credential changed during authentication")

    with patch.object(atomic, "db", _fake_db(redis_client)):
        for _ in range(6):
            with pytest.raises(asyncio.CancelledError if cancelled else WebAuthnError):
                await atomic.atomic_update_with_retry(KEY, reject, max_retries=1)
            assert not redis_client.connection_pool._in_use_connections


async def test_watch_conflict_retries_from_latest_counter(redis_client):
    await redis_client.set(KEY, json.dumps({"sign_count": 5}))
    database = _fake_db(redis_client)
    reads = []

    async def decode(key, raw):
        current = json.loads(raw)
        reads.append(current["sign_count"])
        if len(reads) == 1:
            await redis_client.set(key, json.dumps({"sign_count": 7}))
        return current

    database.redis_backend._decode_batch_value = decode
    with patch.object(atomic, "db", database):
        await atomic.atomic_update_with_retry(
            KEY,
            lambda current: {"sign_count": current["sign_count"] + 1},
            retry_delay_base=0,
        )
    assert reads == [5, 7]
    assert json.loads(await redis_client.get(KEY)) == {"sign_count": 8}
    assert not redis_client.connection_pool._in_use_connections


async def test_parallel_updates_keep_file_copy_in_redis_commit_order(
    redis_client, monkeypatch, tmp_path
):
    await redis_client.set(KEY, json.dumps({"counter": 0}))
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    database = _fake_db(redis_client)
    first_mirror_started = asyncio.Event()
    release_first_mirror = asyncio.Event()
    mirrored = []

    async def save(_key, value):
        if value["counter"] == 1:
            first_mirror_started.set()
            await release_first_mirror.wait()
        mirrored.append(value)
        return True

    database.file_backend = SimpleNamespace(set=save)

    def increment(current):
        return {"counter": current["counter"] + 1}

    with patch.object(atomic, "db", database):
        first = asyncio.create_task(atomic.atomic_update_with_retry(KEY, increment))
        second = None
        try:
            await asyncio.wait_for(first_mirror_started.wait(), timeout=2)
            second = asyncio.create_task(
                atomic.atomic_update_with_retry(KEY, increment)
            )
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(second), timeout=0.15)
            assert json.loads(await redis_client.get(KEY)) == {"counter": 1}
        finally:
            release_first_mirror.set()
            tasks = [first] if second is None else [first, second]
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=2)

    assert mirrored == [{"counter": 1}, {"counter": 2}]
    assert json.loads(await redis_client.get(KEY)) == mirrored[-1]


@pytest.mark.parametrize("backup", [False, True], ids=["periodic", "pre-power"])
async def test_database_mirror_cannot_overtake_runtime_webauthn_write(
    redis_client, monkeypatch, tmp_path, backup
):
    from time import monotonic

    await redis_client.set(KEY, json.dumps({"counter": 1}))
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    database = object.__new__(UnifiedDatabase)
    database.redis_backend = _fake_db(redis_client).redis_backend
    copy_started = asyncio.Event()
    release_copy = asyncio.Event()
    file_value = None

    async def read_primary(key):
        raw = await redis_client.get(key)
        return json.loads(raw) if raw is not None else None

    async def read_file(_key):
        return file_value, -1

    async def save_file(_key, value):
        nonlocal file_value
        if value["counter"] == 1:
            copy_started.set()
            await release_copy.wait()
        file_value = value
        return True

    async def list_redis(_pattern):
        return [KEY]

    async def read_meta(_keys):
        return {KEY: ("string", -1)}

    database.redis_backend.get = read_primary
    database.redis_backend.keys = list_redis
    database._redis_key_meta = read_meta
    database.file_backend = SimpleNamespace(set=save_file)
    if backup:
        mirror = database._mirror_backup_records()
    else:
        mirror = database._sync_redis_key_to_file(
            KEY, (await read_meta([KEY]), monotonic()), read_file, {"keys_synced": 0}
        )

    with patch.object(atomic, "db", database):
        copy_task = asyncio.create_task(mirror)
        update_task = None
        try:
            await asyncio.wait_for(copy_started.wait(), timeout=2)
            update_task = asyncio.create_task(
                atomic.atomic_update_with_retry(
                    KEY, lambda value: {"counter": value["counter"] + 1}
                )
            )
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(asyncio.shield(update_task), timeout=0.15)
        finally:
            release_copy.set()
            tasks = [copy_task] if update_task is None else [copy_task, update_task]
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=2)

    assert file_value == await read_primary(KEY) == {"counter": 2}


@pytest.mark.parametrize("file_result", ["confirmed", "rejected", "stale"])
async def test_recovery_success_requires_consumption_in_both_stores(
    redis_client, monkeypatch, tmp_path, file_result
):
    from api.auth.webauthn.manager import WebAuthnManager

    username = "recovery-test-" + uuid4().hex
    key = f"webauthn_recovery:{username}"
    file_value = {
        "user_id": username,
        "generated_at": "test-batch",
        "codes": [{"code_hash": "test-hash", "used": False}],
    }
    await redis_client.set(key, json.dumps(file_value))
    database = object.__new__(UnifiedDatabase)
    database.redis_backend = _fake_db(redis_client).redis_backend

    async def read_primary(key):
        raw = await redis_client.get(key)
        return json.loads(raw) if raw is not None else None

    async def read_file(_key):
        return file_value

    async def replace_file(_key, expected, updated):
        nonlocal file_value
        assert expected == file_value
        if file_result == "confirmed":
            file_value = updated
        return file_result != "rejected"

    database.redis_backend.get = read_primary
    database.get = read_primary
    database._durable_backends_ready = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database.file_backend = SimpleNamespace(
        get=read_file, replace_matching_confirmed=replace_file
    )
    manager = WebAuthnManager()
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr("api.auth.webauthn.manager.db", database)
    monkeypatch.setattr(manager, "_check_rate_limit", AsyncMock())
    monkeypatch.setattr(
        "api.auth.webauthn.manager.verify_password_async", AsyncMock(return_value=True)
    )
    audit = AsyncMock()
    monkeypatch.setattr("api.auth.webauthn.manager.audit_logger", audit)

    try:
        confirmed = file_result == "confirmed"
        assert await manager.verify_recovery_code(username, "TEST-CODE") is confirmed
        assert (await read_primary(key))["codes"][0]["used"] is True
        assert file_value["codes"][0]["used"] is confirmed
        if confirmed:
            assert audit.log_security_event.await_args.kwargs["event_type"] == (
                "webauthn_recovery_code_used"
            )
        else:
            audit.log_security_event.assert_not_awaited()
    finally:
        await redis_client.delete(key)
