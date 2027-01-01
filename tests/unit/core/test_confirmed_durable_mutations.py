import asyncio
import os
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.core.database import RedisBackend, UnifiedDatabase
from api.core.exceptions import StorageError
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend

KEY = "device_isolation_fp:confirmed"
VALUE = {"mac": "aa:bb:cc:dd:ee:01", "revision": "test"}


@pytest.fixture
def database():
    store = object.__new__(UnifiedDatabase)
    store._get_operation_lock = lambda: None
    store._should_attempt_redis = AsyncMock(return_value=True)
    store._record_redis_success = AsyncMock()
    store._record_redis_failure = AsyncMock()
    store._ephemeral_cache = SimpleNamespace(delete=lambda key: True)
    store.redis_backend = fingerprint_db()
    store.file_backend = fingerprint_db()
    store.redis_backend.delete_confirmed = store.redis_backend.delete
    store.file_backend.delete_confirmed = store.file_backend.delete
    return store


@pytest.fixture
def confirmed_reads(database, monkeypatch, tmp_path):
    from api.core import config
    from api.core.database import _EphemeralCache

    monkeypatch.setattr(config, "IS_WINDOWS", False)
    monkeypatch.setattr(config, "IS_DEVELOPMENT", False)
    database.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    database._ephemeral_cache = _EphemeralCache()
    return database


async def test_confirmed_reads_include_keys_and_values_from_all_local_stores(
    confirmed_reads,
):
    database = confirmed_reads
    redis_key, file_key, cache_key = ("session:redis", "session:file", "session:cache")
    database.scan_primary = AsyncMock(side_effect=[(7, [redis_key]), (0, [])])
    database.mget_primary = AsyncMock(return_value=[VALUE, None, None])
    assert await database.file_backend.set(file_key, {"revision": "file"})
    database._ephemeral_cache.set(cache_key, {"revision": "cache"})

    pages = [page async for page in database.iter_confirmed_key_batches("session:*", 2)]

    assert {key for page in pages for key in page} == {redis_key, file_key, cache_key}
    assert await database.mget_confirmed_records([redis_key, file_key, cache_key]) == [
        VALUE,
        {"revision": "file"},
        {"revision": "cache"},
    ]


async def test_confirmed_set_read_includes_backup_members_and_surfaces_redis_errors(
    confirmed_reads,
):
    database = confirmed_reads
    key = "browser:session_certs:test"
    database.redis_backend.smembers = AsyncMock(return_value={"primary"})
    assert await database.file_backend.set(key, ["backup"])
    assert await database.smembers_confirmed(key) == {"primary", "backup"}
    database.redis_backend.smembers.assert_awaited_once_with(key, strict=True)

    database.redis_backend.smembers.side_effect = OSError("offline")
    with pytest.raises(StorageError, match="Redis set read unavailable"):
        await database.smembers_confirmed(key)


async def test_strict_redis_set_read_does_not_delete_wrong_type():
    backend = RedisBackend()
    backend.client = SimpleNamespace(
        smembers=AsyncMock(side_effect=RuntimeError("WRONGTYPE")),
        delete=AsyncMock(),
    )
    with pytest.raises(RuntimeError, match="WRONGTYPE"):
        await backend.smembers("browser:session_certs:test", strict=True)
    backend.client.delete.assert_not_awaited()


async def test_confirmed_key_scan_surfaces_failure_after_first_page(
    confirmed_reads, monkeypatch
):
    database = confirmed_reads
    database.scan_primary = AsyncMock(side_effect=[(7, [KEY]), StorageError("offline")])
    local_scan = AsyncMock()
    monkeypatch.setattr(database.file_backend, "keys", local_scan)
    pages = database.iter_confirmed_key_batches("*", 2)

    assert await anext(pages) == [KEY]
    with pytest.raises(StorageError, match="offline"):
        await anext(pages)
    local_scan.assert_not_awaited()


@pytest.mark.parametrize("failure", [None, "redis", "file"])
async def test_confirmed_inventory_reads_both_sources_and_preserves_errors(
    confirmed_reads, monkeypatch, failure
):
    database = confirmed_reads
    pattern = "session:*"
    redis_started = asyncio.Event()
    file_started = asyncio.Event()

    async def scan(cursor, match, count):
        assert cursor == 0 and match == pattern and count == 2
        redis_started.set()
        await asyncio.wait_for(file_started.wait(), timeout=1)
        if failure == "redis":
            raise StorageError("Redis unavailable")
        return 0, ["session:shared", "session:redis", "session:shared"]

    async def files(match, *, strict):
        assert match == pattern and strict is True
        file_started.set()
        await asyncio.wait_for(redis_started.wait(), timeout=1)
        if failure == "file":
            raise OSError("Encrypted store unavailable")
        return ["session:shared", "session:file"]

    monkeypatch.setattr(database, "scan_primary", scan)
    monkeypatch.setattr(database.file_backend, "keys", files)
    database._ephemeral_cache.set("session:shared", {"seen": True})
    database._ephemeral_cache.set("session:cache", {"seen": True})

    if failure == "redis":
        with pytest.raises(StorageError, match="Redis unavailable"):
            await database.read_confirmed_keys(pattern, 2)
    elif failure == "file":
        with pytest.raises(OSError, match="Encrypted store unavailable"):
            await database.read_confirmed_keys(pattern, 2)
    else:
        assert await database.read_confirmed_keys(pattern, 2) == [
            "session:shared",
            "session:redis",
            "session:file",
            "session:cache",
        ]


async def test_write_confirms_each_independent_copy(database):
    assert await database.set_durable(KEY, VALUE) is True
    assert database.redis_backend.store[KEY] == VALUE
    assert database.file_backend.store[KEY] == VALUE


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("result", [False, None, True])
async def test_rejected_or_unreadable_copy_cannot_confirm_write(
    database, backend, result
):
    getattr(database, backend).set = AsyncMock(return_value=result)
    assert await database.set_durable(KEY, VALUE) is False


async def test_unavailable_redis_does_not_publish_a_file_only_success(database):
    database._should_attempt_redis.return_value = False
    assert await database.set_durable(KEY, VALUE) is False
    database.file_backend.set.assert_not_awaited()
    assert await database.delete_durable(KEY) is False
    database.file_backend.delete_confirmed.assert_not_awaited()


async def test_missing_file_backend_denies_mutation(database):
    database.file_backend = None
    assert await database.set_durable(KEY, VALUE) is False
    assert await database.delete_durable(KEY) is False
    database.redis_backend.set.assert_not_awaited()


async def test_partial_write_retries_both_copies(database):
    write = database.file_backend.set
    database.file_backend.set = AsyncMock(return_value=False)
    assert await database.set_durable(KEY, VALUE) is False
    assert KEY in database.redis_backend.store
    database.file_backend.set = write
    assert await database.set_durable(KEY, VALUE) is True


async def test_partial_delete_retries_already_absent_primary(database):
    assert await database.set_durable(KEY, VALUE)
    delete = database.file_backend.delete_confirmed
    database.file_backend.delete_confirmed = AsyncMock(return_value=False)
    assert await database.delete_durable(KEY) is False
    assert KEY not in database.redis_backend.store
    assert KEY in database.file_backend.store
    database.file_backend.delete_confirmed = delete
    assert await database.delete_durable(KEY) is True
    assert KEY not in database.file_backend.store
    assert await database.delete_durable(KEY) is True


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_delete_exception_is_unconfirmed(database, backend):
    getattr(database, backend).delete_confirmed = AsyncMock(
        side_effect=OSError("offline")
    )
    assert await database.delete_durable(KEY) is False


async def test_ephemeral_keys_and_null_values_are_rejected(database):
    with pytest.raises(ValueError, match="ephemeral"):
        await database.set_durable("cert_installation_challenge:probe", VALUE)
    with pytest.raises(ValueError, match="absent"):
        await database.set_durable(KEY, None)


async def test_redis_absence_requires_successful_command():
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        delete=AsyncMock(return_value=0), exists=AsyncMock(return_value=0)
    )
    assert await backend.delete_confirmed(KEY) is True
    backend.client.delete.side_effect = OSError("offline")
    assert await backend.delete_confirmed(KEY) is False


async def test_redis_concurrent_reappearance_is_unconfirmed():
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        delete=AsyncMock(return_value=1), exists=AsyncMock(return_value=1)
    )
    assert await backend.delete_confirmed(KEY) is False


async def test_encrypted_delete_confirms_absence_and_preserves_corruption(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.delete_confirmed(KEY)
    assert await backend.set(KEY, VALUE)
    assert await backend.delete_confirmed(KEY)
    assert await backend.delete_confirmed(KEY)
    path = backend._get_file_path(KEY)
    path.write_bytes(b"corrupt encrypted data")
    assert await backend.delete_confirmed(KEY) is False
    assert path.read_bytes() == b"corrupt encrypted data"


async def test_durable_batch_preserves_encrypted_copy_after_redis_loss(
    database, tmp_path
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    database.file_backend = backend
    expired = "dhcp_lease_released:expired"
    assert await backend.set(KEY, VALUE)
    assert await backend._save_encrypted_file(
        backend._get_file_path(expired),
        {expired: VALUE, f"{expired}:expires": time.time() - 10},
    )
    keys = [KEY, expired, "dhcp_lease_released:missing"]
    database.mget_primary = AsyncMock(return_value=[None, None, None])

    assert await database.mget_durable_copies(keys) == (
        [None, None, None],
        [VALUE, None, None],
    )
    database.mget_primary.assert_awaited_once_with(keys)


async def test_confirmed_values_reject_unreadable_record(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    path.write_bytes(b"corrupt encrypted data")

    with pytest.raises(StorageError):
        await backend.read_confirmed_values([KEY])
    assert path.read_bytes() == b"corrupt encrypted data"


async def test_encrypted_delete_preserves_unrecognized_legacy_payload(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    assert await backend._save_encrypted_file(path, {"unrecognized": "payload"})
    assert await backend.delete_confirmed(KEY) is False
    assert path.exists()


@pytest.mark.parametrize("result", [False, None, "0"])
async def test_redis_unknown_absence_is_not_confirmed(result):
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        delete=AsyncMock(return_value=0), exists=AsyncMock(return_value=result)
    )
    assert await backend.delete_confirmed(KEY) is False


@pytest.mark.parametrize("result", [False, None, "1"])
async def test_redis_unknown_delete_ack_is_not_confirmed(result):
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(
        delete=AsyncMock(return_value=result), exists=AsyncMock(return_value=0)
    )
    assert await backend.delete_confirmed(KEY) is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics")
async def test_encrypted_delete_does_not_treat_dangling_link_as_absent(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    path.symlink_to(tmp_path / "missing")
    assert await backend.delete_confirmed(KEY) is False
    assert path.is_symlink()


async def test_visible_primary_cannot_confirm_missing_durable_copy(database):
    await database.redis_backend.set(KEY, VALUE)
    assert await database.confirm_durable_value(KEY, VALUE) is False
    await database.file_backend.set(KEY, VALUE)
    assert await database.confirm_durable_value(KEY, VALUE) is True


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_failed_absence_probe_is_not_confirmed_as_none(database, backend):
    getattr(database, backend).absence_confirmed = AsyncMock(return_value=False)
    assert await database.confirm_durable_value(KEY, None) is False


async def test_redis_read_failure_cannot_confirm_absence():
    backend = object.__new__(RedisBackend)
    backend.client = SimpleNamespace(exists=AsyncMock(side_effect=OSError("offline")))
    assert await backend.absence_confirmed(KEY) is False


async def test_file_absence_confirmation_preserves_existing_bad_data(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.absence_confirmed(KEY) is True
    path = backend._get_file_path(KEY)
    path.write_bytes(b"corrupt")
    assert await backend.absence_confirmed(KEY) is False
    assert path.read_bytes() == b"corrupt"


async def test_file_absence_includes_an_expired_record_still_on_disk(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    now = datetime.now(UTC).timestamp()
    for record, absent in (
        ({KEY: VALUE, f"{KEY}:expires": now - 5}, True),
        ({KEY: VALUE, f"{KEY}:expires": now + 600}, False),
        ({KEY: VALUE}, False),
        ({KEY: VALUE, f"{KEY}:expires": "yesterday"}, False),
        ({KEY: VALUE, f"{KEY}:expires": -1}, False),
        ({"other": VALUE, "other:expires": now - 5}, False),
    ):
        path.write_bytes(backend.seal(record))
        assert await backend.absence_confirmed(KEY) is absent, record
        assert path.exists()


async def test_expired_binding_is_confirmed_absent_in_both_stores(confirmed_reads):
    database = confirmed_reads
    backend = database.file_backend
    database.redis_backend.absence_confirmed = AsyncMock(return_value=True)
    expired = {KEY: VALUE, f"{KEY}:expires": time.time() - 5}
    backend._get_file_path(KEY).write_bytes(backend.seal(expired))
    assert await database.confirm_durable_value(KEY, None) is True
    database.redis_backend.absence_confirmed = AsyncMock(return_value=False)
    assert await database.confirm_durable_value(KEY, None) is False


async def test_known_partial_transition_confirms_each_store_candidate(database):
    before, after = {"phase": "old"}, {"phase": "new"}
    await database.redis_backend.set(KEY, before)
    await database.file_backend.set(KEY, after)
    assert await database.confirm_durable_candidates(KEY, [before, after]) is True
    await database.file_backend.set(KEY, {"phase": "foreign"})
    assert await database.confirm_durable_candidates(KEY, [before, after]) is False


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_candidate_absence_is_not_inferred_from_none_on_error(database, backend):
    await database.set_durable(KEY, VALUE)
    store = getattr(database, backend)
    store.get = AsyncMock(return_value=None)
    store.absence_confirmed = AsyncMock(return_value=False)
    assert await database.confirm_durable_candidates(KEY, [VALUE, None]) is False


async def test_candidate_confirmation_accepts_a_confirmed_absent_copy(database):
    await database.redis_backend.set(KEY, VALUE)
    assert await database.confirm_durable_candidates(KEY, [VALUE, None]) is True


async def test_confirmed_write_preserves_the_same_ttl_in_both_backends(database):
    before = time.time()
    assert await database.set_durable(KEY, VALUE, expire=120) is True
    after = time.time()
    assert database.redis_backend.set.await_args.kwargs == {"expire": 120}
    options = database.file_backend.set.await_args.kwargs
    assert set(options) == {"expire_at"}
    assert before + 120 <= options["expire_at"] <= after + 120


@pytest.mark.parametrize("ttl", [0, -1, True, 1.5])
async def test_confirmed_write_rejects_invalid_ttl_before_any_write(database, ttl):
    with pytest.raises(ValueError):
        await database.set_durable(KEY, VALUE, expire=ttl)
    database.redis_backend.set.assert_not_awaited()


async def test_durable_ttl_works_with_the_real_encrypted_file_backend(
    database, tmp_path
):
    database.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await database.set_durable(KEY, VALUE, expire=120) is True
    assert await database.file_backend.get(KEY) == VALUE
    payload = await database.file_backend._load_encrypted_file(
        database.file_backend._get_file_path(KEY)
    )
    deadline = payload[f"{KEY}:expires"]
    assert time.time() < deadline <= time.time() + 120


@pytest.mark.parametrize("partial_delete", [False, True])
async def test_device_revocation_never_confirms_a_remaining_session_copy(
    database, monkeypatch, partial_delete
):
    from api.devices import manager as device_module

    mac = "aa:bb:cc:dd:ee:01"
    key = f"device_session:{mac}"
    row = {
        "username": "owner",
        "zone": "trusted",
        "ip_address": "192.168.1.5",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }
    assert await database.set_durable(key, row)
    if partial_delete:

        async def delete_matching(record_key, expected):
            if await database.redis_backend.get(record_key) != expected:
                return False
            return await database.redis_backend.delete(record_key)

        database.redis_backend.delete_matching_confirmed = AsyncMock(
            side_effect=delete_matching
        )
        database.file_backend.delete_matching_confirmed = AsyncMock(return_value=False)
    else:
        await database.redis_backend.delete(key)
    monkeypatch.setattr(database, "get", database.redis_backend.get)
    monkeypatch.setattr(device_module, "db", database)
    manager = device_module.DeviceManager()
    firewall = AsyncMock(return_value=True)
    dhcp = AsyncMock()
    monkeypatch.setattr(manager, "_apply_firewall_rules", firewall)
    monkeypatch.setattr(manager, "_update_dhcp_config", dhcp)
    ok, _reason = await manager.revoke_device_access(mac)
    assert ok is False
    assert key not in database.redis_backend.store
    assert database.file_backend.store[key] == row
    dhcp.assert_not_awaited()
    if partial_delete:
        firewall.assert_awaited_once()
        assert (await manager.revoke_device_access(mac))[0] is False
        firewall.assert_awaited_once()
    else:
        firewall.assert_not_awaited()


@pytest.mark.parametrize(
    "redis_keys,file_keys,expected,result",
    [
        ([], [], [], True),
        (["dns:r:one"], ["dns:r:one"], ["dns:r:one"], True),
        ([], ["dns:r:one"], [], False),
        (["dns:r:one"], [], ["dns:r:one"], False),
        (["dns:r:other"], ["dns:r:other"], ["dns:r:one"], False),
    ],
)
async def test_durable_keyset_checks_independent_enumerations(
    database, redis_keys, file_keys, expected, result
):
    database.redis_backend.scan = AsyncMock(return_value=(0, redis_keys))
    database.file_backend.keys = AsyncMock(return_value=file_keys)
    assert await database.confirm_durable_keyset("dns:r:*", expected) is result
    database.redis_backend.scan.assert_awaited_once_with(0, "dns:r:*", 100)
    database.file_backend.keys.assert_awaited_once_with("dns:r:*", strict=True)


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_durable_keyset_refuses_enumeration_errors(database, backend):
    database.redis_backend.scan = AsyncMock(return_value=(0, []))
    database.file_backend.keys = AsyncMock(return_value=[])
    method = "scan" if backend == "redis_backend" else "keys"
    setattr(
        getattr(database, backend), method, AsyncMock(side_effect=OSError("offline"))
    )
    assert await database.confirm_durable_keyset("dns:r:*", []) is False


async def test_durable_keyset_excludes_only_explicit_index_prefixes(database):
    keys = ["dns:r:one", "dns:r:index:one"]
    database.redis_backend.scan = AsyncMock(side_effect=[(7, keys), (0, keys)])
    database.file_backend.keys = AsyncMock(return_value=keys)
    assert (
        await database.confirm_durable_keyset(
            "dns:r:*", ["dns:r:one"], exclude_prefixes=("dns:r:index:",)
        )
        is True
    )
    assert database.redis_backend.scan.await_count == 2


async def test_durable_keyset_stops_repeated_cursor(database):
    database.redis_backend.scan = AsyncMock(return_value=(7, []))
    assert await database.confirm_durable_keyset("dns:r:*", []) is False
    assert database.redis_backend.scan.await_count == 2


async def test_durable_keyset_requires_both_backends(database):
    database._should_attempt_redis.return_value = False
    database.redis_backend.scan = AsyncMock()
    assert await database.confirm_durable_keyset("dns:r:*", []) is False
    database.redis_backend.scan.assert_not_awaited()


@pytest.mark.parametrize("file_only", [False, True])
async def test_durable_keyset_with_real_file_storage(database, tmp_path, file_only):
    database.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "dns:local_record:confirmed"
    assert await database.file_backend.set(key, {"domain": "nas.lan"}) is True
    database.redis_backend.scan = AsyncMock(
        return_value=(0, [] if file_only else [key])
    )
    assert await database.confirm_durable_keyset("dns:local_record:*", [key]) is (
        not file_only
    )


async def test_durable_keyset_rejects_corrupt_encrypted_file(database, tmp_path):
    database.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "dns:local_record:confirmed"
    assert await database.file_backend.set(key, {"domain": "nas.lan"}) is True
    path = database.file_backend._get_file_path(key)
    path.write_bytes(b"corrupt encrypted data")
    database.redis_backend.scan = AsyncMock(return_value=(0, []))
    assert await database.confirm_durable_keyset("dns:local_record:*", []) is False
    assert path.read_bytes() == b"corrupt encrypted data"


@pytest.mark.parametrize("failure", [None, "write", "readback"])
async def test_custom_registry_requires_matching_encrypted_copy(
    database, tmp_path, monkeypatch, failure
):
    from api.admin.routes import certificates as routes

    database.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    monkeypatch.setattr(routes, "db", database)
    if failure == "write":
        monkeypatch.setattr(database.file_backend, "set", AsyncMock(return_value=False))
    elif failure == "readback":
        monkeypatch.setattr(database.file_backend, "get", AsyncMock(return_value=None))

    async def store():
        await routes._store_custom_cert_record(
            serial_number=42,
            cert_pem="public classical leaf",
            pq_cert_pem="public PQ leaf",
            signature_algorithm="dual",
            common_name="app.example.com",
            cert_type="server_custom",
            issued_by="admin",
            expiry_iso="2027-01-01T00:00:00+00:00",
        )

    if failure is not None:
        with pytest.raises(RuntimeError, match="not confirmed"):
            await store()
        assert "cert:custom:42" in database.redis_backend.store
        return

    await store()
    key = routes._custom_cert_key(42)
    record = await database.redis_backend.get(key)
    assert await database.file_backend.get(key) == record
    assert isinstance(record, dict)
    assert record["pq_cert_pem"] == "public PQ leaf"
    assert record["signature_algorithm"] == "dual"
    payload = await database.file_backend._load_encrypted_file(
        database.file_backend._get_file_path(key)
    )
    assert payload[f"{key}:expires"] > time.time()
    assert database.redis_backend.set.await_args.kwargs == {
        "expire": routes._CUSTOM_CERT_REGISTRY_TTL_SECONDS
    }


@pytest.mark.parametrize("value", [VALUE, {"revision": "foreign"}, None])
async def test_encrypted_conditional_delete_preserves_foreign_owner(tmp_path, value):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    if value is not None:
        assert await backend.set(KEY, value)
    assert await backend.delete_matching_confirmed(KEY, VALUE) is (
        value != {"revision": "foreign"}
    )
    assert await backend.get(KEY) == (
        value if value == {"revision": "foreign"} else None
    )


async def test_encrypted_conditional_delete_preserves_unreadable_record(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    path.write_bytes(b"corrupt conditional record")
    assert await backend.delete_matching_confirmed(KEY, VALUE) is False
    assert path.read_bytes() == b"corrupt conditional record"


async def test_encrypted_conditional_delete_releases_lock_before_new_owner(
    tmp_path, monkeypatch
):
    import asyncio

    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, VALUE)
    entered, release = asyncio.Event(), asyncio.Event()
    unlink = backend._unlink_guarded

    async def pause_unlink(path):
        entered.set()
        await release.wait()
        return await unlink(path)

    monkeypatch.setattr(backend, "_unlink_guarded", pause_unlink)
    deleting = asyncio.create_task(backend.delete_matching_confirmed(KEY, VALUE))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        foreign = {"revision": "new-owner"}
        writing = asyncio.create_task(backend.set(KEY, foreign))
        try:
            await asyncio.sleep(0)
            assert not writing.done()
            release.set()
            assert await deleting is True
            assert await writing is True
            assert await backend.get(KEY) == foreign
        finally:
            release.set()
            await writing
    finally:
        release.set()
        await deleting


@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_conditional_durable_delete_requires_both_exact_acknowledgements(
    database, backend_name, ack
):
    for name in ("redis_backend", "file_backend"):
        getattr(database, name).delete_matching_confirmed = AsyncMock(return_value=True)
    getattr(database, backend_name).delete_matching_confirmed.return_value = ack
    assert await database.delete_matching_durable(KEY, VALUE) is False
    if backend_name == "redis_backend":
        database.file_backend.delete_matching_confirmed.assert_not_awaited()
        database._record_redis_failure.assert_not_awaited()


async def test_conditional_durable_delete_passes_expected_value_to_each_store(database):
    for name in ("redis_backend", "file_backend"):
        getattr(database, name).delete_matching_confirmed = AsyncMock(return_value=True)
    assert await database.delete_matching_durable(KEY, VALUE) is True
    for name in ("redis_backend", "file_backend"):
        getattr(database, name).delete_matching_confirmed.assert_awaited_once_with(
            KEY, VALUE
        )


@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
async def test_conditional_durable_delete_backend_error_is_not_success(
    database, backend_name
):
    for name in ("redis_backend", "file_backend"):
        getattr(database, name).delete_matching_confirmed = AsyncMock(return_value=True)
    getattr(database, backend_name).delete_matching_confirmed.side_effect = OSError(
        "offline"
    )
    assert await database.delete_matching_durable(KEY, VALUE) is False


async def test_conditional_durable_delete_requires_available_stores(database):
    database.redis_backend.delete_matching_confirmed = AsyncMock(return_value=True)
    database._should_attempt_redis.return_value = False
    assert await database.delete_matching_durable(KEY, VALUE) is False
    database.redis_backend.delete_matching_confirmed.assert_not_awaited()


@pytest.mark.parametrize("kind", ["redis", "file", "unified"])
async def test_conditional_delete_rejects_null_expectation(tmp_path, database, kind):
    backend = {
        "redis": object.__new__(RedisBackend),
        "file": EncryptedFileBackend(data_dir=tmp_path),
        "unified": database,
    }[kind]
    method = (
        backend.delete_matching_durable
        if kind == "unified"
        else backend.delete_matching_confirmed
    )
    with pytest.raises(ValueError, match="None"):
        await method(KEY, None)


@pytest.mark.parametrize("current", [VALUE, {"revision": "foreign"}, None])
@pytest.mark.parametrize("changed", [False, True])
async def test_redis_conditional_delete_watches_decoded_owner(current, changed):
    from unittest.mock import MagicMock

    import redis.exceptions

    backend = object.__new__(RedisBackend)
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=False)
    pipe.watch = AsyncMock()
    pipe.get = AsyncMock(return_value=b"ciphertext" if current is not None else None)
    pipe.execute = AsyncMock(return_value=[1])
    if changed:
        pipe.execute.side_effect = redis.exceptions.WatchError("changed after read")
    backend.client = SimpleNamespace(pipeline=MagicMock(return_value=pipe))
    backend.get = AsyncMock(return_value=current)
    assert await backend.delete_matching_confirmed(KEY, VALUE) is (
        current is None or (current == VALUE and not changed)
    )
    pipe.watch.assert_awaited_once_with(KEY)
    if current == VALUE:
        pipe.multi.assert_called_once()
        pipe.delete.assert_called_once_with(KEY)
    else:
        pipe.execute.assert_not_awaited()
        pipe.delete.assert_not_called()


@pytest.mark.parametrize("ack", [[None], [True], [0], [2], [], None])
async def test_redis_conditional_delete_rejects_ambiguous_transaction_ack(ack):
    from unittest.mock import MagicMock

    backend = object.__new__(RedisBackend)
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=False)
    pipe.watch = AsyncMock()
    pipe.get = AsyncMock(return_value=b"ciphertext")
    pipe.execute = AsyncMock(return_value=ack)
    backend.client = SimpleNamespace(pipeline=MagicMock(return_value=pipe))
    backend.get = AsyncMock(return_value=VALUE)
    assert await backend.delete_matching_confirmed(KEY, VALUE) is False


@pytest.mark.parametrize("encrypted", [False, True])
async def test_redis_conditional_delete_uses_native_value_decoding(
    monkeypatch, encrypted
):
    from unittest.mock import MagicMock

    from api.core import database as module

    backend = object.__new__(RedisBackend)
    backend._connect = AsyncMock()
    backend._is_sensitive_key = lambda key: True
    backend._decrypt_value = AsyncMock(return_value=VALUE)
    raw = (
        b"encrypted-record"
        if encrypted
        else b'{"mac":"aa:bb:cc:dd:ee:01","revision":"test"}'
    )
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=False)
    pipe.watch = AsyncMock()
    pipe.get = AsyncMock(return_value=raw)
    pipe.execute = AsyncMock(return_value=[1])
    backend.client = SimpleNamespace(
        pipeline=MagicMock(return_value=pipe), get=AsyncMock(return_value=raw)
    )
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=encrypted)),
    )
    assert await backend.delete_matching_confirmed(KEY, VALUE) is True
    backend.client.get.assert_awaited_once_with(KEY)
    if encrypted:
        backend._decrypt_value.assert_awaited_once_with(KEY, raw)
    else:
        backend._decrypt_value.assert_not_awaited()


async def test_conditional_durable_partial_cleanup_preserves_file_new_owner(
    database, tmp_path
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    database.file_backend = backend
    assert await backend.set(KEY, VALUE)
    database.redis_backend.store[KEY] = VALUE

    async def delete_expected(key, expected):
        current = database.redis_backend.store.get(key)
        if current is not None and current != expected:
            return False
        database.redis_backend.store.pop(key, None)
        return True

    database.redis_backend.delete_matching_confirmed = delete_expected
    foreign = {"revision": "new-owner"}
    assert await backend.set(KEY, foreign)
    assert await database.delete_matching_durable(KEY, VALUE) is False
    assert KEY not in database.redis_backend.store
    assert await backend.get(KEY) == foreign
    assert await database.delete_matching_durable(KEY, VALUE) is False
    assert await backend.get(KEY) == foreign
    assert await backend.set(KEY, VALUE)
    assert await database.delete_matching_durable(KEY, VALUE) is True
    assert await backend.get(KEY) is None


@pytest.mark.parametrize("current", [None, VALUE, {"revision": "foreign"}])
async def test_encrypted_claim_creates_or_confirms_without_overwriting_owner(
    tmp_path, current
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    if current is not None:
        assert await backend.set(KEY, current)
    path = backend._get_file_path(KEY)
    before = path.read_bytes() if path.exists() else None
    assert await backend.claim_confirmed(KEY, VALUE) is (
        current is None or current == VALUE
    )
    assert await backend.get(KEY) == (current if current is not None else VALUE)
    if before is not None:
        assert path.read_bytes() == before


async def test_encrypted_claim_preserves_corrupt_and_unknown_files(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(KEY)
    path.write_bytes(b"unreadable-claim")
    assert await backend.claim_confirmed(KEY, VALUE) is False
    assert path.read_bytes() == b"unreadable-claim"
    assert await backend._save_encrypted_file(path, {"unknown": "payload"})
    before = path.read_bytes()
    assert await backend.claim_confirmed(KEY, VALUE) is False
    assert path.read_bytes() == before


async def test_encrypted_claim_rejects_equal_expiring_record(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, VALUE, ex=60)
    assert await backend.claim_confirmed(KEY, VALUE) is False
    assert await backend.get(KEY) == VALUE


async def test_encrypted_concurrent_claims_keep_exactly_one_owner(tmp_path):
    import asyncio

    backend = EncryptedFileBackend(data_dir=tmp_path)
    other = {"revision": "other"}
    results = await asyncio.gather(
        backend.claim_confirmed(KEY, VALUE), backend.claim_confirmed(KEY, other)
    )
    assert results in ([True, False], [False, True])
    assert await backend.get(KEY) == (VALUE if results[0] else other)


async def test_durable_claim_repairs_missing_copy_and_refuses_foreign_copy(
    database, tmp_path
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    database.file_backend = backend

    async def redis_claim(key, value):
        existing = database.redis_backend.store.get(key)
        if existing is not None:
            return existing == value
        database.redis_backend.store[key] = value
        return True

    database.redis_backend.claim_confirmed = redis_claim
    claim = backend.claim_confirmed
    backend.claim_confirmed = AsyncMock(return_value=False)
    assert await database.claim_durable(KEY, VALUE) is False
    assert database.redis_backend.store[KEY] == VALUE
    backend.claim_confirmed = claim
    assert await database.claim_durable(KEY, VALUE) is True
    foreign = {"revision": "foreign"}
    assert await backend.set(KEY, foreign)
    assert await database.claim_durable(KEY, VALUE) is False
    assert await backend.get(KEY) == foreign
    assert database.redis_backend.store[KEY] == VALUE


@pytest.mark.parametrize("name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_durable_claim_requires_exact_ack_from_each_store(database, name, ack):
    for attr in ("redis_backend", "file_backend"):
        getattr(database, attr).claim_confirmed = AsyncMock(return_value=True)
    getattr(database, name).claim_confirmed.return_value = ack
    assert await database.claim_durable(KEY, VALUE) is False
    if name == "redis_backend":
        database.file_backend.claim_confirmed.assert_not_awaited()
    database._record_redis_failure.assert_not_awaited()


async def test_durable_claim_requires_final_readback_and_available_stores(database):
    database.redis_backend.claim_confirmed = AsyncMock(return_value=True)
    database.file_backend.claim_confirmed = AsyncMock(return_value=True)
    assert await database.claim_durable(KEY, VALUE) is False
    database._should_attempt_redis.return_value = False
    database.redis_backend.claim_confirmed.reset_mock()
    assert await database.claim_durable(KEY, VALUE) is False
    database.redis_backend.claim_confirmed.assert_not_awaited()


@pytest.mark.parametrize("kind", ["redis", "file", "unified"])
@pytest.mark.parametrize("value", [None, "text", 1])
async def test_claim_rejects_unstructured_values(database, tmp_path, kind, value):
    backend = {
        "redis": object.__new__(RedisBackend),
        "file": EncryptedFileBackend(data_dir=tmp_path),
        "unified": database,
    }[kind]
    method = backend.claim_durable if kind == "unified" else backend.claim_confirmed
    with pytest.raises(ValueError, match="structured"):
        await method(KEY, value)


def _claim_redis_backend(raw=None, ttl=-1, ack=None):
    from unittest.mock import MagicMock

    backend = object.__new__(RedisBackend)
    pipe = MagicMock()
    pipe.__aenter__ = AsyncMock(return_value=pipe)
    pipe.__aexit__ = AsyncMock(return_value=False)
    pipe.watch = AsyncMock()
    pipe.get = AsyncMock(return_value=raw)
    pipe.pttl = AsyncMock(return_value=ttl)
    pipe.execute = AsyncMock(return_value=[True] if ack is None else ack)
    backend.client = SimpleNamespace(pipeline=MagicMock(return_value=pipe))
    backend.get = AsyncMock(return_value=VALUE)
    return backend, pipe


@pytest.mark.parametrize("current", [VALUE, {"revision": "foreign"}, None])
@pytest.mark.parametrize("ttl", [-1, 60000, -2, None, False])
async def test_redis_claim_only_confirms_equal_permanent_record(current, ttl):
    backend, pipe = _claim_redis_backend(raw=b"existing", ttl=ttl)
    backend.get.return_value = current
    assert await backend.claim_confirmed(KEY, VALUE) is (
        current == VALUE and type(ttl) is int and ttl == -1
    )
    pipe.set.assert_not_called()
    pipe.execute.assert_not_awaited()


@pytest.mark.parametrize("encrypted", [False, True])
@pytest.mark.parametrize("offload", [False, True])
async def test_redis_claim_uses_serialization_encryption_and_watch(
    monkeypatch, encrypted, offload
):
    from api.core import database as module

    backend, pipe = _claim_redis_backend()
    backend._is_sensitive_key = lambda key: True
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=encrypted)),
    )
    monkeypatch.setattr(
        module, "_crypto_offload_min_bytes", lambda: 1 if offload else 10**6
    )

    def encrypt(value):
        return b"test-encrypted-payload"

    monkeypatch.setattr(module.CryptoUtils, "encrypt_data", encrypt)
    assert await backend.claim_confirmed(KEY, VALUE) is True
    pipe.watch.assert_awaited_once_with(KEY)
    pipe.multi.assert_called_once()
    payload = pipe.set.call_args.args[1]
    if encrypted:
        assert payload == b"test-encrypted-payload"
    else:
        import json

        assert json.loads(payload) == VALUE
    backend.get.assert_not_awaited()


@pytest.mark.parametrize("ack", [[None], [False], [1], [], [True, True]])
async def test_redis_claim_rejects_ambiguous_exec_ack(monkeypatch, ack):
    from api.core import database as module

    backend, _ = _claim_redis_backend(ack=ack)
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=False)),
    )
    assert await backend.claim_confirmed(KEY, VALUE) is False


async def test_redis_claim_watch_conflict_and_encryption_failure_do_not_confirm(
    monkeypatch,
):
    import redis.exceptions

    from api.core import database as module

    backend, pipe = _claim_redis_backend()
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=False)),
    )
    pipe.execute.side_effect = redis.exceptions.WatchError("new-owner")
    assert await backend.claim_confirmed(KEY, VALUE) is False
    pipe.execute.reset_mock(side_effect=True)
    backend._is_sensitive_key = lambda key: True
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=True)),
    )

    def failed_encrypt(value):
        raise ValueError("encryption failed")

    monkeypatch.setattr(module.CryptoUtils, "encrypt_data", failed_encrypt)
    assert await backend.claim_confirmed(KEY, VALUE) is False
    pipe.execute.assert_not_awaited()


async def test_encrypted_claim_does_not_replace_a_file_published_by_another_instance(
    tmp_path, monkeypatch
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    other = EncryptedFileBackend(data_dir=tmp_path)
    foreign = {"revision": "foreign-race"}
    publish = backend._publish_claim_sync

    def competing_publish(path, key, value):
        path.write_bytes(other._encrypt_data_sync({key: foreign}).encode())
        return publish(path, key, value)

    monkeypatch.setattr(backend, "_publish_claim_sync", competing_publish)
    assert await backend.claim_confirmed(KEY, VALUE) is False
    assert await other.get(KEY) == foreign
    assert not list(backend.spool_dir.glob("*.tmp"))


async def test_encrypted_claims_across_instances_publish_exactly_one_complete_owner(
    tmp_path,
):
    import asyncio

    first = EncryptedFileBackend(data_dir=tmp_path)
    second = EncryptedFileBackend(data_dir=tmp_path)
    foreign = {"revision": "foreign-instance"}
    results = await asyncio.gather(
        first.claim_confirmed(KEY, VALUE), second.claim_confirmed(KEY, foreign)
    )
    assert results in ([True, False], [False, True])
    assert await first.get(KEY) == (VALUE if results[0] else foreign)


async def test_allocator_repairs_missing_copy_and_preserves_foreign_file_owner(
    database, tmp_path, monkeypatch
):
    from api.certificates.network import ip_binding as module
    from api.network import zones

    file_store = EncryptedFileBackend(data_dir=tmp_path)
    database.file_backend = file_store
    cert_key = "admin_static_ip:S1"
    alias_key = "static_ip_cert:192.168.1.2"

    async def read(key, *args, **kwargs):
        if key in database.redis_backend.store:
            return database.redis_backend.store[key]
        return await file_store.get(key)

    async def redis_claim(key, value):
        existing = database.redis_backend.store.get(key)
        if existing is not None:
            return existing == value
        database.redis_backend.store[key] = dict(value)
        return True

    async def ordinary_write(key, value, expire=None, **kwargs):
        database.redis_backend.store[key] = dict(value)
        return await file_store.set(key, value, expire)

    database.get = read
    database.set = ordinary_write
    database.redis_backend.claim_confirmed = redis_claim
    database.sadd = AsyncMock(return_value=1)
    database.smembers = AsyncMock(return_value={"S1"})
    monkeypatch.setattr(module, "_get_db", lambda: database)
    monkeypatch.setattr(
        zones,
        "zone_manager",
        SimpleNamespace(
            get_zone_info=AsyncMock(
                return_value=SimpleNamespace(
                    dhcp_range_start="192.168.1.2", dhcp_range_end="192.168.1.4"
                )
            )
        ),
    )
    mgr = module.CertificateIPBindingManager()
    dhcp = AsyncMock(return_value=True)
    monkeypatch.setattr(mgr, "_create_dhcp_static_reservation", dhcp)
    claim_file = file_store.claim_confirmed

    async def deny_forward(key, value):
        return False if key == cert_key else await claim_file(key, value)

    file_store.claim_confirmed = deny_forward
    options = {"preferred_ip": "192.168.1.2", "mac_address": "aa:bb:cc:dd:ee:ff"}
    assert await mgr.reserve_static_ip_for_certificate("S1", **options) is None
    dhcp.assert_not_awaited()
    saved = dict(database.redis_backend.store[cert_key])
    assert await file_store.get(cert_key) is None
    assert await file_store.get(alias_key) == {"certificate_serial": "S1"}
    file_store.claim_confirmed = claim_file
    assert await mgr.reserve_static_ip_for_certificate("S1", **options) == "192.168.1.2"
    assert await file_store.get(cert_key) == saved
    database.redis_backend.store.pop(cert_key)
    assert await mgr.reserve_static_ip_for_certificate("S1", **options) == "192.168.1.2"
    assert database.redis_backend.store[cert_key] == saved
    assert await mgr.get_reserved_static_ip("S1", strict=True) == "192.168.1.2"
    foreign = {"certificate_serial": "OTHER"}
    assert await file_store.set(alias_key, foreign)
    dhcp.reset_mock()
    assert await mgr.reserve_static_ip_for_certificate("S1", **options) is None
    assert await file_store.get(alias_key) == foreign
    dhcp.assert_not_awaited()


@pytest.mark.parametrize("mask", [0o022, 0o000, 0o777])
async def test_encrypted_claim_keeps_group_shared_permissions_under_permissive_umask(
    tmp_path, mask
):
    import stat

    backend = EncryptedFileBackend(data_dir=tmp_path)
    previous = os.umask(mask)
    try:
        assert await backend.claim_confirmed(KEY, VALUE) is True
        assert stat.S_IMODE(backend._get_file_path(KEY).stat().st_mode) == 0o660
    finally:
        os.umask(previous)


@pytest.mark.parametrize("kind", ["file", "symlink"])
async def test_encrypted_claim_does_not_truncate_or_remove_colliding_spool_entry(
    tmp_path, monkeypatch, kind
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    sentinel = tmp_path / "sentinel"
    sentinel.write_bytes(b"preserve-existing-payload")
    temporary = backend.spool_dir / "existing.tmp"
    if kind == "symlink":
        temporary.symlink_to(sentinel)
    else:
        temporary.write_bytes(b"preserve-existing-payload")
    monkeypatch.setattr(backend, "_make_spool_temp_path", lambda path: temporary)
    assert await backend.claim_confirmed(KEY, VALUE) is False
    assert sentinel.read_bytes() == b"preserve-existing-payload"
    assert temporary.read_bytes() == b"preserve-existing-payload"
    assert temporary.is_symlink() is (kind == "symlink")
    assert not backend._get_file_path(KEY).exists()


async def test_encrypted_claim_repairs_only_authenticated_equal_record_permissions(
    tmp_path,
):
    import stat

    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, VALUE)
    path = backend._get_file_path(KEY)
    ciphertext = path.read_bytes()
    path.chmod(0o666)
    assert await backend.claim_confirmed(KEY, VALUE) is True
    assert stat.S_IMODE(path.stat().st_mode) == 0o660
    assert path.read_bytes() == ciphertext
    path.chmod(0o666)
    assert await backend.claim_confirmed(KEY, {"revision": "foreign"}) is False
    assert stat.S_IMODE(path.stat().st_mode) == 0o666
    assert path.read_bytes() == ciphertext


async def test_encrypted_claim_rejects_unapplied_permission_repair(
    tmp_path, monkeypatch
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, VALUE)
    backend._get_file_path(KEY).chmod(0o644)
    monkeypatch.setattr(os, "fchmod", lambda *args: None)
    assert await backend.claim_confirmed(KEY, VALUE) is False


async def test_encrypted_claim_permission_repair_does_not_follow_replaced_path(
    tmp_path, monkeypatch
):
    import stat

    backend = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(KEY, VALUE)
    path = backend._get_file_path(KEY)
    path.chmod(0o644)
    foreign = {"revision": "replaced-owner"}
    replacement = tmp_path / "replacement.enc"
    replacement.write_bytes(backend._encrypt_data_sync({KEY: foreign}).encode())
    replacement.chmod(0o644)
    fchmod = os.fchmod

    def replace_before_fchmod(descriptor, mode):
        os.replace(replacement, path)
        fchmod(descriptor, mode)

    monkeypatch.setattr(os, "fchmod", replace_before_fchmod)
    assert await backend.claim_confirmed(KEY, VALUE) is False
    assert await backend.get(KEY) == foreign
    assert stat.S_IMODE(path.stat().st_mode) == 0o644


async def test_durable_record_read_preserves_independent_touch_snapshots(database):
    live = {**VALUE, "last_activity": "new"}
    saved = {**VALUE, "last_activity": "old"}
    database.redis_backend.store[KEY] = live
    database.file_backend.store[KEY] = saved
    pair = await database.read_durable_records(KEY)
    assert pair == (live, saved)
    assert pair is not None
    assert pair[0] is not live and pair[1] is not saved
    database.redis_backend.set.assert_not_awaited()
    database.file_backend.set.assert_not_awaited()


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("value", [None, False, [], "corrupt"])
async def test_durable_record_read_requires_two_objects(database, backend, value):
    database.redis_backend.store[KEY] = dict(VALUE)
    database.file_backend.store[KEY] = dict(VALUE)
    getattr(database, backend).get = AsyncMock(return_value=value)
    assert await database.read_durable_records(KEY) is None


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_durable_record_read_failure_is_unknown(database, backend):
    database.redis_backend.store[KEY] = dict(VALUE)
    database.file_backend.store[KEY] = dict(VALUE)
    getattr(database, backend).get = AsyncMock(side_effect=OSError("offline"))
    assert await database.read_durable_records(KEY) is None


async def test_durable_record_read_does_not_fallback_when_backend_unavailable(database):
    database._should_attempt_redis.return_value = False
    assert await database.read_durable_records(KEY) is None
    database.redis_backend.get.assert_not_awaited()
    database.file_backend.get.assert_not_awaited()
    database._should_attempt_redis.return_value = True
    database.file_backend = None
    assert await database.read_durable_records(KEY) is None


async def test_durable_record_read_rejects_ephemeral_key(database):
    with pytest.raises(ValueError, match="ephemeral"):
        await database.read_durable_records("cert_installation_challenge:probe")


@pytest.mark.parametrize("redis_online", [True, False])
async def test_confirmed_delete_attempts_file_even_if_redis_unconfirmed(
    database, redis_online
):
    await database.file_backend.set(KEY, VALUE)
    database._should_attempt_redis.return_value = redis_online
    database.redis_backend.delete_confirmed = AsyncMock(return_value=False)
    assert await database.delete_confirmed(KEY) is False
    assert KEY not in database.file_backend.store


async def test_confirmed_delete_requires_file_ack_when_store_is_configured(database):
    database.file_backend.delete_confirmed = AsyncMock(return_value=1)
    assert await database.delete_confirmed(KEY) is False
    database.redis_backend.delete_confirmed.assert_awaited_once_with(KEY)


async def test_file_first_delete_retains_redis_record_when_file_refuses(database):
    database.file_backend.delete_confirmed = AsyncMock(return_value=False)

    assert not await database.delete_confirmed(KEY, file_first=True)

    database.redis_backend.delete_confirmed.assert_not_awaited()
