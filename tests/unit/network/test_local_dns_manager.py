#!/usr/bin/env python3

import asyncio
from datetime import UTC, datetime, timezone
from ipaddress import IPv4Address
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter import local_records as lr
from api.network.dns_filter.local_records import LocalDnsManager
from api.network.dns_filter.local_records_models import LocalDnsRecord


@pytest.fixture
def fake_db():

    store: dict[str, object] = {}

    async def _set(key, value, expire=None):
        store[key] = value
        return True

    async def _get(key):
        return store.get(key)

    async def _mget(keys):
        return [store.get(k) for k in keys]

    async def _delete(key):
        return store.pop(key, None) is not None

    async def _scan(cursor=0, match=None, count=100):
        import fnmatch

        keys = [k for k in store.keys() if fnmatch.fnmatch(k, match or "*")]
        return (0, keys)

    db = MagicMock()

    async def _set_durable(key, value, expire=None):
        if await db.set(key, value, expire) is not True:
            return False
        return store.get(key) == value

    async def _delete_durable(key):
        store.pop(key, None)
        return key not in store

    async def _confirm_value(key, value):
        return store.get(key) == value

    async def _confirm_candidates(key, candidates):
        return store.get(key) in candidates

    async def _confirm_keyset(pattern, keys, *, exclude_prefixes=()):
        import fnmatch

        actual = {
            k
            for k in store
            if fnmatch.fnmatch(k, pattern) and not k.startswith(exclude_prefixes)
        }
        return actual == set(keys)

    db.confirm_durable_keyset = AsyncMock(side_effect=_confirm_keyset)
    db.set = AsyncMock(side_effect=_set)
    db.get = AsyncMock(side_effect=_get)
    db.mget = AsyncMock(side_effect=_mget)
    db.delete = AsyncMock(side_effect=_delete)
    db.scan = AsyncMock(side_effect=_scan)
    db.set_durable = AsyncMock(side_effect=_set_durable)
    db.delete_durable = AsyncMock(side_effect=_delete_durable)
    db.confirm_durable_value = AsyncMock(side_effect=_confirm_value)
    db.confirm_durable_candidates = AsyncMock(side_effect=_confirm_candidates)
    return db, store


@pytest.fixture
def manager(fake_db, monkeypatch):
    db, _store = fake_db
    from api.network.dns_filter import _storage

    patched: set[int] = set()
    for namespace in (
        vars(lr),
        vars(_storage),
        lr.scan_and_load.__globals__,
        LocalDnsManager.get_record.__globals__,
        LocalDnsManager.add_record.__globals__,
    ):
        if id(namespace) not in patched:
            patched.add(id(namespace))
            monkeypatch.setitem(namespace, "db", db)
    monkeypatch.setitem(
        LocalDnsManager.add_record.__globals__, "_mutation_lock", asyncio.Lock()
    )
    return LocalDnsManager()


def _record(
    domain: str = "nas.lan",
    ip: str = "192.168.1.20",
    auto_renew: bool = True,
) -> LocalDnsRecord:
    return LocalDnsRecord(
        domain=domain,
        ip=IPv4Address(ip),
        created_by="admin",
        auto_renew=auto_renew,
    )


@pytest.mark.asyncio
async def test_add_and_get_record_round_trip(manager, fake_db):
    record = _record()
    await manager.add_record(record)

    fetched_by_id = await manager.get_record(record.record_id)
    assert fetched_by_id is not None
    assert fetched_by_id.domain == "nas.lan"

    fetched_by_domain = await manager.get_by_domain("nas.lan")
    assert fetched_by_domain is not None
    assert fetched_by_domain.record_id == record.record_id

    fetched_by_ip = await manager.get_by_ip(IPv4Address("192.168.1.20"))
    assert fetched_by_ip is not None
    assert fetched_by_ip.record_id == record.record_id


@pytest.mark.asyncio
async def test_add_record_rejects_duplicate_domain(manager):
    await manager.add_record(_record(domain="nas.lan", ip="192.168.1.20"))
    with pytest.raises(ValueError, match="already in use"):
        await manager.add_record(_record(domain="nas.lan", ip="192.168.1.21"))


@pytest.mark.asyncio
async def test_add_record_rejects_duplicate_ip(manager):
    await manager.add_record(_record(domain="nas.lan", ip="192.168.1.20"))
    with pytest.raises(ValueError, match="already used by another"):
        await manager.add_record(_record(domain="other.lan", ip="192.168.1.20"))


@pytest.mark.asyncio
async def test_delete_record_drops_indices(manager, fake_db):
    record = _record()
    await manager.add_record(record)
    _, store = fake_db
    assert any("by_domain" in k for k in store)

    removed = await manager.delete_record(record.record_id)
    assert removed is True
    assert not any("by_domain" in k for k in store)
    assert not any("by_ip" in k for k in store)
    assert await manager.get_record(record.record_id) is None


@pytest.mark.asyncio
async def test_get_by_serial_returns_matching_record(manager):
    r1 = _record(domain="nas.lan", ip="192.168.1.20")
    r1.cert_serial = 4242
    r1.cert_expiry = datetime(2030, 1, 1, tzinfo=UTC)
    await manager.add_record(_record(domain="nas.lan", ip="192.168.1.20"))
    persisted = await manager.get_by_domain("nas.lan")
    assert persisted is not None
    persisted.cert_serial = 4242
    persisted.cert_expiry = datetime(2030, 1, 1, tzinfo=UTC)
    await manager.update_record(persisted)

    found = await manager.get_by_serial(4242)
    assert found is not None
    assert found.domain == "nas.lan"


@pytest.mark.asyncio
async def test_update_record_refuses_to_change_immutable_fields(manager):
    record = _record(domain="nas.lan", ip="192.168.1.20")
    await manager.add_record(record)
    persisted = await manager.get_record(record.record_id)
    assert persisted is not None
    persisted.ip = IPv4Address("10.0.0.5")
    with pytest.raises(ValueError, match="immutable"):
        await manager.update_record(persisted)


@pytest.mark.asyncio
async def test_zone_file_renders_local_data_lines(manager, monkeypatch):
    captured: dict[str, str] = {}

    async def fake_atomic_write(path, content, *, commit):
        assert commit is False
        captured["path"] = str(path)
        captured["content"] = content

    monkeypatch.setattr(lr, "atomic_write", fake_atomic_write)

    await manager.add_record(_record(domain="nas.lan", ip="192.168.1.20"))
    await manager.regenerate_unbound_zone_file()

    content = captured["content"]
    assert "local-zone:" in content
    assert "nas.lan." in content
    assert "192.168.1.20" in content
    assert "local-data-ptr" in content


@pytest.mark.asyncio
async def test_zone_file_skips_revoked_records(manager, monkeypatch):
    captured: dict[str, str] = {}

    async def fake_atomic_write(path, content, *, commit):
        assert commit is False
        captured["content"] = content

    monkeypatch.setattr(lr, "atomic_write", fake_atomic_write)

    await manager.add_record(_record(domain="nas.lan", ip="192.168.1.20"))
    persisted = await manager.get_by_domain("nas.lan")
    assert persisted is not None
    persisted.status = "revoked"
    await manager.update_record(persisted)

    await manager.regenerate_unbound_zone_file()
    assert "nas.lan" not in captured["content"]


@pytest.mark.asyncio
async def test_reload_triggers_unbound_helper(manager, monkeypatch):
    monkeypatch.setattr(lr, "atomic_write", AsyncMock())
    reload_mock = AsyncMock(return_value=True)
    monkeypatch.setattr(lr, "reload_unbound", reload_mock)

    ok = await manager.reload()
    assert ok is True
    reload_mock.assert_awaited_once()


@pytest.mark.asyncio
async def test_empty_zone_file_is_a_stub(manager, monkeypatch):
    captured: dict[str, str] = {}

    async def fake_atomic_write(path, content, *, commit):
        assert commit is False
        captured["content"] = content

    monkeypatch.setattr(lr, "atomic_write", fake_atomic_write)
    await manager.regenerate_unbound_zone_file()
    assert (
        "no records" in captured["content"].lower()
        or "(none configured)" in captured["content"]
    )


@pytest.mark.parametrize("which", ["domain", "ip"])
@pytest.mark.parametrize("ack", [False, None, 1, "OK"])
async def test_add_refuses_unconfirmed_index_and_removes_partial_record(
    manager, fake_db, which, ack
):
    db, store = fake_db
    original = db.set.side_effect
    failed_key = (
        lr._BY_DOMAIN_KEY.format(domain="nas.lan")
        if which == "domain"
        else lr._BY_IP_KEY.format(ip="192.168.1.20")
    )

    async def fail_index(key, value, expire=None):
        if key == failed_key:
            return ack
        return await original(key, value, expire)

    db.set.side_effect = fail_index
    with pytest.raises(RuntimeError, match="not confirmed"):
        await manager.add_record(_record())
    assert not store


@pytest.mark.asyncio
async def test_delete_preserves_indices_owned_by_another_record(manager, fake_db):
    db, store = fake_db
    old = _record()
    await manager.add_record(old)
    new_id = "11111111-1111-4111-8111-111111111111"
    domain_key = lr._BY_DOMAIN_KEY.format(domain=old.domain)
    ip_key = lr._BY_IP_KEY.format(ip=str(old.ip))
    store[domain_key] = {"record_id": new_id}
    store[ip_key] = {"record_id": new_id}
    assert await manager.delete_record(old.record_id) is True
    assert store[domain_key] == store[ip_key] == {"record_id": new_id}
    assert await manager.get_record(old.record_id) is None


@pytest.mark.asyncio
async def test_delete_refuses_missing_durable_confirmation(manager, fake_db):
    db, store = fake_db
    rec = _record()
    await manager.add_record(rec)
    db.delete_durable = AsyncMock(return_value=False)
    with pytest.raises(RuntimeError, match="not confirmed"):
        await manager.delete_record(rec.record_id)
    assert await manager.get_record(rec.record_id) is not None


@pytest.mark.parametrize("conflict", ["domain", "ip"])
async def test_cooperating_managers_serialize_duplicate_creation(
    manager, fake_db, conflict
):
    db, store = fake_db
    first = _record()
    second = _record(
        domain="nas.lan" if conflict == "domain" else "other.lan",
        ip="192.168.1.21" if conflict == "domain" else "192.168.1.20",
    )
    started, release = asyncio.Event(), asyncio.Event()
    original = db.set_durable.side_effect
    first_key = lr._RECORD_KEY.format(record_id=first.record_id)

    async def blocked_set(key, value, expire=None):
        if key == first_key:
            started.set()
            await release.wait()
        return await original(key, value, expire)

    db.set_durable.side_effect = blocked_set
    one = asyncio.create_task(manager.add_record(first))
    two = None
    try:
        await asyncio.wait_for(started.wait(), 2)
        two = asyncio.create_task(LocalDnsManager().add_record(second))
        await asyncio.sleep(0)
        assert not two.done()
        release.set()
        await one
        with pytest.raises(ValueError):
            await two
        assert len(await manager.list_records()) == 1
        assert len(store) == 3
    finally:
        release.set()
        await asyncio.gather(
            *[t for t in (one, two) if t is not None], return_exceptions=True
        )


@pytest.mark.asyncio
async def test_failed_delete_keeps_retry_row_and_prevents_duplicate(manager, fake_db):
    db, store = fake_db
    rec = _record()
    await manager.add_record(rec)
    original = db.delete_durable.side_effect
    ip_key = lr._BY_IP_KEY.format(ip=str(rec.ip))

    async def reject_ip(key):
        return False if key == ip_key else await original(key)

    db.delete_durable.side_effect = reject_ip
    with pytest.raises(RuntimeError, match="not confirmed"):
        await manager.delete_record(rec.record_id)
    assert await manager.get_record(rec.record_id) is not None
    with pytest.raises(ValueError, match="already in use"):
        await manager.add_record(_record(ip="192.168.1.21"))
    db.delete_durable.side_effect = original
    assert await manager.delete_record(rec.record_id) is True
    assert not store


@pytest.mark.parametrize("kind", ["domain", "ip", "id"])
async def test_index_reads_refuse_mismatched_canonical_identity(manager, fake_db, kind):
    _, store = fake_db
    rec = _record()
    await manager.add_record(rec)
    if kind == "id":
        store[lr._RECORD_KEY.format(record_id=rec.record_id)]["record_id"] = (
            "11111111-1111-4111-8111-111111111111"
        )
        assert await manager.get_record(rec.record_id) is None
    elif kind == "domain":
        store[lr._BY_DOMAIN_KEY.format(domain="other.lan")] = {
            "record_id": rec.record_id
        }
        with pytest.raises(RuntimeError, match="does not match"):
            await manager.get_by_domain("other.lan")
    else:
        store[lr._BY_IP_KEY.format(ip="192.168.1.21")] = {"record_id": rec.record_id}
        with pytest.raises(RuntimeError, match="does not match"):
            await manager.get_by_ip(IPv4Address("192.168.1.21"))


@pytest.mark.asyncio
async def test_update_refuses_unconfirmed_index_owner(manager, fake_db):
    db, _ = fake_db
    rec = _record()
    await manager.add_record(rec)
    db.confirm_durable_value.return_value = False
    db.confirm_durable_value.side_effect = None
    rec.cert_serial = 777
    with pytest.raises(RuntimeError, match="ownership was not confirmed"):
        await manager.update_record(rec)
    assert (await manager.get_record(rec.record_id)).cert_serial is None


@pytest.mark.parametrize("phase", ["record", "domain", "ip"])
@pytest.mark.parametrize("cancel", [False, True])
async def test_partial_add_error_is_cleaned_before_unlock(
    manager, fake_db, phase, cancel
):
    db, store = fake_db
    rec = _record()
    keys = {
        "record": lr._RECORD_KEY.format(record_id=rec.record_id),
        "domain": lr._BY_DOMAIN_KEY.format(domain=rec.domain),
        "ip": lr._BY_IP_KEY.format(ip=str(rec.ip)),
    }
    original = db.set_durable.side_effect

    async def partial_write(key, value, expire=None):
        result = await original(key, value, expire)
        if key == keys[phase]:
            if cancel:
                raise asyncio.CancelledError("write cancelled")
            raise OSError("write failed")
        return result

    db.set_durable.side_effect = partial_write
    with pytest.raises(asyncio.CancelledError if cancel else OSError):
        await manager.add_record(rec)
    assert not store
    assert not LocalDnsManager.add_record.__globals__["_mutation_lock"].locked()


@pytest.mark.parametrize("initial_cancel", [False, True])
async def test_partial_add_drains_owned_cleanup_after_repeated_cancel(
    manager, fake_db, initial_cancel
):
    db, store = fake_db
    rec = _record()
    ip_key = lr._BY_IP_KEY.format(ip=str(rec.ip))
    original_write, original_delete = (
        db.set_durable.side_effect,
        db.delete_durable.side_effect,
    )
    started, release = asyncio.Event(), asyncio.Event()

    async def partial_write(key, value, expire=None):
        result = await original_write(key, value, expire)
        if key == ip_key:
            if initial_cancel:
                raise asyncio.CancelledError("initial")
            raise OSError("initial")
        return result

    async def blocked_delete(key):
        started.set()
        await release.wait()
        return await original_delete(key)

    db.set_durable.side_effect = partial_write
    db.delete_durable.side_effect = blocked_delete
    task = asyncio.create_task(manager.add_record(rec))
    try:
        await asyncio.wait_for(started.wait(), 2)
        task.cancel("again")
        await asyncio.sleep(0)
        assert not task.done()
        assert LocalDnsManager.add_record.__globals__["_mutation_lock"].locked()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not store
        assert not LocalDnsManager.add_record.__globals__["_mutation_lock"].locked()
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)


async def test_delete_does_not_erase_unconfirmed_owner(manager, fake_db):
    db, _ = fake_db
    rec = _record()
    await manager.add_record(rec)
    db.confirm_durable_candidates.side_effect = None
    db.confirm_durable_candidates.return_value = False
    with pytest.raises(RuntimeError, match="ownership was not confirmed"):
        await manager.delete_record(rec.record_id)
    db.delete_durable.assert_not_awaited()
    assert await manager.get_record(rec.record_id) is not None


async def test_record_id_cannot_be_reused_for_another_identity(manager):
    rec = _record()
    await manager.add_record(rec)
    other = _record(domain="other.lan", ip="192.168.1.21").model_copy(
        update={"record_id": rec.record_id}
    )
    with pytest.raises(ValueError, match="ID already exists"):
        await manager.add_record(other)
    assert (await manager.get_record(rec.record_id)).domain == "nas.lan"


async def test_delete_does_not_infer_absence_from_unconfirmed_read(manager, fake_db):
    db, _ = fake_db
    db.get.side_effect = None
    db.get.return_value = None
    db.confirm_durable_value.side_effect = None
    db.confirm_durable_value.return_value = False
    with pytest.raises(RuntimeError, match="absence was not confirmed"):
        await manager.delete_record("11111111-1111-4111-8111-111111111111")
    db.delete_durable.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure", ["missing", "empty", "corrupt", "short", "read_error", "scan_error"]
)
async def test_add_refuses_incomplete_conflict_scan(manager, fake_db, failure):
    db, store = fake_db
    key = "dns:local_record:existing"
    db.scan.side_effect = None
    db.scan.return_value = (0, [key])
    db.mget.side_effect = None
    if failure == "scan_error":
        db.scan.side_effect = OSError("scan unavailable")
    elif failure == "read_error":
        db.mget.side_effect = OSError("read unavailable")
    else:
        db.mget.return_value = {
            "missing": [None],
            "empty": [{}],
            "corrupt": [{"domain": "nas.lan"}],
            "short": [],
        }[failure]
    with pytest.raises((RuntimeError, OSError, ValueError)):
        await manager.add_record(_record())
    db.set_durable.assert_not_awaited()
    assert store == {}


@pytest.mark.asyncio
async def test_add_refuses_repeated_scan_cursor(manager, fake_db):
    db, store = fake_db
    db.scan.side_effect = None
    db.scan.return_value = (7, [])
    with pytest.raises(RuntimeError, match="repeated a cursor"):
        await manager.add_record(_record())
    assert db.scan.await_count == 2
    db.set_durable.assert_not_awaited()
    assert store == {}


@pytest.mark.asyncio
async def test_listing_keeps_valid_rows_when_another_row_is_corrupt(manager, fake_db):
    _db, store = fake_db
    record = _record()
    store[lr._RECORD_KEY.format(record_id=record.record_id)] = record.model_dump(
        mode="json"
    )
    store[lr._RECORD_KEY.format(record_id="broken")] = {"domain": "invalid"}
    assert await manager.list_records() == [record]


@pytest.mark.asyncio
@pytest.mark.parametrize("confirmation", [False, None, 1])
async def test_add_refuses_unconfirmed_record_keysets(manager, fake_db, confirmation):
    db, store = fake_db
    db.confirm_durable_keyset.side_effect = None
    db.confirm_durable_keyset.return_value = confirmation
    with pytest.raises(RuntimeError, match="keysets"):
        await manager.add_record(_record())
    db.set_durable.assert_not_awaited()
    assert store == {}


@pytest.mark.asyncio
async def test_add_refuses_divergent_existing_record_copies(manager, fake_db):
    db, store = fake_db
    existing = _record()
    store[lr._RECORD_KEY.format(record_id=existing.record_id)] = existing.model_dump(
        mode="json"
    )
    db.confirm_durable_value.side_effect = None
    db.confirm_durable_value.return_value = False
    before = dict(store)
    with pytest.raises(RuntimeError, match="copies"):
        await manager.add_record(_record(domain="other.lan", ip="192.168.1.21"))
    db.set_durable.assert_not_awaited()
    assert store == before


def _restore_transition(fake_db):
    _db, store = fake_db
    previous = _record()
    previous.cert_serial = 11
    attempted = previous.model_copy(deep=True)
    attempted.cert_serial = 22
    store[lr._RECORD_KEY.format(record_id=previous.record_id)] = attempted.model_dump(
        mode="json"
    )
    for key in (
        lr._BY_DOMAIN_KEY.format(domain=previous.domain),
        lr._BY_IP_KEY.format(ip=str(previous.ip)),
    ):
        store[key] = {"record_id": previous.record_id}
    return previous, attempted


@pytest.mark.asyncio
@pytest.mark.parametrize("current", ["previous", "attempted"])
async def test_restore_record_confirms_transition_and_restores_metadata(
    manager, fake_db, current
):
    _db, store = fake_db
    previous, attempted = _restore_transition(fake_db)
    key = lr._RECORD_KEY.format(record_id=previous.record_id)
    if current == "previous":
        store[key] = previous.model_dump(mode="json")
    await manager.restore_record(previous, attempted)
    assert store[key] == previous.model_dump(mode="json")


@pytest.mark.asyncio
async def test_restore_record_preserves_another_transition(manager, fake_db):
    db, store = fake_db
    previous, attempted = _restore_transition(fake_db)
    foreign = previous.model_copy(deep=True)
    foreign.cert_serial = 777
    key = lr._RECORD_KEY.format(record_id=previous.record_id)
    store[key] = foreign.model_dump(mode="json")
    before = dict(store)
    with pytest.raises(RuntimeError, match="candidates"):
        await manager.restore_record(previous, attempted)
    db.set_durable.assert_not_awaited()
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "step", ["confirm_durable_value", "confirm_durable_candidates", "set_durable"]
)
@pytest.mark.parametrize("ack", [False, None, 1])
async def test_restore_record_refuses_unconfirmed_steps(manager, fake_db, step, ack):
    db, store = fake_db
    previous, attempted = _restore_transition(fake_db)
    before = dict(store)
    method = getattr(db, step)
    method.side_effect = None
    method.return_value = ack
    with pytest.raises(RuntimeError, match="not confirmed"):
        await manager.restore_record(previous, attempted)
    assert store == before


@pytest.mark.asyncio
async def test_restore_record_refuses_changed_identity(manager, fake_db):
    db, store = fake_db
    previous, attempted = _restore_transition(fake_db)
    attempted.domain = "other.lan"
    before = dict(store)
    with pytest.raises(ValueError, match="same identity"):
        await manager.restore_record(previous, attempted)
    db.confirm_durable_value.assert_not_awaited()
    db.set_durable.assert_not_awaited()
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize("file_has_attempted", [False, True])
async def test_restore_record_repairs_split_real_encrypted_copy(
    manager, monkeypatch, tmp_path, file_has_attempted
):
    from tests.fingerprint_storage import fingerprint_db

    from api.core.database import UnifiedDatabase
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    durable = object.__new__(UnifiedDatabase)
    monkeypatch.setattr(durable, "_get_operation_lock", lambda: None)
    monkeypatch.setattr(durable, "_should_attempt_redis", AsyncMock(return_value=True))
    monkeypatch.setattr(durable, "_record_redis_success", AsyncMock())
    monkeypatch.setattr(durable, "_record_redis_failure", AsyncMock())
    durable.redis_backend = fingerprint_db()
    durable.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    monkeypatch.setitem(LocalDnsManager.restore_record.__globals__, "db", durable)
    previous = _record()
    previous.cert_serial = 11
    attempted = previous.model_copy(deep=True)
    attempted.cert_serial = 22
    key = lr._RECORD_KEY.format(record_id=previous.record_id)
    for index in (
        lr._BY_DOMAIN_KEY.format(domain=previous.domain),
        lr._BY_IP_KEY.format(ip=str(previous.ip)),
    ):
        assert (
            await durable.set_durable(index, {"record_id": previous.record_id}) is True
        )
    assert (
        await durable.redis_backend.set(key, attempted.model_dump(mode="json")) is True
    )
    file_record = attempted if file_has_attempted else previous
    assert (
        await durable.file_backend.set(key, file_record.model_dump(mode="json")) is True
    )
    await manager.restore_record(previous, attempted)
    assert await durable.redis_backend.get(key) == previous.model_dump(mode="json")
    assert await durable.file_backend.get(key) == previous.model_dump(mode="json")


@pytest.fixture
def legacy_pq_record():
    from datetime import timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nas.lan")])
    now = datetime.now(UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(12345)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    record = _record()
    record.signature_algorithm = "pq"
    record.cert_pem = leaf.public_bytes(serialization.Encoding.PEM).decode()
    record.cert_serial = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    return record, leaf.serial_number


@pytest.mark.asyncio
@pytest.mark.parametrize("lookup", ["stored", "actual"])
async def test_pq_serial_alias_keeps_legacy_record_unchanged(
    manager, fake_db, legacy_pq_record, lookup
):
    _db, store = fake_db
    record, actual_serial = legacy_pq_record
    key = lr._RECORD_KEY.format(record_id=record.record_id)
    store[key] = record.model_dump(mode="json")
    before = dict(store)
    serial = record.cert_serial if lookup == "stored" else actual_serial
    assert await manager.get_by_serial(serial) == record
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["missing", "unparseable", "mismatch"])
async def test_serial_lookup_refuses_corrupt_pq_identity(
    manager, fake_db, legacy_pq_record, failure
):
    db, store = fake_db
    record, actual_serial = legacy_pq_record
    if failure == "missing":
        record.cert_pem = None
    elif failure == "unparseable":
        record.cert_pem = "not a certificate"
    else:
        record.cert_serial = max(record.cert_serial, actual_serial) + 1
    store[lr._RECORD_KEY.format(record_id=record.record_id)] = record.model_dump(
        mode="json"
    )
    before = dict(store)
    with pytest.raises(ValueError):
        await manager.get_by_serial(record.cert_serial)
    db.set_durable.assert_not_awaited()
    db.delete_durable.assert_not_awaited()
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize("algorithm", ["classical", "pq", "dual"])
async def test_serial_lookup_recovers_only_revoked_missing_reference(
    manager, fake_db, legacy_pq_record, algorithm
):
    _db, store = fake_db
    record, actual = legacy_pq_record
    record.signature_algorithm = algorithm
    record.status = "revoked"
    record.cert_serial = None
    store[lr._RECORD_KEY.format(record_id=record.record_id)] = record.model_dump(
        mode="json"
    )
    before = dict(store)
    assert await manager.get_by_serial(actual) == record
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["active", "needs_renew"])
async def test_missing_reference_is_not_inferred_for_nonrevoked_record(
    manager, fake_db, legacy_pq_record, status
):
    _db, store = fake_db
    record, actual = legacy_pq_record
    record.signature_algorithm = "classical"
    record.status = status
    record.cert_serial = None
    store[lr._RECORD_KEY.format(record_id=record.record_id)] = record.model_dump(
        mode="json"
    )
    assert await manager.get_by_serial(actual) is None


@pytest.mark.asyncio
async def test_missing_reference_refuses_foreign_leaf_name(
    manager, fake_db, legacy_pq_record
):
    _db, store = fake_db
    record, actual = legacy_pq_record
    record.signature_algorithm = "classical"
    record.status = "revoked"
    record.cert_serial = None
    record.domain = "other.lan"
    store[lr._RECORD_KEY.format(record_id=record.record_id)] = record.model_dump(
        mode="json"
    )
    before = dict(store)
    with pytest.raises(ValueError, match="name does not match"):
        await manager.get_by_serial(actual)
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure", ["missing", "unparseable", "mismatch", "foreign_name"]
)
@pytest.mark.parametrize("healthy_first", [False, True])
async def test_corrupt_unrelated_identity_does_not_block_valid_lookup(
    manager, fake_db, legacy_pq_record, failure, healthy_first, monkeypatch
):
    db, store = fake_db
    broken, actual = legacy_pq_record
    if failure == "missing":
        broken.cert_pem = None
    elif failure == "unparseable":
        broken.cert_pem = "not a certificate"
    elif failure == "mismatch":
        broken.cert_serial = max(broken.cert_serial, actual) + 1
    else:
        broken.status = "revoked"
        broken.cert_serial = None
        broken.domain = "other.lan"
    healthy = LocalDnsRecord(
        domain="healthy.lan",
        ip=IPv4Address("192.168.1.55"),
        created_by="admin",
        cert_serial=67890,
    )
    records = [healthy, broken] if healthy_first else [broken, healthy]
    monkeypatch.setattr(manager, "list_records", AsyncMock(return_value=records))
    for record in records:
        store[lr._RECORD_KEY.format(record_id=record.record_id)] = record.model_dump(
            mode="json"
        )
    before = dict(store)
    assert await manager.get_by_serial(healthy.cert_serial) == healthy
    db.set_durable.assert_not_awaited()
    db.delete_durable.assert_not_awaited()
    assert store == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "custom,retain", [(False, False), (False, True), (True, False), (True, True)]
)
async def test_renderer_retains_only_explicit_custom_dns_after_revocation(
    manager, monkeypatch, custom, retain
):
    captured = {}

    async def write(path, content, *, commit):
        assert commit is False
        captured["content"] = content

    monkeypatch.setattr(lr, "atomic_write", write)
    domain = "app.example.com" if custom else "nas.lan"
    record = LocalDnsRecord(
        custom_domain=custom,
        domain=domain,
        ip="192.168.1.20",
        created_by="admin",
        status="revoked",
        retain_dns_on_revocation=retain,
    )
    await manager.add_record(record)
    await manager.regenerate_unbound_zone_file()
    assert (domain in captured["content"]) is (custom and retain)
