import asyncio
import os
import threading
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from api.infrastructure.persistence import encrypted_file_backend as module
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.fixture
def backend(tmp_path):
    return EncryptedFileBackend(data_dir=tmp_path)


@pytest.mark.asyncio
async def test_snapshots_are_single_use_and_discarded_after_context(
    backend, monkeypatch
):
    assert await backend.set("probe:one", {"data": b"value"})
    calls = []
    original = backend._read_decrypt_file_sync

    def read(path):
        calls.append(path)
        return original(path)

    monkeypatch.setattr(backend, "_read_decrypt_file_sync", read)
    async with backend.value_read_batch(["probe:one"]) as fetch:
        assert len(calls) == 1
        assert await fetch("probe:one") == ({"data": b"value"}, -1)
        assert len(calls) == 1
        assert await fetch("probe:one") == ({"data": b"value"}, -1)
        assert len(calls) == 2
    assert await backend.set("probe:one", 2)
    assert await fetch("probe:one") == (2, -1)
    assert not backend._file_locks


@pytest.mark.asyncio
async def test_replacement_between_prefetch_and_use_is_authenticated(backend):
    assert await backend.set("probe:one", "old")
    async with backend.value_read_batch(["probe:one"]) as fetch:
        assert await backend.set("probe:one", "new")
        assert await fetch("probe:one") == ("new", -1)


@pytest.mark.asyncio
@pytest.mark.skipif(os.name != "posix", reason="POSIX ctime changes on writes")
async def test_same_size_rewrite_with_restored_mtime_cannot_reuse_snapshot(backend):
    key = "probe:one"
    assert await backend.set(key, "old")
    path = backend._get_file_path(key)
    async with backend.value_read_batch([key]) as fetch:
        st = path.stat()
        blob = backend.seal({key: "new"})
        assert len(blob) == st.st_size
        path.write_bytes(blob)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        assert await fetch(key) == ("new", -1)


@pytest.mark.asyncio
async def test_expiry_is_checked_at_consumption_and_not_extended(backend, monkeypatch):
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(
        module,
        "datetime",
        SimpleNamespace(now=lambda _: SimpleNamespace(timestamp=lambda: clock.now)),
    )
    key = "probe:ttl"
    path = backend._get_file_path(key)
    path.write_bytes(backend.seal({key: 7, key + ":expires": 1010.0}))
    before = path.read_bytes()
    async with backend.value_read_batch([key]) as fetch:
        clock.now = 1011.0
        assert await fetch(key) == (None, -1.0)
    assert path.read_bytes() == before


@pytest.mark.asyncio
async def test_missing_file_created_after_prefetch_is_read(backend):
    async with backend.value_read_batch(["probe:new"]) as fetch:
        assert await backend.set("probe:new", 42)
        assert await fetch("probe:new") == (42, -1)


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["tag", "json", "removed"])
async def test_recovery_is_deferred_until_used_and_preserves_good_files(
    backend, damage
):
    assert await backend.set("probe:bad", 1)
    assert await backend.set("probe:good", 2)
    path = backend._get_file_path("probe:bad")
    if damage == "tag":
        path.write_bytes(b"invalid-envelope")
    elif damage == "json":
        path.write_bytes(
            backend.crypto.encrypt_data("not-json", backend.encryption_key).encode()
        )
    async with backend.value_read_batch(["probe:bad", "probe:good"]) as fetch:
        assert not path.with_suffix(".enc.bak").exists()
        if damage == "removed":
            path.unlink()
        assert await fetch("probe:bad") == (None, None)
        assert await fetch("probe:good") == (2, -1)
    assert path.with_suffix(".enc.bak").exists() is (damage != "removed")


@pytest.mark.asyncio
async def test_unused_corruption_is_not_quarantined(backend):
    path = backend._get_file_path("probe:unused")
    path.write_bytes(b"invalid-envelope")
    async with backend.value_read_batch(["probe:unused"]):
        pass
    assert path.exists()
    assert not path.with_suffix(".enc.bak").exists()
    assert not backend._failed_files


@pytest.mark.asyncio
async def test_reader_waits_for_writer_and_rechecks_identity(backend):
    key = "probe:writer"
    assert await backend.set(key, "old")
    path = backend._get_file_path(key)
    async with backend.value_read_batch([key]) as fetch:
        lock = await backend._get_file_lock(path)
        await lock.acquire()
        task = asyncio.create_task(fetch(key))
        try:
            await asyncio.sleep(0)
            assert not task.done()
            path.write_bytes(backend.seal({key: "new"}))
        finally:
            lock.release()
        assert await task == ("new", -1)


@pytest.mark.asyncio
async def test_cancelled_prefetch_keeps_all_locks_until_io_finishes(
    backend, monkeypatch
):
    keys = ["probe:a", "probe:b"]
    for key in keys:
        assert await backend.set(key, key)
    entered, release = threading.Event(), threading.Event()
    original = backend._read_value_snapshots_sync

    def paused(paths):
        entered.set()
        assert release.wait(3)
        return original(paths)

    monkeypatch.setattr(backend, "_read_value_snapshots_sync", paused)

    async def run():
        async with backend.value_read_batch(keys):
            pytest.fail("Cancelled batch must not enter the body")

    task = asyncio.create_task(run())
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        for _ in range(2):
            task.cancel()
            await asyncio.sleep(0.01)
        assert not task.done()
        locks = [await backend._get_file_lock(backend._get_file_path(k)) for k in keys]
        assert all(lock.locked() for lock in locks)
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert all(not lock.locked() for lock in locks)


@pytest.mark.asyncio
async def test_overlapping_reversed_batches_do_not_deadlock(backend):
    keys = ["probe:a", "probe:b"]
    for key in keys:
        assert await backend.set(key, key)

    async def run(order):
        async with backend.value_read_batch(order) as fetch:
            return [await fetch(key) for key in order]

    assert await asyncio.wait_for(
        asyncio.gather(run(keys), run(list(reversed(keys)))), 2
    ) == [[("probe:a", -1), ("probe:b", -1)], [("probe:b", -1), ("probe:a", -1)]]


@pytest.mark.asyncio
async def test_batch_limit_and_empty_batch(backend):
    with pytest.raises(ValueError):
        async with backend.value_read_batch([str(i) for i in range(9)]):
            pass
    async with backend.value_read_batch([]) as fetch:
        assert await fetch("missing") == (None, None)


@pytest.mark.asyncio
async def test_prefetch_budget_falls_back_without_limiting_values(backend, monkeypatch):
    keys = ["probe:a", "probe:b", "probe:large"]
    for key in keys:
        assert await backend.set(key, "x" * (600000 if key != keys[-1] else 1100000))
    reads = []
    original = backend._read_decrypt_file_sync

    def read(path):
        reads.append(path)
        return original(path)

    monkeypatch.setattr(backend, "_read_decrypt_file_sync", read)
    async with backend.value_read_batch(keys) as fetch:
        assert len(reads) == 1
        for key in keys:
            value, ttl = await fetch(key)
            assert len(value) == (600000 if key != keys[-1] else 1100000)
            assert ttl == -1
    assert len(reads) == 3


@pytest.mark.asyncio
async def test_later_global_key_mismatch_never_serves_snapshot(backend):
    assert await backend.set("probe:a", 1)
    async with backend.value_read_batch(["probe:a"]) as fetch:
        backend._key_mismatch_detected = True
        assert await fetch("probe:a") == (None, None)


@pytest.mark.asyncio
async def test_same_path_is_consumed_only_once(backend, monkeypatch):
    path = backend._get_file_path("shared")
    path.write_bytes(backend.seal({"a": [1], "b": [2]}))
    monkeypatch.setattr(backend, "_get_file_path", lambda _: path)
    async with backend.value_read_batch(["a", "b"]) as fetch:
        value, _ = await fetch("a")
        value.append(9)
        assert await fetch("b") == ([2], -1)


@pytest.mark.asyncio
@pytest.mark.parametrize("data", [None, False, {}, [1], b"legacy"])
async def test_legacy_value_and_missing_payload_match_normal_loader(backend, data):
    key = "probe:legacy"
    path = backend._get_file_path(key)
    path.write_bytes(backend.seal(data))
    expected = await backend.get_with_ttl(key)
    async with backend.value_read_batch([key]) as fetch:
        assert await fetch(key) == expected


@pytest.mark.asyncio
async def test_change_during_prefetch_is_not_attached_to_new_identity(
    backend, monkeypatch
):
    key = "probe:race"
    assert await backend.set(key, "old")
    path = backend._get_file_path(key)
    original = backend._read_decrypt_file_sync
    changed = False

    def read(p):
        nonlocal changed
        value = original(p)
        if not changed:
            changed = True
            replacement = p.with_suffix(".replacement")
            replacement.write_bytes(backend.seal({key: "new"}))
            os.replace(replacement, p)
        return value

    monkeypatch.setattr(backend, "_read_decrypt_file_sync", read)
    async with backend.value_read_batch([key]) as fetch:
        assert changed and path.exists()
        assert await fetch(key) == ("new", -1)
