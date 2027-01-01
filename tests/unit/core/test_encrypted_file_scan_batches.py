import asyncio
import os
import threading

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.fixture
def backend(tmp_path):
    return EncryptedFileBackend(data_dir=tmp_path)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "write"])
@pytest.mark.parametrize("cancel_count", [1, 2])
async def test_cancelled_file_io_keeps_lock_until_worker_finishes(
    backend, monkeypatch, operation, cancel_count
):
    key = "batch_probe:record"
    assert await backend.set(key, {"value": "old"})
    entered = threading.Event()
    release = threading.Event()
    method = "_read_decrypt_file_sync" if operation == "read" else "_write_atomic_sync"
    original = getattr(backend, method)

    def paused(*args):
        entered.set()
        assert release.wait(3)
        return original(*args)

    monkeypatch.setattr(backend, method, paused)
    task = asyncio.create_task(
        backend.get(key) if operation == "read" else backend.set(key, {"value": "new"})
    )
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        for _ in range(cancel_count):
            task.cancel()
            await asyncio.sleep(0.01)
        assert not task.done()
        lock = await backend._get_file_lock(backend._get_file_path(key))
        assert lock.locked()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not lock.locked()
    expected = "old" if operation == "read" else "new"
    assert await backend.get(key) == {"value": expected}


@pytest.mark.asyncio
async def test_full_scan_groups_eight_and_refreshes_candidates(backend, monkeypatch):
    expected = {f"batch_probe:{i}" for i in range(17)}
    for key in expected:
        assert await backend.set(key, {"value": key})
    widths = []
    original = backend._read_key_batch_sync

    def read(paths):
        widths.append(len(paths))
        return original(paths)

    monkeypatch.setattr(backend, "_read_key_batch_sync", read)
    assert set(await backend.keys("*")) == expected
    assert widths == [8, 8, 1]
    assert await backend.delete("batch_probe:0")
    assert await backend.set("batch_probe:new", {"bytes": b"value"})
    assert set(await backend.keys("*")) == expected - {"batch_probe:0"} | {
        "batch_probe:new"
    }
    assert not backend._file_locks


@pytest.mark.asyncio
async def test_strict_scan_enumerates_off_loop_and_reads_bounded_batches(
    backend, monkeypatch
):
    expected = {f"batch_probe:{i}" for i in range(17)}
    for key in expected:
        assert await backend.set(key, key)
    event_loop_thread = threading.get_ident()
    widths = []
    candidate_paths = backend._key_file_candidates
    read_batch = backend._read_key_batch_sync

    def candidates(pattern, *, strict=False):
        assert strict and threading.get_ident() != event_loop_thread
        yield from candidate_paths(pattern, strict=True)

    def read(paths, strict=False):
        assert strict and threading.get_ident() != event_loop_thread
        widths.append(len(paths))
        return read_batch(paths, strict)

    monkeypatch.setattr(backend, "_key_file_candidates", candidates)
    monkeypatch.setattr(backend, "_read_key_batch_sync", read)
    assert set(await backend.keys("batch_probe:*", strict=True)) == expected
    assert widths == [8, 8, 1]


@pytest.mark.asyncio
async def test_strict_scan_leaves_an_unreadable_file_unchanged(backend):
    assert await backend.set("batch_probe:bad", 1)
    path = backend._get_file_path("batch_probe:bad")
    path.write_bytes(b"invalid ciphertext")

    with pytest.raises(ValueError):
        await backend.keys("batch_probe:*", strict=True)

    assert path.read_bytes() == b"invalid ciphertext"
    assert not path.with_suffix(".enc.bak").exists()
    assert str(path) not in backend._failed_files


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory revision cache")
@pytest.mark.asyncio
async def test_confirmed_browser_scan_refreshes_paths_and_authenticates_cached_files(
    backend, monkeypatch
):
    pattern = "browser:session:*"
    first = "browser:session:first"
    second = "browser:session:second"
    assert await backend.set(first, 1)
    assert await backend.keys(pattern, strict=True) == [first]
    assert backend._browser_scan_cache is not None

    read_candidates = backend._key_file_candidates
    scans = []

    def candidates(pattern, *, strict=False):
        scans.append((pattern, strict))
        yield from read_candidates(pattern, strict=strict)

    monkeypatch.setattr(backend, "_key_file_candidates", candidates)
    assert await backend.keys(pattern, strict=True) == [first]
    assert scans == []

    assert await backend.set(second, 2)
    assert await backend.delete(first)
    assert await backend.keys(pattern, strict=True) == [second]
    assert scans == [(pattern, True)]

    path = backend._encrypted_record_path(second)
    path.write_bytes(b"invalid ciphertext")
    with pytest.raises(ValueError):
        await backend.keys(pattern, strict=True)
    assert scans == [(pattern, True)]
    assert path.read_bytes() == b"invalid ciphertext"


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory revision cache")
@pytest.mark.asyncio
async def test_confirmed_browser_scan_ignores_cache_if_revision_is_unavailable(
    backend, monkeypatch
):
    pattern = "browser:session:*"
    first = "browser:session:first"
    second = "browser:session:second"
    assert await backend.set(first, 1)
    assert await backend.keys(pattern, strict=True) == [first]
    assert backend._browser_scan_cache is not None
    assert await backend.set(second, 2)
    monkeypatch.setattr(backend, "_key_scan_revision", lambda: None)
    assert await backend.keys(pattern, strict=True) == [first, second]
    assert backend._browser_scan_cache is None


@pytest.mark.asyncio
async def test_strict_scan_skips_a_removed_candidate_within_the_batch(
    backend, monkeypatch
):
    assert await backend.set("batch_probe:gone", 1)
    assert await backend.set("batch_probe:remaining", 2)
    path = backend._get_file_path("batch_probe:gone")
    original = backend._read_decrypt_file_sync

    def read(candidate):
        if candidate == path:
            path.unlink()
        return original(candidate)

    monkeypatch.setattr(backend, "_read_decrypt_file_sync", read)
    assert await backend.keys("batch_probe:*", strict=True) == ["batch_probe:remaining"]


@pytest.mark.asyncio
async def test_scan_preserves_multi_key_metadata_and_legacy_truthiness(backend):
    shared = backend._get_file_path("shared")
    shared.write_bytes(backend.seal({"a": 0, "b": b"value", "a:expires": 9999999999}))
    for name, value in [
        ("legacy_value", [1]),
        ("legacy_empty", []),
        ("legacy_false", False),
    ]:
        backend._get_file_path(name).write_bytes(backend.seal(value))
    assert await backend.keys("*") == ["a", "b", "legacy:value"]


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", ["tag", "json", "missing"])
async def test_one_bad_file_does_not_hide_other_keys(backend, monkeypatch, damage):
    assert await backend.set("batch_probe:good", 1)
    assert await backend.set("batch_probe:bad", 2)
    bad = backend._get_file_path("batch_probe:bad")
    if damage == "tag":
        raw = bytearray(bad.read_bytes())
        raw[30] = ord("A") if raw[30] != ord("A") else ord("B")
        bad.write_bytes(raw)
    elif damage == "json":
        bad.write_bytes(
            backend.crypto.encrypt_data("not-json", backend.encryption_key).encode()
        )
    else:
        original = backend._read_decrypt_file_sync

        def disappear(path):
            if path == bad:
                bad.unlink(missing_ok=True)
            return original(path)

        monkeypatch.setattr(backend, "_read_decrypt_file_sync", disappear)
    assert await backend.keys("*") == ["batch_probe:good"]
    assert bad.with_suffix(".enc.bak").exists() is (damage != "missing")
    assert str(bad) not in backend._failed_files


@pytest.mark.asyncio
async def test_recovered_directory_keeps_existing_unlink_policy(backend):
    bad = backend._get_file_path("batch_probe:bad")
    bad.write_bytes(b"invalid ciphertext")
    backend._recovered_dirs.add(str(bad.parent))
    assert await backend.keys("*") == []
    assert not bad.exists()
    assert not bad.with_suffix(".enc.bak").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel_count", [1, 2])
@pytest.mark.parametrize("strict", [False, True])
async def test_cancelled_batch_keeps_all_locks_until_worker_stops(
    backend, monkeypatch, cancel_count, strict
):
    for i in range(8):
        assert await backend.set(f"batch_probe:{i}", i)
    entered = threading.Event()
    release = threading.Event()
    original = backend._read_key_batch_sync
    paths = []

    def pause(batch, strict=False):
        paths.extend(batch)
        entered.set()
        assert release.wait(3)
        return original(batch, strict)

    monkeypatch.setattr(backend, "_read_key_batch_sync", pause)
    task = asyncio.create_task(backend.keys("*", strict=strict))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        for _ in range(cancel_count):
            task.cancel()
            await asyncio.sleep(0.01)
        assert not task.done()
        assert len(paths) == 8
        for path in paths:
            assert (await backend._get_file_lock(path)).locked()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not backend._file_locks


@pytest.mark.asyncio
async def test_overlapping_batches_use_same_lock_order(backend):
    for i in range(8):
        assert await backend.set(f"batch_probe:{i}", i)
    paths = list(backend._key_file_candidates("*"))
    first, second = await asyncio.wait_for(
        asyncio.gather(
            backend._load_key_batch(paths), backend._load_key_batch(paths[::-1])
        ),
        2,
    )
    assert {p for p, _ in first} == {p for p, _ in second} == set(paths)


@pytest.mark.asyncio
async def test_global_key_mismatch_does_not_touch_files(backend):
    assert await backend.set("batch_probe:record", 1)
    path = backend._get_file_path("batch_probe:record")
    raw = path.read_bytes()
    backend._key_mismatch_detected = True
    assert await backend.keys("*") == []
    assert path.read_bytes() == raw


@pytest.mark.asyncio
async def test_worker_error_after_cancellation_is_retrieved(backend, caplog):
    entered = threading.Event()
    release = threading.Event()

    def fail():
        entered.set()
        assert release.wait(3)
        raise OSError("test failure")

    task = asyncio.create_task(backend._run_locked_file_io(fail))
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        task.cancel()
        await asyncio.sleep(0)
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert "File I/O failed while draining cancelled operation: OSError" in caplog.text


@pytest.mark.asyncio
async def test_failed_batch_job_does_not_quarantine_good_files(backend, monkeypatch):
    assert await backend.set("batch_probe:record", 1)
    path = backend._get_file_path("batch_probe:record")
    raw = path.read_bytes()

    def fail(_):
        raise RuntimeError("worker job unavailable")

    monkeypatch.setattr(backend, "_read_key_batch_sync", fail)
    assert await backend.keys("*") == []
    assert path.read_bytes() == raw
    assert not path.with_suffix(".enc.bak").exists()
