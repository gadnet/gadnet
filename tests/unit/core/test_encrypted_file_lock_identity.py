import asyncio
import gc
import os
import threading
import weakref
from pathlib import Path

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.fixture
def backend():
    instance = object.__new__(EncryptedFileBackend)
    instance._locks_lock = None
    instance._file_locks = weakref.WeakValueDictionary()
    return instance


@pytest.mark.asyncio
async def test_repeated_lookup_keeps_uncontended_file_lock(backend):
    path = Path("record.enc")
    first = await backend._get_file_lock(path)
    manager = backend._locks_lock
    assert await backend._get_file_lock(path) is first
    assert backend._locks_lock is manager


@pytest.mark.asyncio
async def test_same_file_reader_waits_for_writer(backend):
    path = Path("record.enc")
    writer_lock = await backend._get_file_lock(path)
    entered = asyncio.Event()

    async def read():
        async with await backend._get_file_lock(path):
            entered.set()

    await writer_lock.acquire()
    task = asyncio.create_task(read())
    try:
        await asyncio.sleep(0)
        assert not entered.is_set()
    finally:
        writer_lock.release()
        await task
    assert entered.is_set()


@pytest.mark.asyncio
async def test_other_file_lookup_does_not_drop_held_lock(backend):
    path = Path("first.enc")
    first = await backend._get_file_lock(path)
    async with first:
        other = await backend._get_file_lock(Path("second.enc"))
        assert other is not first
        assert not other.locked()
        assert await backend._get_file_lock(path) is first
        assert first.locked()


@pytest.mark.asyncio
async def test_cancelled_waiter_does_not_replace_writers_lock(backend):
    path = Path("record.enc")
    first = await backend._get_file_lock(path)
    await first.acquire()

    async def waiter():
        async with await backend._get_file_lock(path):
            pass

    task = asyncio.create_task(waiter())
    try:
        await asyncio.sleep(0)
        assert not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert await backend._get_file_lock(path) is first
        assert first.locked()
    finally:
        first.release()
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


def test_new_event_loop_gets_fresh_locks(backend):
    path = Path("record.enc")
    first = asyncio.run(backend._get_file_lock(path))
    manager = backend._locks_lock
    second = asyncio.run(backend._get_file_lock(path))
    assert second is not first
    assert backend._locks_lock is not manager
    assert list(backend._file_locks) == [os.path.normcase(os.path.abspath(path))]


def test_lock_initialized_outside_loop_is_replaced_on_entry(backend):
    outside = backend._get_locks_lock()

    async def check():
        await backend._get_file_lock(Path("record.enc"))
        assert backend._locks_lock is not outside

    asyncio.run(check())


@pytest.mark.asyncio
async def test_completed_scan_does_not_retain_unused_file_locks(backend):
    for i in range(1000):
        lock = await backend._get_file_lock(Path(f"record-{i}.enc"))
        async with lock:
            pass
    del lock
    gc.collect()
    assert not backend._file_locks


@pytest.mark.asyncio
async def test_active_holder_survives_garbage_collection(backend):
    path = Path("record.enc")
    first = await backend._get_file_lock(path)
    async with first:
        gc.collect()
        assert await backend._get_file_lock(path) is first
        assert first.locked()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["get", "keys"])
async def test_real_encrypted_read_waits_for_atomic_writer(
    tmp_path, monkeypatch, operation
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "lock_probe:record"
    assert await backend.set(key, {"value": "old"})
    entered = threading.Event()
    release = threading.Event()
    original = backend._write_atomic_sync

    def paused_write(*args):
        entered.set()
        assert release.wait(3), "test did not release the writer"
        return original(*args)

    monkeypatch.setattr(backend, "_write_atomic_sync", paused_write)
    writer = asyncio.create_task(backend.set(key, {"value": "new"}))
    reader = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        reader = asyncio.create_task(
            backend.get(key) if operation == "get" else backend.keys("*")
        )
        await asyncio.sleep(0.02)
        assert not reader.done()
    finally:
        release.set()
        assert await asyncio.wait_for(writer, 3)
        if reader is not None:
            result = await asyncio.wait_for(reader, 3)
    assert result == {"value": "new"} if operation == "get" else key in result
    assert await backend.get(key) == {"value": "new"}
