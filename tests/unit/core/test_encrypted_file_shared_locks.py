import asyncio
import gc
import threading
import weakref
from pathlib import Path

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


def bare_backend():
    backend = object.__new__(EncryptedFileBackend)
    backend._locks_lock = None
    backend._file_locks = weakref.WeakValueDictionary()
    return backend


async def test_two_backend_instances_share_file_mutex(tmp_path):
    first, second = bare_backend(), bare_backend()
    path = tmp_path / "record.enc"
    held = await first._get_file_lock(path)
    assert await second._get_file_lock(path) is held


async def test_lexical_path_aliases_share_file_mutex(tmp_path):
    first, second = bare_backend(), bare_backend()
    path = tmp_path / "record.enc"
    held = await first._get_file_lock(path)
    assert (
        await second._get_file_lock(tmp_path / "subdir" / ".." / "record.enc") is held
    )


async def test_relative_and_absolute_paths_share_file_mutex():
    backend = bare_backend()
    path = Path("record.enc")
    held = await backend._get_file_lock(path)
    assert await backend._get_file_lock(path.absolute()) is held


async def test_reinitializing_one_manager_keeps_peer_mutex(tmp_path):
    first, second = bare_backend(), bare_backend()
    path = tmp_path / "record.enc"
    held = await second._get_file_lock(path)
    async with held:
        first._locks_loop = None
        assert await first._get_file_lock(path) is held
        assert held.locked()


@pytest.mark.parametrize("operation", ["get", "set", "delete_confirmed"])
async def test_real_peer_operation_waits_for_inflight_write(
    tmp_path, monkeypatch, operation
):
    first = EncryptedFileBackend(data_dir=tmp_path)
    second = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:shared-lock-probe"
    assert await first.set(key, {"revision": "old"})
    entered, release = threading.Event(), threading.Event()
    original = first._write_atomic_sync

    def paused_write(*args):
        entered.set()
        assert release.wait(3), "test failed to release the writer"
        return original(*args)

    monkeypatch.setattr(first, "_write_atomic_sync", paused_write)
    writer = asyncio.create_task(first.set(key, {"revision": "new"}))
    peer = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        if operation == "set":
            peer = asyncio.create_task(second.set(key, {"revision": "peer"}))
        else:
            peer = asyncio.create_task(getattr(second, operation)(key))
        await asyncio.sleep(0.03)
        assert not peer.done(), "peer bypassed the writer's mutex"
    finally:
        release.set()
        assert await asyncio.wait_for(writer, 3)
        if peer is not None:
            result = await asyncio.wait_for(peer, 3)
    if operation == "get":
        assert result == {"revision": "new"}
    elif operation == "set":
        assert result is True
        assert await first.get(key) == {"revision": "peer"}
    else:
        assert result is True
        assert await first.get(key) is None


def test_shared_registry_does_not_keep_closed_event_loop_alive():
    backend = bare_backend()

    async def use():
        loop = asyncio.get_running_loop()
        mutex = await backend._get_file_lock(Path("gc-probe.enc"))
        async with mutex:
            pass
        return weakref.ref(loop)

    reference = asyncio.run(use())
    del backend
    gc.collect()
    assert reference() is None
