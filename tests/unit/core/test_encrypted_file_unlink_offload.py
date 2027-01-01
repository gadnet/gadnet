import asyncio
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend
from api.infrastructure.system import lbu_debounce, lbu_store_lock


@pytest.fixture
def guards(monkeypatch):
    state = SimpleNamespace(commit=asyncio.Lock(), store_active=False, events=[])

    @asynccontextmanager
    async def store():
        state.store_active = True
        state.events.append("enter")
        try:
            yield
        finally:
            state.store_active = False
            state.events.append("exit")

    monkeypatch.setattr(lbu_debounce, "lbu_commit_guard", lambda: state.commit)
    monkeypatch.setattr(lbu_store_lock, "store_mutation_guard", store)
    return state


@pytest.mark.parametrize("bucket", ["general", "session"])
async def test_unlink_syscall_runs_in_worker_under_required_guards(
    tmp_path, monkeypatch, guards, bucket
):
    path = tmp_path / bucket / "record.enc"
    path.parent.mkdir()
    path.write_bytes(b"preserve until unlink")
    owner = threading.get_ident()
    original = Path.unlink
    calls = []

    def checked_unlink(target, *args, **kwargs):
        if target == path:
            assert threading.get_ident() != owner, "unlink blocked event loop"
            assert guards.commit.locked() is (bucket == "general")
            assert guards.store_active is (bucket == "general")
            calls.append(target)
        return original(target, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", checked_unlink)
    await EncryptedFileBackend._unlink_guarded(path)
    assert calls == [path]
    assert not path.exists()
    assert not guards.commit.locked()
    assert not guards.store_active


@pytest.mark.parametrize("bucket", ["general", "session"])
async def test_unlink_tolerates_disappearance_before_syscall(
    tmp_path, monkeypatch, guards, bucket
):
    path = tmp_path / bucket / "record.enc"
    path.parent.mkdir()
    path.write_bytes(b"old")
    original = Path.unlink

    def vanished(target, *args, **kwargs):
        if target == path:
            original(target, missing_ok=True)
        return original(target, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", vanished)
    await EncryptedFileBackend._unlink_guarded(path)
    assert not path.exists()
    assert not guards.commit.locked()
    assert not guards.store_active


@pytest.mark.parametrize("key", ["cert_pin:unlink", "session:unlink"])
@pytest.mark.parametrize("cancel_count", [1, 2])
@pytest.mark.parametrize("worker_fails", [False, True])
async def test_cancelled_unlink_drains_worker_before_releasing_guards_or_peer_writer(
    tmp_path, monkeypatch, guards, key, cancel_count, worker_fails
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    peer = EncryptedFileBackend(data_dir=tmp_path)
    assert await backend.set(key, {"revision": "old"})
    path = backend._get_file_path(key)
    tracked = path.parent.name == "general"
    owner = threading.get_ident()
    entered, release = threading.Event(), threading.Event()
    original = Path.unlink

    def paused_unlink(target, *args, **kwargs):
        if target == path:
            assert threading.get_ident() != owner, "unlink ran on event loop"
            entered.set()
            assert release.wait(3), "test did not release unlink worker"
            assert guards.commit.locked() is tracked
            assert guards.store_active is tracked
            if worker_fails:
                raise OSError("unlink failed")
        return original(target, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", paused_unlink)
    task = asyncio.create_task(backend.delete(key))
    writer = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        writer = asyncio.create_task(peer.set(key, {"revision": "new"}))
        for _ in range(cancel_count):
            task.cancel()
            await asyncio.sleep(0.01)
        assert not task.done()
        assert not writer.done()
        mutex = await backend._get_file_lock(path)
        assert mutex.locked()
        assert guards.commit.locked() is tracked
        assert guards.store_active is tracked
    finally:
        release.set()
        if not task.done():
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        if writer is not None:
            assert await asyncio.wait_for(writer, 3) is True
    assert not guards.commit.locked()
    assert not guards.store_active
    assert await peer.get(key) == {"revision": "new"}
    assert guards.events == (["enter", "exit"] if tracked else [])


@pytest.mark.parametrize("bucket", ["general", "session"])
async def test_unlink_failure_propagates_after_guards_are_released(
    tmp_path, monkeypatch, guards, bucket
):
    path = tmp_path / bucket / "record.enc"
    path.parent.mkdir()
    path.write_bytes(b"keep")
    original = Path.unlink

    def denied(target, *args, **kwargs):
        if target == path:
            raise PermissionError("denied")
        return original(target, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", denied)
    with pytest.raises(PermissionError):
        await EncryptedFileBackend._unlink_guarded(path)
    assert path.read_bytes() == b"keep"
    assert not guards.commit.locked()
    assert not guards.store_active


@pytest.mark.parametrize("target_exists", [False, True])
async def test_direct_unlink_removes_symlink_entry_without_touching_target(
    tmp_path, guards, target_exists
):
    path = tmp_path / "general" / "record.enc"
    path.parent.mkdir()
    target = tmp_path / "target"
    if target_exists:
        target.write_bytes(b"keep target")
    path.symlink_to(target)
    await EncryptedFileBackend._unlink_guarded(path)
    assert not path.is_symlink()
    if target_exists:
        assert target.read_bytes() == b"keep target"
    else:
        assert not target.exists()
