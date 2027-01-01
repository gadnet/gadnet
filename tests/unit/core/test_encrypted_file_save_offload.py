import asyncio
import os
import threading
from pathlib import Path

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.mark.parametrize("probe", ["mkdir", "chmod", "spool"])
async def test_normal_save_filesystem_preparation_runs_in_worker(
    tmp_path, monkeypatch, probe
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:save")
    owner = threading.get_ident()
    calls = []
    if probe == "mkdir":
        original = Path.mkdir

        def mkdir(parent, *args, **kwargs):
            if parent == path.parent:
                assert threading.get_ident() != owner, "mkdir blocked event loop"
                calls.append(parent)
            return original(parent, *args, **kwargs)

        monkeypatch.setattr(Path, "mkdir", mkdir)
    elif probe == "chmod":
        original_chmod = os.chmod
        path.parent.chmod(0o755)

        def chmod(target, *args, **kwargs):
            if Path(target) == path.parent:
                assert threading.get_ident() != owner, "chmod blocked event loop"
                calls.append(target)
            return original_chmod(target, *args, **kwargs)

        monkeypatch.setattr(os, "chmod", chmod)
    else:
        original_spool = backend._make_spool_temp_path

        def spool(target):
            assert (
                threading.get_ident() != owner
            ), "spool preparation blocked event loop"
            calls.append(target)
            return original_spool(target)

        monkeypatch.setattr(backend, "_make_spool_temp_path", spool)
    assert await backend._save_encrypted_file(path, {"cert_pin:save": "new"}) is True
    assert calls
    assert await backend._load_encrypted_file(path) == {"cert_pin:save": "new"}


async def test_failed_save_cleans_spool_in_worker(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:save")
    owner = threading.get_ident()
    unlink = Path.unlink
    calls = []

    def failed_write(temp, target, payload):
        temp.write_bytes(payload)
        raise OSError("disk full")

    def checked_unlink(target, *args, **kwargs):
        if target.parent == backend.spool_dir:
            assert threading.get_ident() != owner, "spool cleanup blocked event loop"
            calls.append(target)
        return unlink(target, *args, **kwargs)

    monkeypatch.setattr(backend, "_write_atomic_sync", failed_write)
    monkeypatch.setattr(Path, "unlink", checked_unlink)
    assert await backend._save_encrypted_file(path, {"cert_pin:save": "new"}) is False
    assert calls
    assert list(backend.spool_dir.iterdir()) == []


@pytest.mark.parametrize("probe", ["doas", "fsync", "forensic"])
async def test_recovery_filesystem_work_runs_in_worker(tmp_path, monkeypatch, probe):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:save")
    owner = threading.get_ident()
    calls = []
    write = backend._write_atomic_sync
    attempts = 0

    def flaky_write(*args):
        nonlocal attempts
        attempts += 1
        if attempts == 1 or probe == "forensic":
            raise FileNotFoundError("dentry lost")
        return write(*args)

    def fix(parent):
        if probe == "doas":
            assert threading.get_ident() != owner, "doas recovery blocked event loop"
            calls.append(parent)
        return True

    monkeypatch.setattr(backend, "_write_atomic_sync", flaky_write)
    monkeypatch.setattr(backend, "_fix_directory_permissions_with_doas", fix)
    if probe == "fsync":
        fsync = os.fsync

        def checked_fsync(fd):
            assert threading.get_ident() != owner, "fsync blocked event loop"
            calls.append(fd)
            return fsync(fd)

        monkeypatch.setattr(os, "fsync", checked_fsync)
    if probe == "forensic":
        iterdir = Path.iterdir

        def checked_iterdir(parent):
            if parent == path.parent:
                assert (
                    threading.get_ident() != owner
                ), "failure diagnostics blocked event loop"
                calls.append(parent)
            return iterdir(parent)

        monkeypatch.setattr(Path, "iterdir", checked_iterdir)
    assert await backend._save_encrypted_file(path, {"cert_pin:save": "new"}) is (
        probe != "forensic"
    )
    assert calls


@pytest.mark.parametrize("cancel_count", [1, 2])
async def test_cancelled_recovery_retains_file_mutex_until_doas_worker_stops(
    tmp_path, monkeypatch, cancel_count
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:save")
    owner = threading.get_ident()
    entered, release = threading.Event(), threading.Event()

    def missing(*args):
        raise FileNotFoundError("dentry lost")

    def fix(parent):
        assert threading.get_ident() != owner, "recovery ran on event loop"
        entered.set()
        assert release.wait(3), "test did not release recovery"
        return True

    monkeypatch.setattr(backend, "_write_atomic_sync", missing)
    monkeypatch.setattr(backend, "_fix_directory_permissions_with_doas", fix)
    task = asyncio.create_task(
        backend._save_encrypted_file(path, {"cert_pin:save": "new"})
    )
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        for _ in range(cancel_count):
            task.cancel()
            await asyncio.sleep(0.01)
        assert not task.done()
        lock = await backend._get_file_lock(path)
        assert lock.locked()
    finally:
        release.set()
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    assert task.cancelled()
    assert not lock.locked()


async def test_recovery_failure_clears_stale_directory_success_marker(
    tmp_path, monkeypatch
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:save")
    backend._recovered_dirs.add(str(path.parent))
    vanished = False
    exists = Path.exists

    def missing(*args):
        nonlocal vanished
        vanished = True
        raise FileNotFoundError("dentry lost")

    def checked_exists(target):
        return False if vanished and target == path.parent else exists(target)

    monkeypatch.setattr(backend, "_write_atomic_sync", missing)
    monkeypatch.setattr(
        backend, "_fix_directory_permissions_with_doas", lambda _: False
    )
    monkeypatch.setattr(Path, "exists", checked_exists)
    assert await backend._save_encrypted_file(path, {"cert_pin:save": "new"}) is False
    assert str(path.parent) not in backend._recovered_dirs


async def test_failed_recovery_removes_its_last_spool_payload(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:save"
    assert await backend.set(key, "old")
    path = backend._get_file_path(key)
    before = path.read_bytes()

    def missing(temp, target, payload):
        temp.write_bytes(payload)
        raise FileNotFoundError("target disappeared")

    monkeypatch.setattr(backend, "_write_atomic_sync", missing)
    monkeypatch.setattr(backend, "_fix_directory_permissions_with_doas", lambda _: True)
    assert await backend._save_encrypted_file(path, {key: "new"}) is False
    assert path.read_bytes() == before
    assert list(backend.spool_dir.iterdir()) == []
