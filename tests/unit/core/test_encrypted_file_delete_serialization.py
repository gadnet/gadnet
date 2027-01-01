import asyncio
import threading
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend

KEYS = ["cert_pin:SERIAL", "member_cert_pin:SERIAL", "session:SERIAL"]


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("separate_instance", [False, True])
async def test_delete_preserves_a_queued_neighbor_update(
    tmp_path, monkeypatch, key, separate_instance
):
    deleting = EncryptedFileBackend(data_dir=tmp_path)
    writing = EncryptedFileBackend(data_dir=tmp_path) if separate_instance else deleting
    path = deleting._get_file_path(key)
    neighbor = "neighbor:record"
    monkeypatch.setattr(writing, "_get_file_path", lambda _: path)
    assert await deleting._save_encrypted_file(path, {key: "old", neighbor: "old"})
    entered, release = threading.Event(), threading.Event()
    original = deleting._read_decrypt_file_sync

    def paused_read(p):
        data = original(p)
        entered.set()
        assert release.wait(3), "test did not release the reader"
        return data

    monkeypatch.setattr(deleting, "_read_decrypt_file_sync", paused_read)
    removal = asyncio.create_task(deleting.delete(key))
    writer = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        writer = asyncio.create_task(writing.set(neighbor, "new"))
        await asyncio.sleep(0.03)
        assert not writer.done()
    finally:
        release.set()
        assert await asyncio.wait_for(removal, 3)
        if writer is not None:
            assert await asyncio.wait_for(writer, 3)
    data = await deleting._load_encrypted_file(path)
    assert key not in data
    assert data[neighbor] == "new"


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("separate_instance", [False, True])
async def test_delete_unlink_cannot_remove_a_queued_replacement(
    tmp_path, monkeypatch, key, separate_instance
):
    deleting = EncryptedFileBackend(data_dir=tmp_path)
    writing = EncryptedFileBackend(data_dir=tmp_path) if separate_instance else deleting
    assert await deleting.set(key, {"revision": "old"})
    entered, release = asyncio.Event(), asyncio.Event()
    unlink = deleting._unlink_guarded

    async def paused_unlink(path):
        entered.set()
        await release.wait()
        await unlink(path)

    monkeypatch.setattr(deleting, "_unlink_guarded", paused_unlink)
    removal = asyncio.create_task(deleting.delete(key))
    writer = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        writer = asyncio.create_task(writing.set(key, {"revision": "new"}))
        await asyncio.sleep(0.03)
        assert not writer.done(), "replacement bypassed the delete mutex"
    finally:
        release.set()
        assert await asyncio.wait_for(removal, 3)
        if writer is not None:
            assert await asyncio.wait_for(writer, 3)
    assert await writing.get(key) == {"revision": "new"}


@pytest.mark.parametrize("key", KEYS)
async def test_deleting_absent_member_keeps_other_records(tmp_path, key):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(path, {"neighbor": {"revision": "new"}})
    before = path.read_bytes()
    assert await backend.delete(key) is True
    assert path.read_bytes() == before


@pytest.mark.parametrize("payload", [b"", b"not authenticated ciphertext"])
async def test_delete_preserves_unreadable_file_and_reports_failure(tmp_path, payload):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:SERIAL")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    assert await backend.delete("cert_pin:SERIAL") is False
    assert path.read_bytes() == payload
    assert not path.with_suffix(".enc.bak").exists()


async def test_delete_key_mismatch_never_reports_success(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    assert await backend.set(key, {"revision": "old"})
    path = backend._get_file_path(key)
    before = path.read_bytes()
    backend._key_mismatch_detected = True
    assert await backend.delete(key) is False
    assert path.read_bytes() == before


async def test_delete_rejects_symlink_without_removing_either_entry(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "target"
    target.write_text("preserve")
    path.symlink_to(target)
    assert await backend.delete(key) is False
    assert path.is_symlink()
    assert target.read_text() == "preserve"


async def test_delete_failed_write_does_not_remove_record(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(path, {key: "old", "neighbor": "keep"})
    before = path.read_bytes()
    monkeypatch.setattr(
        backend, "_save_encrypted_file_unlocked", AsyncMock(return_value=False)
    )
    assert await backend.delete(key) is False
    assert path.read_bytes() == before
