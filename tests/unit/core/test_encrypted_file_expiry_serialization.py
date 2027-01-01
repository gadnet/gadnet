import asyncio
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend

KEYS = ["cert_pin:SERIAL", "member_cert_pin:SERIAL", "session:SERIAL"]


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("separate_instance", [False, True])
async def test_cleanup_preserves_a_queued_neighbor_update(
    tmp_path, monkeypatch, key, separate_instance
):
    deleting = EncryptedFileBackend(data_dir=tmp_path)
    writing = EncryptedFileBackend(data_dir=tmp_path) if separate_instance else deleting
    path = deleting._get_file_path(key)
    neighbor = "neighbor:record"
    monkeypatch.setattr(writing, "_get_file_path", lambda _: path)
    assert await deleting._save_encrypted_file(
        path, {key: "old", f"{key}:expires": 1.0, neighbor: "old"}
    )
    entered, release = threading.Event(), threading.Event()
    original = deleting._read_decrypt_file_sync

    def paused_read(p):
        data = original(p)
        entered.set()
        assert release.wait(3), "test did not release the reader"
        return data

    monkeypatch.setattr(deleting, "_read_decrypt_file_sync", paused_read)
    removal = asyncio.create_task(deleting.cleanup_expired_keys())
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
async def test_cleanup_unlink_cannot_remove_a_queued_replacement(
    tmp_path, monkeypatch, key, separate_instance
):
    deleting = EncryptedFileBackend(data_dir=tmp_path)
    writing = EncryptedFileBackend(data_dir=tmp_path) if separate_instance else deleting
    assert await deleting._save_encrypted_file(
        deleting._get_file_path(key), {key: {"revision": "old"}, f"{key}:expires": 1.0}
    )
    entered, release = asyncio.Event(), asyncio.Event()
    unlink = deleting._unlink_guarded

    async def paused_unlink(path, *args):
        entered.set()
        await release.wait()
        await unlink(path, *args)

    monkeypatch.setattr(deleting, "_unlink_guarded", paused_unlink)
    removal = asyncio.create_task(deleting.cleanup_expired_keys())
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
async def test_cleanup_keeps_unexpired_records(tmp_path, key):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(path, {"neighbor": {"revision": "new"}})
    before = path.read_bytes()
    assert await backend.cleanup_expired_keys() == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize("payload", [b"", b"not authenticated ciphertext"])
async def test_cleanup_preserves_unreadable_file(tmp_path, payload):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:SERIAL")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    assert await backend.cleanup_expired_keys() == 0
    assert path.read_bytes() == payload
    assert not path.with_suffix(".enc.bak").exists()


async def test_cleanup_key_mismatch_preserves_ciphertext(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    assert await backend.set(key, {"revision": "old"})
    path = backend._get_file_path(key)
    before = path.read_bytes()
    backend._key_mismatch_detected = True
    assert await backend.cleanup_expired_keys() == 0
    assert path.read_bytes() == before


async def test_cleanup_rejects_symlink_without_removing_either_entry(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    path.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "target"
    target.write_text("preserve")
    path.symlink_to(target)
    assert await backend.cleanup_expired_keys() == 0
    assert path.is_symlink()
    assert target.read_text() == "preserve"


async def test_cleanup_failed_write_is_not_counted(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(
        path, {key: "old", f"{key}:expires": 1.0, "neighbor": "keep"}
    )
    before = path.read_bytes()
    monkeypatch.setattr(
        backend, "_save_encrypted_file_unlocked", AsyncMock(return_value=False)
    )
    assert await backend.cleanup_expired_keys() == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "deadline", [True, False, float("nan"), float("inf"), float("-inf"), "1"]
)
async def test_cleanup_does_not_interpret_invalid_expiry_as_deletion(
    tmp_path, deadline
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(
        path, {key: "keep", f"{key}:expires": deadline}
    )
    before = path.read_bytes()
    assert await backend.cleanup_expired_keys() == 0
    assert path.read_bytes() == before


async def test_cleanup_unlink_failure_is_not_counted(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(
        path, {key: "keep", f"{key}:expires": 1.0}
    )
    before = path.read_bytes()
    monkeypatch.setattr(
        backend, "_unlink_guarded", AsyncMock(side_effect=OSError("denied"))
    )
    assert await backend.cleanup_expired_keys() == 0
    assert path.read_bytes() == before


async def test_cleanup_counts_real_removals_and_keeps_current_deadline(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path("cert_pin:SERIAL")
    future = datetime.now(UTC).timestamp() + 3600
    assert await backend._save_encrypted_file(
        path,
        {
            "expired": "old",
            "expired:expires": 1.0,
            "live": "new",
            "live:expires": future,
            "orphan:expires": 1.0,
        },
    )
    assert await backend.cleanup_expired_keys() == 1
    assert await backend._load_encrypted_file(path) == {
        "live": "new",
        "live:expires": future,
    }
    assert await backend.cleanup_expired_keys() == 0


async def test_cleanup_enumerates_directories_outside_event_loop(tmp_path, monkeypatch):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    for i in range(17):
        key = f"record:{i}"
        assert await backend._save_encrypted_file(
            backend._get_file_path(key), {key: i, f"{key}:expires": 1.0}
        )
    owner = threading.get_ident()
    original = Path.iterdir
    enumerated = []

    def checked_iterdir(path):
        if path == backend.data_dir:
            assert threading.get_ident() != owner, "directory scan blocked event loop"
            enumerated.append(path)
        return original(path)

    monkeypatch.setattr(Path, "iterdir", checked_iterdir)
    assert await backend.cleanup_expired_keys() == 17
    assert enumerated
    assert await backend.cleanup_expired_keys() == 0


def _expired(key: str) -> dict:
    return {key: {"revision": "old"}, f"{key}:expires": 1.0}


async def test_cleanup_keeps_a_file_another_process_just_replaced(
    tmp_path, monkeypatch
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    other = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(path, _expired(key))
    unlink = backend._unlink_guarded

    async def replaced_first(target, *args):
        assert await other._save_encrypted_file_unlocked(
            target, {key: {"revision": "new"}}
        )
        await unlink(target, *args)

    monkeypatch.setattr(backend, "_unlink_guarded", replaced_first)
    assert await backend.cleanup_expired_keys() == 0
    assert await other.get(key) == {"revision": "new"}
    assert list(backend.spool_dir.iterdir()) == []


async def test_budgeted_cleanup_goes_on_where_it_stopped(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    for number in range(20):
        key = f"router_history:{number}"
        assert await backend._save_encrypted_file(
            backend._get_file_path(key), _expired(key)
        )
    removed = [await backend.cleanup_expired_keys(budget_seconds=0) for _ in range(3)]
    assert removed == [8, 8, 4]
    assert backend._expiry_sweep is None or not list(backend._expiry_sweep)


async def test_an_expired_record_is_not_listed_but_is_still_erased(tmp_path):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_ip_binding:device:one"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(path, _expired(key))
    assert await backend.set("cert_ip_binding:device:two", {"a": 1})

    for strict in (False, True):
        listed = await backend.keys("cert_ip_binding:*", strict=strict)
        assert listed == ["cert_ip_binding:device:two"]
    assert await backend.delete_pattern("cert_ip_binding:*") == 2
    assert not path.exists()


async def test_start_leaves_another_process_write_in_the_spool(tmp_path):
    spool = EncryptedFileBackend(data_dir=tmp_path).spool_dir
    young, old = spool / "young.tmp", spool / "old.tmp"
    young.write_bytes(b"x")
    old.write_bytes(b"x")
    os.utime(old, (1, 1))
    EncryptedFileBackend(data_dir=tmp_path)
    assert young.exists() and not old.exists()
