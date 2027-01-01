import asyncio
import threading
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest.mark.parametrize("key", ["roles:index", "role_members:household"])
@pytest.mark.parametrize("separate_instance", [False, True])
@pytest.mark.parametrize(
    "first,member,second,peer_member,expected",
    [
        ("sadd", "c", "sadd", "d", {"a", "b", "c", "d"}),
        ("srem", "a", "srem", "b", set()),
        ("sadd", "c", "srem", "a", {"b", "c"}),
        ("srem", "a", "sadd", "c", {"b", "c"}),
    ],
)
async def test_concurrent_mutations_do_not_lose_members_or_restore_removed_members(
    tmp_path,
    monkeypatch,
    key,
    separate_instance,
    first,
    member,
    second,
    peer_member,
    expected,
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    peer = EncryptedFileBackend(data_dir=tmp_path) if separate_instance else backend
    assert await backend.set(key, ["a", "b"])
    entered, release = threading.Event(), threading.Event()
    original = backend._read_decrypt_file_sync

    def paused_read(path):
        data = original(path)
        entered.set()
        assert release.wait(3), "test did not release set reader"
        return data

    monkeypatch.setattr(backend, "_read_decrypt_file_sync", paused_read)
    task = asyncio.create_task(getattr(backend, first)(key, member))
    other = None
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        other = asyncio.create_task(getattr(peer, second)(key, peer_member))
        await asyncio.sleep(0.03)
        assert not other.done()
    finally:
        release.set()
        assert await asyncio.wait_for(task, 3) == 1
        if other is not None:
            assert await asyncio.wait_for(other, 3) == 1
    assert await backend.smembers(key) == expected


@pytest.mark.parametrize("operation,member", [("sadd", "new"), ("srem", "old")])
async def test_mutation_preserves_deadline_and_neighbor(tmp_path, operation, member):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "role_members:household"
    path = backend._get_file_path(key)
    deadline = datetime.now(UTC).timestamp() + 3600
    assert await backend._save_encrypted_file(
        path, {key: ["old"], f"{key}:expires": deadline, "neighbor": "keep"}
    )
    assert await getattr(backend, operation)(key, member) == 1
    data = await backend._load_encrypted_file(path)
    assert data[f"{key}:expires"] == deadline
    assert data["neighbor"] == "keep"


@pytest.mark.parametrize("operation,member", [("sadd", "old"), ("srem", "missing")])
async def test_noop_does_not_reencrypt_set(tmp_path, operation, member):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "roles:index"
    assert await backend.set(key, ["old"])
    path = backend._get_file_path(key)
    before = path.read_bytes()
    assert await getattr(backend, operation)(key, member) == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize("operation,member", [("sadd", "new"), ("srem", "old")])
async def test_rejected_write_does_not_report_membership_change(
    tmp_path, monkeypatch, operation, member
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "roles:index"
    assert await backend.set(key, ["old"])
    path = backend._get_file_path(key)
    before = path.read_bytes()
    monkeypatch.setattr(
        backend, "_save_encrypted_file_unlocked", AsyncMock(return_value=False)
    )
    assert await getattr(backend, operation)(key, member) == 0
    assert path.read_bytes() == before


@pytest.mark.parametrize("operation", ["sadd", "srem"])
@pytest.mark.parametrize("payload", [b"", b"not authenticated"])
async def test_unreadable_set_is_not_overwritten_or_quarantined(
    tmp_path, operation, payload
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "roles:index"
    path = backend._get_file_path(key)
    path.write_bytes(payload)
    assert await getattr(backend, operation)(key, "x") == 0
    assert path.read_bytes() == payload
    assert not path.with_suffix(".enc.bak").exists()


@pytest.mark.parametrize("operation", ["sadd", "srem"])
@pytest.mark.parametrize("deadline", [True, float("nan")])
async def test_invalid_expiry_never_becomes_permanent(tmp_path, operation, deadline):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "roles:index"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(
        path, {key: ["old"], f"{key}:expires": deadline}
    )
    before = path.read_bytes()
    assert (
        await getattr(backend, operation)(key, "old" if operation == "srem" else "new")
        == 0
    )
    assert path.read_bytes() == before


@pytest.mark.parametrize("operation", ["sadd", "srem"])
async def test_expired_set_never_resurrects_old_members(tmp_path, operation):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "roles:index"
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(
        path, {key: ["old"], f"{key}:expires": 1.0}
    )
    assert await getattr(backend, operation)(key, "new") == (
        1 if operation == "sadd" else 0
    )
    assert await backend.smembers(key) == ({"new"} if operation == "sadd" else set())


@pytest.mark.parametrize("operation", ["sadd", "srem"])
async def test_symlink_set_is_preserved(tmp_path, operation):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "roles:index"
    path = backend._get_file_path(key)
    target = tmp_path / "target"
    target.write_text("preserve")
    path.symlink_to(target)
    assert await getattr(backend, operation)(key, "x") == 0
    assert path.is_symlink()
    assert target.read_text() == "preserve"
