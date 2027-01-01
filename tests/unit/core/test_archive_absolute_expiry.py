import asyncio
import copy
import time
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.core.exceptions import StorageError
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


def backend(tmp_path, data):
    obj = object.__new__(EncryptedFileBackend)
    obj._key_mismatch_detected = False
    obj._failed_files = set()
    obj._get_file_path = lambda _: tmp_path / "synthetic.enc"
    obj._load_encrypted_file = AsyncMock(side_effect=lambda _: copy.deepcopy(data))
    obj._load_encrypted_file_unlocked = AsyncMock(
        side_effect=lambda _: copy.deepcopy(data)
    )
    obj._get_file_lock = AsyncMock(return_value=asyncio.Lock())

    async def save(_, value):
        data.clear()
        data.update(value)
        return True

    obj._save_encrypted_file_unlocked = AsyncMock(side_effect=save)
    return obj


async def test_file_absolute_deadline_does_not_drift_during_load(tmp_path):
    data = {}
    obj = backend(tmp_path, data)

    async def load(_):
        await asyncio.sleep(0.05)
        return copy.deepcopy(data)

    obj._load_encrypted_file_unlocked.side_effect = load
    deadline = time.time() + 10
    assert await obj.set("plain:temp", b"synthetic", 10, expire_at=deadline)
    assert data["plain:temp:expires"] == deadline
    assert await obj.get_with_expiry("plain:temp") == (b"synthetic", deadline)


async def test_expiry_passed_during_load_is_not_resurrected(tmp_path):
    data = {}
    obj = backend(tmp_path, data)

    async def load(_):
        await asyncio.sleep(0.05)
        return copy.deepcopy(data)

    obj._load_encrypted_file_unlocked.side_effect = load
    deadline = time.time() + 0.01
    assert await obj.set("plain:temp", b"synthetic", 1, expire_at=deadline)
    assert data["plain:temp:expires"] == deadline
    assert (await obj.get_with_expiry("plain:temp"))[0] is None


@pytest.mark.parametrize("invalid", [True, "tomorrow", -1, float("inf"), float("nan")])
async def test_invalid_snapshot_expiry_is_not_assumed_permanent(tmp_path, invalid):
    obj = backend(tmp_path, {"key": 1, "key:expires": invalid})
    with pytest.raises(StorageError):
        await obj.get_with_expiry("key")


async def test_snapshot_load_failure_is_not_a_successful_empty_backup(tmp_path):
    (tmp_path / "synthetic.enc").write_bytes(b"synthetic")
    obj = backend(tmp_path, {})
    obj._load_encrypted_file.return_value = None
    obj._load_encrypted_file.side_effect = None
    with pytest.raises(StorageError):
        await obj.get_with_expiry("key")
