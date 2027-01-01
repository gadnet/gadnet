from datetime import UTC, datetime

import pytest

from api.core.exceptions import StorageError
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend

METHODS = ["get", "exists", "get_with_ttl", "ttl_seconds", "batch", "get_with_expiry"]


@pytest.mark.parametrize("key", ["cert_pin:SERIAL", "member_cert_pin:SERIAL"])
@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize(
    "deadline",
    [
        None,
        "future",
        True,
        False,
        float("nan"),
        float("inf"),
        float("-inf"),
        {"at": 9e12},
        10**1000,
    ],
)
async def test_invalid_deadline_is_not_read_as_a_live_or_permanent_record(
    tmp_path, key, method, deadline
):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(
        path, {key: {"username": "boss"}, f"{key}:expires": deadline}
    )
    before = path.read_bytes()
    if method == "get_with_expiry":
        with pytest.raises(StorageError):
            await backend.get_with_expiry(key)
    elif method == "batch":
        async with backend.value_read_batch([key]) as read:
            assert await read(key) == (None, None)
    else:
        result = await getattr(backend, method)(key)
        if method == "exists":
            assert result is False
        elif method == "get_with_ttl":
            assert result == (None, None)
        else:
            assert result is None
    assert path.read_bytes() == before
    assert not path.with_suffix(".enc.bak").exists()


@pytest.mark.parametrize("deadline", ["absent", "future", "past"])
async def test_consistent_valid_deadline_semantics(tmp_path, deadline):
    backend = EncryptedFileBackend(data_dir=tmp_path)
    key = "cert_pin:SERIAL"
    value = {"username": "boss"}
    data = {key: value}
    if deadline != "absent":
        data[f"{key}:expires"] = datetime.now(UTC).timestamp() + (
            3600 if deadline == "future" else -60
        )
    path = backend._get_file_path(key)
    assert await backend._save_encrypted_file(path, data)
    before = path.read_bytes()
    assert await backend.get(key) == (None if deadline == "past" else value)
    assert await backend.exists(key) is (deadline != "past")
    read_value, ttl = await backend.get_with_ttl(key)
    assert read_value == (None if deadline == "past" else value)
    if deadline == "absent":
        assert ttl == -1
    elif deadline == "future":
        assert 3500 < ttl <= 3600
    else:
        assert ttl < 0
    assert path.read_bytes() == before
