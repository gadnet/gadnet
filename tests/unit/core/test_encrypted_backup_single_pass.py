from __future__ import annotations

import asyncio
import gzip
import json
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core.database import UnifiedDatabase
from api.core.database_keys import DatabaseKeys


def _manager() -> UnifiedDatabase:
    mgr = UnifiedDatabase.__new__(UnifiedDatabase)
    mgr.file_backend = _FileSnapshots({})
    return mgr


class _FileSnapshots:
    def __init__(self, values):
        self.values = values
        self.reads = []

    async def get_with_expiry(self, key):
        self.reads.append(key)
        return self.values[key], None

    async def keys(self, *_args):
        raise AssertionError("second keyspace walk")


def _config(tmp_path):
    return SimpleNamespace(
        database=SimpleNamespace(BACKUP_DIR=str(tmp_path), BACKUP_RETENTION_DAYS=30),
        security=SimpleNamespace(ENCRYPT_REDIS_DATA=True, ENCRYPTION_KEY="k" * 32),
    )


class _Crypto:

    calls_from_loop_thread = 0

    @staticmethod
    def encrypt_data(plaintext: str, key: str) -> str:
        loop_thread = _Crypto._loop_thread
        import threading

        if threading.current_thread() is loop_thread:
            _Crypto.calls_from_loop_thread += 1
        return plaintext

    _loop_thread = None


@pytest.mark.asyncio
async def test_given_data_is_archived_without_a_second_keyspace_walk(tmp_path):
    import threading

    _Crypto._loop_thread = threading.current_thread()
    _Crypto.calls_from_loop_thread = 0
    mgr = _manager()

    async def _keys_must_not_run(*_a, **_k):
        raise AssertionError("second keyspace walk")

    mgr.keys = _keys_must_not_run
    mgr.get = _keys_must_not_run

    data = {f"key:{i}": {"n": i} for i in range(200)}
    mgr.file_backend.values = data
    with (
        patch("api.core.database.get_config", return_value=_config(tmp_path)),
        patch("api.core.database.CryptoUtils", _Crypto),
    ):
        assert await mgr._create_encrypted_backup(data=data) is True

    archives = list(tmp_path.glob("gadnet_backup_*.json.gz.enc"))
    assert len(archives) == 1
    payload = json.loads(
        gzip.decompress(archives[0].read_bytes().decode().encode("latin-1"))
    )
    assert payload["data"] == data
    assert mgr.file_backend.reads == list(data)
    assert (
        _Crypto.calls_from_loop_thread == 0
    ), "serialise/encrypt ran on the event loop thread"


@pytest.mark.asyncio
async def test_loop_keeps_running_while_the_archive_is_built(tmp_path):
    mgr = _manager()
    ticks = 0

    async def _ticker():
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.005)

    slow_data = {f"key:{i}": "x" * 2000 for i in range(3000)}
    mgr.file_backend.values = slow_data
    task = asyncio.create_task(_ticker())
    try:
        with (
            patch("api.core.database.get_config", return_value=_config(tmp_path)),
            patch("api.core.database.CryptoUtils", _Crypto),
        ):
            assert await mgr._create_encrypted_backup(data=slow_data) is True
    finally:
        task.cancel()
    assert ticks > 2, "the event loop was starved while the backup was built"


@pytest.mark.asyncio
async def test_backup_to_file_hands_its_values_to_the_archive():
    mgr = _manager()
    store = {"users:1": {"name": "a"}, "session:2": {"t": 1}}

    class _Redis:
        client = object()

        async def keys(self, pattern):
            return list(store)

        async def get(self, key):
            return store[key]

    class _File:
        async def set(self, key, value):
            return True

    mgr.redis_backend = _Redis()
    mgr.file_backend = _File()

    async def _ok():
        return True

    mgr._verify_redis_data_integrity = _ok
    seen: dict = {}

    async def _capture(data=None):
        seen["data"] = data
        return True

    mgr._create_encrypted_backup = _capture
    assert await mgr.backup_to_file() is True
    assert seen["data"] == {"users:1": store["users:1"]}


@pytest.mark.parametrize("existing", ["old", "new", "empty", "symlink", "future"])
async def test_lifecycle_deduplicates_archives_while_mirroring_each_time(
    tmp_path, existing
):
    mgr = _manager()
    mgr._backup_archive_lock = asyncio.Lock()
    mgr.redis_backend = SimpleNamespace(client=object())
    mgr._verify_redis_data_integrity = AsyncMock(return_value=True)
    mgr._mirror_backup_records = AsyncMock(
        return_value=(1, [], {"users:1": "value"}, {})
    )
    config = _config(tmp_path)
    config.database.BACKUP_LIFECYCLE_MIN_INTERVAL_HOURS = 24
    before = tmp_path / "gadnet_backup_20261206_010000.json.gz.enc"
    if existing == "symlink":
        target = tmp_path / "unrelated.enc"
        target.write_bytes(b"existing")
        before.symlink_to(target)
    else:
        before.write_bytes(b"" if existing == "empty" else b"existing")
        modified = time.time() + {"old": -90000, "future": 60}.get(existing, 0)
        os.utime(before, (modified, modified))

    async def publish(**_kwargs):
        (tmp_path / "gadnet_backup_20261206_020000.json.gz.enc").write_bytes(b"next")
        return True

    mgr._create_encrypted_backup = AsyncMock(side_effect=publish)
    with patch("api.core.database.get_config", return_value=config):
        outcomes = await asyncio.gather(
            mgr.backup_to_file(archive_if_due=True),
            mgr.backup_to_file(archive_if_due=True),
        )
        assert outcomes == [True, True]
        assert mgr._mirror_backup_records.await_count == 2
        expected = 0 if existing == "new" else 1
        assert mgr._create_encrypted_backup.await_count == expected

        assert await mgr.backup_to_file() is True
        assert mgr._create_encrypted_backup.await_count == expected + 1
        assert mgr._mirror_backup_records.await_count == 3
    assert before.exists()


def test_encrypted_backup_replace_failure_preserves_previous_archive(tmp_path):
    from api.core.database import _publish_encrypted_backup

    path = tmp_path / "gadnet_backup_fixture.json.gz.enc"
    _publish_encrypted_backup(path, b"previous")
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600

    with (
        patch("api.core.database.os.replace", side_effect=OSError("cannot publish")),
        pytest.raises(OSError, match="cannot publish"),
    ):
        _publish_encrypted_backup(path, b"next")

    assert path.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [path]


async def test_dns_archive_preserves_custom_domains_and_refetch_configuration(tmp_path):
    source_key = DatabaseKeys.dns_list_source_key("feed")
    category_source_key = DatabaseKeys.dns_category_source_key("category-feed")
    pinned = "a" * 64
    sources = {
        source_key: {
            "enabled": True,
            "url": "https://example.test/blocked",
            "expected_sha256": pinned,
            "last_refresh": "previous",
            "last_attempt": "attempt",
            "domain_count": 123,
        },
        category_source_key: {
            "enabled": False,
            "source_url": "https://example.test/category",
            "last_refresh": "previous",
        },
    }
    cached = {
        DatabaseKeys.dns_source_domains_key("feed"): ["example.test"],
        DatabaseKeys.dns_source_allow_key("feed"): ["allow.example.test"],
        DatabaseKeys.dns_category_domains_key("malware", "category-feed"): [
            "bad.example.test"
        ],
    }
    custom = {
        DatabaseKeys.dns_custom_domain_key("mine"): {"domain": "mine.example.test"},
        DatabaseKeys.dns_custom_list_domains_key("mine"): ["other.example.test"],
        DatabaseKeys.dns_device_override_key("device"): {
            "blocked_domains": ["device.example.test"]
        },
    }
    original = {**sources, **cached, **custom}
    mgr = _manager()
    mgr.file_backend.values = original
    crypto = SimpleNamespace(encrypt_data=lambda data, key: data)
    with (
        patch("api.core.database.get_config", return_value=_config(tmp_path)),
        patch("api.core.database.CryptoUtils", crypto),
    ):
        assert await mgr._create_encrypted_backup(data=original)
    path = next(tmp_path.glob("gadnet_backup_*.json.gz.enc"))
    archive = json.loads(
        gzip.decompress(path.read_bytes().decode("utf-8").encode("latin-1"))
    )
    expected = {
        source_key: {
            **sources[source_key],
            "last_refresh": None,
            "last_attempt": None,
            "last_error": None,
        },
        category_source_key: {
            **sources[category_source_key],
            "last_refresh": None,
            "last_error": None,
        },
        **custom,
    }
    assert archive["data"] == expected
    assert archive["expires_at"] == dict.fromkeys(expected)
    assert sources[source_key]["last_refresh"] == "previous"
    assert not (set(cached) & set(mgr.file_backend.reads))

    mgr.set = AsyncMock(return_value=True)
    assert await mgr._restore_archive_records(original, dict.fromkeys(original)) == (
        len(expected),
        0,
    )
    assert dict(call.args for call in mgr.set.await_args_list) == expected
