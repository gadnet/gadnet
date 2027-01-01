from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core.database import RedisBackend, UnifiedDatabase


def manager(replies, file_keys, *, available=True):
    redis = object.__new__(RedisBackend)
    redis.client = SimpleNamespace(scan=AsyncMock(side_effect=replies))
    db = object.__new__(UnifiedDatabase)
    db.redis_backend = redis
    db.file_backend = SimpleNamespace(keys=AsyncMock(return_value=file_keys))
    db._should_attempt_redis = AsyncMock(return_value=available)
    db._record_redis_success = AsyncMock()
    db._record_redis_failure = AsyncMock()
    return db


@pytest.mark.asyncio
async def test_real_wrapper_failure_reaches_file_fallback():
    db = manager(ConnectionError("isolated transport failure"), ["rule:a"])
    assert await db.scan(match="rule:*") == (0, ["rule:a"])
    db._record_redis_failure.assert_awaited_once()
    db._record_redis_success.assert_not_awaited()


@pytest.mark.asyncio
async def test_missing_client_reaches_file_fallback():
    db = manager([], ["rule:a"])
    db.redis_backend.client = None
    assert await db.scan(match="rule:*") == (0, ["rule:a"])
    db._record_redis_failure.assert_awaited_once()


@pytest.mark.asyncio
async def test_mid_pass_failure_restarts_files_and_never_reuses_cursor_in_redis():
    file_keys = [f"rule:{i}" for i in range(6)]
    db = manager([(3, [b"redis:one"]), ConnectionError("mid-pass")], file_keys)
    cursor, keys = await db.scan(count=2)
    assert (cursor, keys) == (3, ["redis:one"])
    found = []
    for _ in range(5):
        cursor, keys = await db.scan(cursor, count=2)
        assert len(keys) <= 2
        found.extend(keys)
        if cursor == 0:
            break
        assert cursor < 0
    assert found == file_keys
    assert db.redis_backend.client.scan.await_count == 2
    assert db.file_backend.keys.await_count == 3


@pytest.mark.asyncio
async def test_file_pass_stays_on_files_if_redis_becomes_available():
    file_keys = [f"rule:{i}" for i in range(5)]
    db = manager([(0, [b"redis:new"])], file_keys, available=False)
    cursor, found = await db.scan(count=2)
    db._should_attempt_redis.return_value = True
    while cursor:
        cursor, keys = await db.scan(cursor, count=2)
        found.extend(keys)
    assert found == file_keys
    db.redis_backend.client.scan.assert_not_awaited()
    assert await db.scan(count=2) == (0, ["redis:new"])


@pytest.mark.asyncio
async def test_scan_iter_real_wrapper_failure_keeps_file_records():
    db = manager([(16, [b"rule:a"]), ConnectionError("mid-pass")], ["rule:a", "rule:b"])
    assert [key async for key in db.scan_iter(match="rule:*")] == ["rule:a", "rule:b"]
    db._record_redis_failure.assert_awaited_once()


@pytest.mark.asyncio
async def test_healthy_empty_scan_still_finishes_without_file_work():
    db = manager([(0, [])], ["file:old"])
    assert await db.scan() == (0, [])
    db.file_backend.keys.assert_not_awaited()
    db._record_redis_success.assert_awaited_once()


@pytest.mark.asyncio
async def test_file_read_failure_is_not_reported_as_successful_eof():
    db = manager([], [], available=False)
    db.file_backend.keys.side_effect = OSError("isolated file failure")
    with pytest.raises(OSError, match="isolated file failure"):
        await db.scan()


@pytest.mark.asyncio
async def test_no_available_backend_is_not_reported_as_successful_eof():
    db = manager([], [], available=False)
    db.file_backend = None
    with pytest.raises(ConnectionError, match="No storage backend"):
        await db.scan()
