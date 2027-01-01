from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.database import UnifiedDatabase


def _make_manager(*, redis_available: bool, redis_scan, file_keys):
    manager = UnifiedDatabase()
    manager.redis_backend = MagicMock()
    manager.redis_backend.scan = AsyncMock(side_effect=redis_scan)
    manager.file_backend = MagicMock()
    manager.file_backend.keys = AsyncMock(return_value=list(file_keys))
    manager._should_attempt_redis = AsyncMock(return_value=redis_available)
    manager._record_redis_success = AsyncMock()
    manager._record_redis_failure = AsyncMock()
    return manager


@pytest.mark.asyncio
async def test_completed_redis_scan_returns_zero_and_skips_file_backend():
    manager = _make_manager(
        redis_available=True,
        redis_scan=[(0, ["dns:conditional:activation:a"])],
        file_keys=[f"file:key:{i}" for i in range(250)],
    )

    cursor, keys = await manager.scan(cursor=0, match="dns:conditional:activation:*")

    assert cursor == 0
    assert keys == ["dns:conditional:activation:a"]
    manager.file_backend.keys.assert_not_awaited()


@pytest.mark.asyncio
async def test_partial_redis_scan_returns_redis_cursor_verbatim():
    manager = _make_manager(
        redis_available=True,
        redis_scan=[(4096, ["k1"])],
        file_keys=["file:key"],
    )

    cursor, keys = await manager.scan(cursor=0, match="*")

    assert (cursor, keys) == (4096, ["k1"])
    manager.file_backend.keys.assert_not_awaited()


@pytest.mark.asyncio
async def test_scan_and_load_style_loop_terminates_when_redis_completes():
    manager = _make_manager(
        redis_available=True,
        redis_scan=[(8192, ["k1"]), (0, ["k2"])],
        file_keys=[f"file:key:{i}" for i in range(250)],
    )

    seen: list[str] = []
    cursor = 0
    for _ in range(10):
        cursor, batch = await manager.scan(cursor=cursor, match="*")
        seen.extend(batch)
        if cursor == 0:
            break
    else:  # pragma: no cover
        pytest.fail("scan loop did not terminate")

    assert seen == ["k1", "k2"]


@pytest.mark.asyncio
async def test_file_fallback_paginates_in_its_own_cursor_space():
    manager = _make_manager(
        redis_available=False,
        redis_scan=[],
        file_keys=[f"file:key:{i}" for i in range(250)],
    )

    seen: list[str] = []
    cursor = 0
    for _ in range(10):
        cursor, batch = await manager.scan(cursor=cursor, match="*", count=100)
        seen.extend(batch)
        if cursor == 0:
            break
    else:  # pragma: no cover
        pytest.fail("file-backend scan loop did not terminate")

    assert len(seen) == 250


@pytest.mark.asyncio
async def test_redis_failure_falls_back_to_file_backend():
    manager = _make_manager(
        redis_available=True,
        redis_scan=ConnectionError("redis down"),
        file_keys=["file:key:0"],
    )

    cursor, keys = await manager.scan(cursor=0, match="*")

    assert cursor == 0
    assert keys == ["file:key:0"]
    manager._record_redis_failure.assert_awaited()
