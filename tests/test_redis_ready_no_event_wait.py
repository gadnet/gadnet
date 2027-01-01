from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from api.startup.lifespan import _start_redis_service


@pytest.mark.asyncio
async def test_start_redis_service_polls_without_event_wait(monkeypatch):
    from api.core import database

    fake_db = MagicMock()
    fake_db.ping = AsyncMock(return_value=True)
    monkeypatch.setattr(database, "db", fake_db, raising=False)

    event_bus = MagicMock()
    event_bus.emit = AsyncMock()
    event_bus.wait_for = AsyncMock(
        side_effect=AssertionError("wait_for must not be used — it always times out")
    )

    ready = await _start_redis_service(event_bus, timeout=30)

    assert ready is True
    event_bus.wait_for.assert_not_called()
    event_bus.emit.assert_awaited_once_with(
        "service.redis.ready", {"status": "running"}
    )


@pytest.mark.asyncio
async def test_start_redis_service_returns_false_when_never_ready(monkeypatch):
    from api.core import database

    fake_db = MagicMock()
    fake_db.ping = AsyncMock(return_value=False)
    monkeypatch.setattr(database, "db", fake_db, raising=False)

    event_bus = MagicMock()
    event_bus.emit = AsyncMock()
    event_bus.wait_for = AsyncMock()

    ready = await _start_redis_service(event_bus, timeout=0)

    assert ready is False
    event_bus.emit.assert_not_awaited()
    event_bus.wait_for.assert_not_called()
