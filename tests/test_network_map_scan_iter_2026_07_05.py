from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest


def _make_db():
    from api.core.database import UnifiedDatabase

    return UnifiedDatabase()


@pytest.mark.asyncio
class TestScanIter:
    async def test_yields_redis_keys_and_dedupes(self, monkeypatch):
        db = _make_db()
        monkeypatch.setattr(db, "_should_attempt_redis", AsyncMock(return_value=True))
        monkeypatch.setattr(db, "_record_redis_success", AsyncMock())

        pages = [
            (7, ["connection_rule:a", "connection_rule:b"]),
            (0, ["connection_rule:b", "connection_rule:c"]),
        ]
        state = {"i": 0}

        async def fake_scan(cursor, match, count):
            page = pages[state["i"]]
            state["i"] += 1
            return page

        monkeypatch.setattr(db.redis_backend, "scan", fake_scan)

        got = [k async for k in db.scan_iter(match="connection_rule:*")]

        assert got == ["connection_rule:a", "connection_rule:b", "connection_rule:c"]

    async def test_falls_back_to_file_backend_when_redis_down(self, monkeypatch):
        db = _make_db()
        monkeypatch.setattr(db, "_should_attempt_redis", AsyncMock(return_value=False))
        fake_fb = MagicMock()
        fake_fb.keys = AsyncMock(
            return_value=["device_block:AA", "device_block:AA", "device_block:BB"]
        )
        monkeypatch.setattr(db, "file_backend", fake_fb)

        got = [k async for k in db.scan_iter(match="device_block:*")]

        assert got == ["device_block:AA", "device_block:BB"]
        fake_fb.keys.assert_awaited_once_with("device_block:*")

    async def test_redis_scan_error_falls_back_to_file(self, monkeypatch):
        db = _make_db()
        monkeypatch.setattr(db, "_should_attempt_redis", AsyncMock(return_value=True))
        monkeypatch.setattr(db, "_record_redis_failure", AsyncMock())

        async def boom(cursor, match, count):
            raise RuntimeError("redis down")

        monkeypatch.setattr(db.redis_backend, "scan", boom)
        fake_fb = MagicMock()
        fake_fb.keys = AsyncMock(return_value=["connection_rule:x"])
        monkeypatch.setattr(db, "file_backend", fake_fb)

        got = [k async for k in db.scan_iter(match="connection_rule:*")]

        assert got == ["connection_rule:x"]

    async def test_unified_database_exposes_scan_iter(self):
        import inspect

        from api.core.database import UnifiedDatabase

        assert hasattr(UnifiedDatabase, "scan_iter")
        assert inspect.isasyncgenfunction(UnifiedDatabase.scan_iter)


@pytest.mark.asyncio
async def test_get_active_connection_rules_degrades_on_scan_failure(monkeypatch):
    from api.network.ui.network_map import NetworkMapService

    class _FailingDB:
        async def scan_iter(self, match="*", count=100):
            raise RuntimeError("scan boom")
            yield  # pragma: no cover

    monkeypatch.setattr("api.network.ui.network_map.db", _FailingDB())

    result = await NetworkMapService()._get_active_connection_rules()

    assert result == []
