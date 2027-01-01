from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.security import monitor as monitor_mod
from api.security.monitor import (
    SECURITY_MONITOR_HEARTBEAT_KEY,
    SECURITY_MONITOR_HEARTBEAT_TTL_SEC,
    RealTimeSecurityMonitor,
)


@pytest.fixture
def fake_db():
    with patch.object(monitor_mod, "db") as db:
        db.set = AsyncMock()
        db.get = AsyncMock(return_value=None)
        db.delete = AsyncMock()
        yield db


@pytest.mark.asyncio
async def test_start_writes_heartbeat_with_ttl_and_counts(fake_db):
    mon = RealTimeSecurityMonitor()
    mon.blocked_ips = {"192.0.2.1", "192.0.2.2"}
    with (
        patch.object(mon, "_load_blocked_ips", AsyncMock()),
        patch.object(mon, "_initialize_threat_detection", AsyncMock()),
    ):
        await mon.start_monitoring()
        try:
            fake_db.set.assert_awaited_once()
            key, payload = fake_db.set.await_args.args
            assert key == SECURITY_MONITOR_HEARTBEAT_KEY
            assert fake_db.set.await_args.kwargs["expire"] == (
                SECURITY_MONITOR_HEARTBEAT_TTL_SEC
            )
            assert payload["blocked_ips"] == 2
            assert payload["active_threats"] == 0
            assert payload["pid"]
            datetime.fromisoformat(payload["last_beat"])
        finally:
            await mon.stop_monitoring()


@pytest.mark.asyncio
async def test_stop_deletes_heartbeat(fake_db):
    mon = RealTimeSecurityMonitor()
    mon.monitoring_active = True
    await mon.stop_monitoring()
    fake_db.delete.assert_awaited_once_with(SECURITY_MONITOR_HEARTBEAT_KEY)


@pytest.mark.asyncio
async def test_loop_tick_refreshes_heartbeat(fake_db):
    mon = RealTimeSecurityMonitor()
    mon.monitoring_active = True
    ticks = {"n": 0}

    async def fake_sleep(_seconds):
        ticks["n"] += 1
        if ticks["n"] > 1:
            mon.monitoring_active = False

    with (
        patch.object(monitor_mod.asyncio, "sleep", fake_sleep),
        patch.object(mon, "_cleanup_old_threats", AsyncMock()),
        patch.object(mon, "_update_security_metrics", AsyncMock()),
        patch.object(mon, "_cleanup_expired_blocks", AsyncMock()),
    ):
        await asyncio.wait_for(mon._monitoring_loop(), timeout=5)
    assert fake_db.set.await_count == 2
    for call in fake_db.set.await_args_list:
        assert call.args[0] == SECURITY_MONITOR_HEARTBEAT_KEY


@pytest.mark.asyncio
async def test_get_heartbeat_computes_age(fake_db):
    mon = RealTimeSecurityMonitor()
    stamp = (datetime.now(UTC) - timedelta(seconds=42)).isoformat()
    fake_db.get.return_value = {"last_beat": stamp, "active_threats": 1}
    beat = await mon.get_heartbeat()
    assert beat is not None
    assert 41 <= beat["age_sec"] <= 60
    assert beat["active_threats"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("stored", [None, "garbage", {"last_beat": "not-a-date"}])
async def test_get_heartbeat_rejects_bad_values(fake_db, stored):
    fake_db.get.return_value = stored
    assert await RealTimeSecurityMonitor().get_heartbeat() is None


@pytest.mark.asyncio
async def test_heartbeat_write_failure_does_not_raise(fake_db):
    fake_db.set.side_effect = RuntimeError("redis down")
    await RealTimeSecurityMonitor()._write_heartbeat()
