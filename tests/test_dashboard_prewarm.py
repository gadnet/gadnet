#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest


@pytest.mark.asyncio
async def test_prewarm_aborts_on_timeout_without_raising(monkeypatch):
    from api.admin import dashboard_prewarm, pwa

    monkeypatch.setattr(dashboard_prewarm, "prewarm_timeout_seconds", lambda: 0.1)

    started = {"v": False}

    async def _hang(*args, **kwargs):
        started["v"] = True
        await asyncio.sleep(10)

    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", _hang)

    await dashboard_prewarm.prewarm_dashboard(force=True)
    assert started["v"] is True


@pytest.mark.asyncio
async def test_prewarm_completes_within_budget(monkeypatch):
    from api.admin import dashboard_prewarm, pwa

    monkeypatch.setattr(dashboard_prewarm, "prewarm_timeout_seconds", lambda: 5)

    calls = {"n": 0}

    async def _fast(*args, **kwargs):
        calls["n"] += 1

    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", _fast)

    await dashboard_prewarm.prewarm_dashboard(force=True)
    assert calls["n"] == 1


def test_prewarm_timeout_below_interval_default():
    from api.admin import dashboard_prewarm

    assert (
        dashboard_prewarm.prewarm_timeout_seconds()
        < dashboard_prewarm.prewarm_interval_seconds()
    )


@pytest.mark.asyncio
async def test_prewarm_forces_rebuild_when_cache_due(monkeypatch):
    from api.admin import dashboard_prewarm, pwa

    monkeypatch.setattr(dashboard_prewarm, "_has_active_admin", _async_return(True))
    monkeypatch.setattr(
        dashboard_prewarm, "_shared_cache_due_for_refresh", _async_return(True)
    )

    seen = {}

    async def _capture(*args, **kwargs):
        seen["force"] = getattr(
            kwargs["request"].state, "dashboard_force_rebuild", False
        )

    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", _capture)

    await dashboard_prewarm.prewarm_dashboard(force=False)
    assert seen["force"] is True


@pytest.mark.asyncio
async def test_prewarm_skips_rebuild_when_cache_fresh(monkeypatch):
    from api.admin import dashboard_prewarm, pwa

    monkeypatch.setattr(dashboard_prewarm, "_has_active_admin", _async_return(True))
    monkeypatch.setattr(
        dashboard_prewarm, "_shared_cache_due_for_refresh", _async_return(False)
    )

    seen = {}

    async def _capture(*args, **kwargs):
        seen["force"] = getattr(
            kwargs["request"].state, "dashboard_force_rebuild", False
        )

    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", _capture)

    await dashboard_prewarm.prewarm_dashboard(force=False)
    assert seen["force"] is False


@pytest.mark.asyncio
async def test_admin_prewarm_skips_when_no_active_admin(monkeypatch):
    from api.admin import dashboard_prewarm as dp

    monkeypatch.setattr(dp, "_has_active_admin", _async_return(False))
    called = {"n": 0}

    async def _mark(*a, **k):
        called["n"] += 1

    monkeypatch.setattr(dp, "_prewarm_dashboard_unguarded", _mark)
    monkeypatch.setattr(dp, "_warm_ui_options", _mark)
    monkeypatch.setattr(dp, "_warm_devices", _mark)
    monkeypatch.setattr(dp, "_warm_network_map", _mark)

    await dp.prewarm_admin_datasets(force=False)
    assert called["n"] == 0


@pytest.mark.asyncio
async def test_admin_prewarm_best_effort_runs_all_datasets(monkeypatch):
    from api.admin import dashboard_prewarm as dp

    monkeypatch.setattr(dp, "admin_prewarm_timeout_seconds", lambda: 5)
    ran = []

    async def _ok_dashboard(*a, **k):
        ran.append("dashboard")

    async def _boom():
        raise RuntimeError("ui boom")

    async def _ok_devices():
        ran.append("devices")

    async def _ok_map():
        ran.append("network_map")

    monkeypatch.setattr(dp, "_prewarm_dashboard_unguarded", _ok_dashboard)
    monkeypatch.setattr(dp, "_warm_ui_options", _boom)
    monkeypatch.setattr(dp, "_warm_devices", _ok_devices)
    monkeypatch.setattr(dp, "_warm_network_map", _ok_map)

    await dp.prewarm_admin_datasets(force=True)
    assert ran == ["dashboard", "devices", "network_map"]


@pytest.mark.asyncio
async def test_admin_prewarm_aborts_on_timeout_without_raising(monkeypatch):
    from api.admin import dashboard_prewarm as dp

    monkeypatch.setattr(dp, "admin_prewarm_timeout_seconds", lambda: 0.1)

    async def _hang(*a, **k):
        await asyncio.sleep(10)

    monkeypatch.setattr(dp, "_prewarm_dashboard_unguarded", _hang)
    monkeypatch.setattr(dp, "_warm_ui_options", _hang)
    monkeypatch.setattr(dp, "_warm_devices", _hang)
    monkeypatch.setattr(dp, "_warm_network_map", _hang)

    await dp.prewarm_admin_datasets(force=True)


@pytest.mark.asyncio
async def test_prewarm_on_login_debounced(monkeypatch):
    from types import SimpleNamespace

    from api.admin import dashboard_prewarm as dp

    fake_db = SimpleNamespace(
        exists=_async_return(True),
        set=_async_noop,
        sadd=_async_noop,
        expire=_async_noop,
    )
    monkeypatch.setattr(dp, "db", fake_db)

    warmed = {"n": 0}

    async def _warm(force=False, rebuild_dashboard=False):
        warmed["n"] += 1

    monkeypatch.setattr(dp, "prewarm_admin_datasets", _warm)

    await dp.prewarm_on_login("admin")
    assert warmed["n"] == 0


@pytest.mark.asyncio
async def test_prewarm_on_login_fires_when_not_debounced(monkeypatch):
    from types import SimpleNamespace

    from api.admin import dashboard_prewarm as dp

    fake_db = SimpleNamespace(
        exists=_async_return(False),
        set=_async_noop,
        sadd=_async_noop,
        expire=_async_noop,
    )
    monkeypatch.setattr(dp, "db", fake_db)

    warmed = {"n": 0}

    async def _warm(force=False, rebuild_dashboard=False):
        warmed["n"] += 1

    monkeypatch.setattr(dp, "prewarm_admin_datasets", _warm)

    await dp.prewarm_on_login("admin")
    assert warmed["n"] == 1


@pytest.mark.asyncio
async def test_network_map_due_for_refresh_gate(monkeypatch):
    from datetime import UTC, datetime, timedelta

    from api.admin import dashboard_prewarm as dp
    from api.core import database
    from api.network.ui import network_map

    monkeypatch.setattr(
        network_map.network_map_service, "_network_map_cache_ttl", lambda: 45
    )
    monkeypatch.setattr(dp, "_network_map_refresh_margin_seconds", lambda: 10)

    async def _get_fresh(key):
        ts = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
        return {"timestamp": ts}

    async def _get_stale(key):
        ts = (datetime.now(UTC) - timedelta(seconds=40)).isoformat()
        return {"timestamp": ts}

    async def _get_missing(key):
        return None

    fresh_db = MagicMock()
    fresh_db.get = AsyncMock(side_effect=_get_fresh)
    stale_db = MagicMock()
    stale_db.get = AsyncMock(side_effect=_get_stale)
    missing_db = MagicMock()
    missing_db.get = AsyncMock(side_effect=_get_missing)

    prev = database._db_instance
    try:
        database.set_db(fresh_db)
        assert await dp._network_map_due_for_refresh() is False
        database.set_db(stale_db)
        assert await dp._network_map_due_for_refresh() is True
        database.set_db(missing_db)
        assert await dp._network_map_due_for_refresh() is True
    finally:
        database._db_instance = prev


async def _async_noop(*args, **kwargs):
    return None


def _async_return(value):
    async def _inner(*args, **kwargs):
        return value

    return _inner


@pytest.mark.asyncio
async def test_concurrent_prewarms_do_not_overlap(monkeypatch):
    from api.admin import dashboard_prewarm as dp

    monkeypatch.setattr(dp, "admin_prewarm_timeout_seconds", lambda: 5)
    monkeypatch.setattr(dp, "_has_active_admin", _async_return(True))

    concurrent = {"now": 0, "max": 0}

    async def _tracked(*a, **k):
        concurrent["now"] += 1
        concurrent["max"] = max(concurrent["max"], concurrent["now"])
        await asyncio.sleep(0.05)
        concurrent["now"] -= 1

    monkeypatch.setattr(dp, "_prewarm_dashboard_unguarded", _tracked)
    monkeypatch.setattr(dp, "_warm_ui_options", _tracked)
    monkeypatch.setattr(dp, "_warm_devices", _tracked)
    monkeypatch.setattr(dp, "_warm_network_map", _tracked)

    await asyncio.gather(
        dp.prewarm_admin_datasets(force=True),
        dp.prewarm_admin_datasets(force=True),
        dp.prewarm_dashboard(force=True),
        dp.prewarm_admin_datasets(force=True),
    )

    assert concurrent["max"] == 1, (
        f"prewarm datasets overlapped (max concurrency {concurrent['max']}) — "
        "the shared gate is not holding"
    )


@pytest.mark.asyncio
async def test_prewarm_gate_released_after_timeout(monkeypatch):
    from api.admin import dashboard_prewarm as dp

    monkeypatch.setattr(dp, "admin_prewarm_timeout_seconds", lambda: 0.05)
    monkeypatch.setattr(dp, "_has_active_admin", _async_return(True))

    async def _hang(*a, **k):
        await asyncio.sleep(10)

    monkeypatch.setattr(dp, "_prewarm_dashboard_unguarded", _hang)
    monkeypatch.setattr(dp, "_warm_ui_options", _hang)
    monkeypatch.setattr(dp, "_warm_devices", _hang)
    monkeypatch.setattr(dp, "_warm_network_map", _hang)

    await dp.prewarm_admin_datasets(force=True)
    assert dp._prewarm_in_flight is None, "gate leaked after a timeout abort"

    ran = []

    async def _ok(*a, **k):
        ran.append(1)

    monkeypatch.setattr(dp, "admin_prewarm_timeout_seconds", lambda: 5)
    monkeypatch.setattr(dp, "_prewarm_dashboard_unguarded", _ok)
    monkeypatch.setattr(dp, "_warm_ui_options", _ok)
    monkeypatch.setattr(dp, "_warm_devices", _ok)
    monkeypatch.setattr(dp, "_warm_network_map", _ok)

    await dp.prewarm_admin_datasets(force=True)
    assert ran, "gate stayed shut after an aborted run"


@pytest.mark.asyncio
async def test_prewarm_gate_released_when_exception_escapes(monkeypatch):
    from api.admin import dashboard_prewarm as dp

    monkeypatch.setattr(dp, "_has_active_admin", _async_return(True))

    async def _boom(*a, **k):
        raise BaseException("escapes except-Exception")  # noqa: TRY002

    monkeypatch.setattr(dp, "_prewarm_admin_datasets_unguarded", _boom)

    with pytest.raises(BaseException, match="escapes except-Exception"):
        await dp.prewarm_admin_datasets(force=True)

    assert dp._prewarm_in_flight is None, (
        "gate leaked when an exception escaped the guarded body — the "
        "context manager needs try/finally, not a post-yield assignment"
    )

    async def _hang(*a, **k):
        await asyncio.sleep(10)

    monkeypatch.setattr(dp, "_prewarm_admin_datasets_unguarded", _hang)
    task = asyncio.create_task(dp.prewarm_admin_datasets(force=True))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert dp._prewarm_in_flight is None, "gate leaked after task cancellation"
