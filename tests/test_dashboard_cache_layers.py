#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import importlib
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio


@pytest_asyncio.fixture(autouse=True)
async def _patch_db(monkeypatch, mock_db):
    advanced_cache_module = importlib.import_module("api.cache.advanced_cache")
    database_module = importlib.import_module("api.core.database")
    prewarm_module = importlib.import_module("api.admin.dashboard_prewarm")
    pwa_module = importlib.import_module("api.admin.pwa")

    monkeypatch.setattr(database_module, "db", mock_db)
    monkeypatch.setattr(advanced_cache_module, "db", mock_db)
    monkeypatch.setattr(prewarm_module, "db", mock_db)
    yield mock_db
    from api.cache.advanced_cache import advanced_cache as _ac

    _ac.memory_cache.clear()
    _ac.current_memory_size = 0
    _ac.access_order.clear()


@pytest.mark.asyncio
async def test_get_or_compute_returns_cached_value_without_calling_fn():
    from api.cache.advanced_cache import advanced_cache

    await advanced_cache.set("test:goc:hit", "pre-cached-value", ttl=60)

    compute = AsyncMock(return_value="freshly-computed")
    result = await advanced_cache.get_or_compute(
        key="test:goc:hit",
        compute_fn=compute,
        ttl=60,
    )
    assert result == "pre-cached-value"
    compute.assert_not_called()


@pytest.mark.asyncio
async def test_get_or_compute_calls_fn_on_miss_and_caches_result():
    from api.cache.advanced_cache import advanced_cache

    compute = AsyncMock(return_value={"answer": 42})
    result = await advanced_cache.get_or_compute(
        key="test:goc:miss",
        compute_fn=compute,
        ttl=60,
    )
    assert result == {"answer": 42}
    compute.assert_awaited_once()

    compute.reset_mock()
    result2 = await advanced_cache.get_or_compute(
        key="test:goc:miss",
        compute_fn=compute,
        ttl=60,
    )
    assert result2 == {"answer": 42}
    compute.assert_not_called()


@pytest.mark.asyncio
async def test_get_or_compute_does_not_cache_none_result():
    from api.cache.advanced_cache import advanced_cache

    compute_none = AsyncMock(return_value=None)
    result = await advanced_cache.get_or_compute(
        key="test:goc:none",
        compute_fn=compute_none,
        ttl=60,
    )
    assert result is None
    compute_none.assert_awaited_once()

    compute_other = AsyncMock(return_value="value")
    result2 = await advanced_cache.get_or_compute(
        key="test:goc:none",
        compute_fn=compute_other,
        ttl=60,
    )
    assert result2 == "value"
    compute_other.assert_awaited_once()


@pytest.mark.asyncio
async def test_invalidate_dashboard_cache_schedules_shared_tag_only(monkeypatch):
    from api.admin import pwa as pwa_module

    captured: list[list[str]] = []

    async def _fake_invalidate(tags):
        captured.append(list(tags))
        return len(tags)

    advanced_cache_module = importlib.import_module("api.cache.advanced_cache")
    monkeypatch.setattr(
        advanced_cache_module.advanced_cache,
        "invalidate_by_tags",
        _fake_invalidate,
    )

    pwa_module.invalidate_dashboard_cache()
    await asyncio.sleep(0)

    assert captured == [["dashboard:shared"]]


@pytest.mark.asyncio
async def test_invalidate_dashboard_cache_with_panels_includes_panel_tags(monkeypatch):
    from api.admin import pwa as pwa_module

    captured: list[list[str]] = []

    async def _fake_invalidate(tags):
        captured.append(list(tags))
        return len(tags)

    advanced_cache_module = importlib.import_module("api.cache.advanced_cache")
    monkeypatch.setattr(
        advanced_cache_module.advanced_cache,
        "invalidate_by_tags",
        _fake_invalidate,
    )

    recomputed: list[str] = []

    async def _fake_compute(name):
        recomputed.append(name)
        return {"fresh": True}

    monkeypatch.setattr(pwa_module, "compute_and_cache_panel", _fake_compute)

    pwa_module.invalidate_dashboard_cache(panels=["device_stats", "health_checks"])
    for _ in range(3):
        await asyncio.sleep(0)

    tags = captured[0]
    assert "dashboard:shared" in tags
    assert "dashboard:device_stats" in tags
    assert "dashboard:health_checks" not in tags
    assert recomputed == ["health_checks"]
    assert captured[-1] == ["dashboard:shared"]
    assert len(captured) == 2


def test_panel_cache_entries_do_not_carry_the_shared_tag():
    import inspect

    from api.admin import dashboard_prewarm
    from api.admin import pwa as pwa_module

    for module in (pwa_module, dashboard_prewarm):
        src = inspect.getsource(module)
        for line in src.splitlines():
            if "tags=[" in line and "dashboard:" in line:
                assert "_DASHBOARD_SHARED_CACHE_TAG" not in line, line


def test_placeholder_detection_covers_every_placeholder_shape():
    from api.admin import pwa as pwa_module

    warm = {
        "crypto_summary": {"pqc_verdict": "ACTIVE"},
        "system_info": {"cpu": {}},
        "health_checks": {"checks": {}},
    }
    assert not pwa_module._payload_has_heavy_placeholder(warm)
    for key in ("system_info", "health_checks"):
        assert pwa_module._payload_has_heavy_placeholder({**warm, key: {}})
    net = pwa_module._heavy_panel_placeholder("internet_connectivity")
    assert pwa_module._payload_has_heavy_placeholder(
        {**warm, "internet_connectivity": net}
    )
    assert not pwa_module._payload_has_heavy_placeholder(
        {**warm, "internet_connectivity": {"status": "offline", "unavailable": False}}
    )
    assert pwa_module._payload_has_heavy_placeholder(
        {
            **warm,
            "crypto_summary": pwa_module._heavy_panel_placeholder("crypto_summary"),
        }
    )


@pytest.mark.asyncio
async def test_websocket_channel_panel_mapping_matches_pwa_panel_names():
    from api.admin.routes.websocket import _DASHBOARD_CHANNEL_PANELS

    valid_panel_names = {
        "device_stats",
        "recent_activity",
        "system_info",
        "health_checks",
        "session_stats",
        "router_status",
        "blocked_today",
        "connection_geography",
        "security_summary",
        "crypto_summary",
        "dns_summary",
        "traffic_summary",
        "admin_device",
    }
    for channel, panels in _DASHBOARD_CHANNEL_PANELS.items():
        for panel in panels:
            assert panel in valid_panel_names, (
                f"channel '{channel}' maps to unknown panel '{panel}' — "
                f"dashboard handler never writes cache:admin:dashboard:panel:{panel}"
            )


@pytest.mark.asyncio
async def test_prewarm_skips_when_no_active_admins(monkeypatch):
    from api.admin import dashboard_prewarm

    invoked = {"count": 0}

    async def _should_not_run(**_):
        invoked["count"] += 1

    import api.admin.pwa as pwa_module

    monkeypatch.setattr(pwa_module, "get_aggregated_dashboard_data", _should_not_run)

    await dashboard_prewarm.prewarm_dashboard()

    assert invoked["count"] == 0


@pytest.mark.asyncio
async def test_prewarm_runs_compute_when_admin_present(mock_db, monkeypatch):
    from api.admin import dashboard_prewarm

    await mock_db.sadd("admin:active_last_5min", "alice")

    invoked = {"count": 0}

    async def _capture(**_):
        invoked["count"] += 1

    import api.admin.pwa as pwa_module

    monkeypatch.setattr(pwa_module, "get_aggregated_dashboard_data", _capture)

    await dashboard_prewarm.prewarm_dashboard()

    assert invoked["count"] == 1


@pytest.mark.asyncio
async def test_make_etag_is_stable_for_identical_payload():
    from api.admin._etag import make_etag

    payload = {
        "device_stats": {"total": 12, "online": 9},
        "system_info": {"cpu": 0.42, "ram": 0.61},
        "_timings": {"device_stats": 4.1, "system_info": 0.3},
    }
    etag_a = make_etag(payload)
    etag_b = make_etag(dict(payload))
    assert etag_a == etag_b
    assert etag_a.startswith('W/"')

    mutated = dict(payload)
    mutated["device_stats"] = {"total": 13, "online": 9}
    assert make_etag(mutated) != etag_a


@pytest.mark.asyncio
async def test_meta_cache_ttl_reads_the_operator_knob():
    from pathlib import Path

    src = Path("router/api/admin/pwa.py").read_text(encoding="utf-8")
    assert '"cache_ttl": 60' not in src, "cache_ttl must not be a literal"
    assert '"cache_ttl": _dashboard_aggregated_ttl_seconds()' in src


@pytest.mark.asyncio
async def test_heavy_panel_serves_last_known_good_instead_of_placeholder():
    from datetime import UTC, datetime, timedelta

    import api.admin.pwa as pwa_module
    from api.cache.advanced_cache import advanced_cache
    from api.core.database import db

    key = "cache:admin:dashboard:panel:crypto_summary"
    await advanced_cache.set(key, {"pqc_verdict": "OK"}, ttl=90, stale_grace_sec=300)

    meta = await db.get(f"cache_meta:{key}")
    meta["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    meta["stale_grace_sec"] = 300
    await db.set(f"cache_meta:{key}", meta)
    if key in advanced_cache.memory_cache:
        await advanced_cache._evict_from_memory(key)

    value = await pwa_module.get_panel_or_placeholder("crypto_summary")
    assert value == {
        "pqc_verdict": "OK"
    }, "a stale panel must serve last-known-good, not the PENDING placeholder"

    for task in list(pwa_module._PANEL_WARM_TASKS):
        task.cancel()
    await asyncio.gather(*list(pwa_module._PANEL_WARM_TASKS), return_exceptions=True)


@pytest.mark.asyncio
async def test_refresh_ahead_probe_treats_stale_as_due():
    from datetime import UTC, datetime, timedelta

    from api.admin import dashboard_prewarm
    from api.admin.pwa import _DASHBOARD_SHARED_DISPLAY_KEY
    from api.cache.advanced_cache import advanced_cache
    from api.core.database import db

    await advanced_cache.set(
        _DASHBOARD_SHARED_DISPLAY_KEY,
        {"data": {"_meta": {"generated_at": datetime.now(UTC).isoformat()}}},
        ttl=60,
        stale_grace_sec=120,
    )
    assert await dashboard_prewarm._shared_cache_due_for_refresh() is False

    meta = await db.get(f"cache_meta:{_DASHBOARD_SHARED_DISPLAY_KEY}")
    meta["expires_at"] = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    meta["stale_grace_sec"] = 120
    await db.set(f"cache_meta:{_DASHBOARD_SHARED_DISPLAY_KEY}", meta)
    if _DASHBOARD_SHARED_DISPLAY_KEY in advanced_cache.memory_cache:
        await advanced_cache._evict_from_memory(_DASHBOARD_SHARED_DISPLAY_KEY)

    assert (
        await dashboard_prewarm._shared_cache_due_for_refresh() is True
    ), "a stale shared payload must read as due-for-refresh, or refresh-ahead dies"
