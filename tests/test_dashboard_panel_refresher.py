#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import importlib

import pytest
import pytest_asyncio


@pytest_asyncio.fixture(autouse=True)
async def _patch_db(monkeypatch, mock_db):
    advanced_cache_module = importlib.import_module("api.cache.advanced_cache")
    database_module = importlib.import_module("api.core.database")
    refresher_module = importlib.import_module("api.admin.dashboard_panel_refresher")

    monkeypatch.setattr(database_module, "db", mock_db)
    monkeypatch.setattr(advanced_cache_module, "db", mock_db)
    monkeypatch.setattr(refresher_module, "db", mock_db)

    pwa_module = importlib.import_module("api.admin.pwa")
    pwa_module._HEAVY_PANEL_INFLIGHT.clear()
    pwa_module._PANEL_WARM_TASKS.clear()

    yield mock_db

    from api.cache.advanced_cache import advanced_cache as _ac

    _ac.memory_cache.clear()
    _ac.current_memory_size = 0
    _ac.access_order.clear()
    pwa_module._HEAVY_PANEL_INFLIGHT.clear()
    pwa_module._PANEL_WARM_TASKS.clear()


def test_placeholder_shapes_match_frontend_contract():
    from api.admin import pwa

    assert pwa._heavy_panel_placeholder("crypto_summary") == {
        "pqc_verdict": "PENDING",
        "unavailable": False,
    }
    assert pwa._heavy_panel_placeholder("router_status") == "unknown"
    assert pwa._heavy_panel_placeholder("internet_connectivity") == {
        "status": "unknown",
        "unavailable": True,
    }
    assert pwa._heavy_panel_placeholder("system_info") == {}
    assert pwa._heavy_panel_placeholder("health_checks") == {}
    a = pwa._heavy_panel_placeholder("crypto_summary")
    a["pqc_verdict"] = "MUTATED"
    assert pwa._heavy_panel_placeholder("crypto_summary")["pqc_verdict"] == "PENDING"


@pytest.mark.asyncio
@pytest.mark.parametrize("panel", ["internet_connectivity", "health_checks"])
async def test_internet_probe_staleness_is_preserved_without_mutating_cache(
    monkeypatch,
    panel,
):
    from api.admin import pwa
    from api.cache.advanced_cache import CacheRead, advanced_cache

    original = {"status": "online", "dns_ok": True, "https_ok": True}

    async def read(*args, **kwargs):
        return CacheRead(value=original, hit=True, stale=True, age_sec=110)

    monkeypatch.setattr(advanced_cache, "get_with_meta", read)
    pwa._HEAVY_PANEL_INFLIGHT.add(panel)
    result = await pwa.get_panel_or_placeholder(panel)
    assert result["_stale"] is True
    assert result["_age_seconds"] == 110
    assert "_stale" not in original


@pytest.mark.asyncio
async def test_compute_and_cache_panel_writes_shared_key(monkeypatch):
    from api.admin import pwa
    from api.cache.advanced_cache import advanced_cache

    async def _fake_compute(name: str):
        return {"computed": name}

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _fake_compute)

    result = await pwa.compute_and_cache_panel("system_info")
    assert result == {"computed": "system_info"}

    cached = await advanced_cache.get("cache:admin:dashboard:panel:system_info")
    assert cached == {"computed": "system_info"}


@pytest.mark.asyncio
async def test_compute_and_cache_panel_inflight_guard_is_noop(monkeypatch):
    from api.admin import pwa

    calls = {"n": 0}

    async def _fake_compute(name: str):
        calls["n"] += 1
        return {"computed": name}

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _fake_compute)

    pwa._HEAVY_PANEL_INFLIGHT.add("crypto_summary")
    result = await pwa.compute_and_cache_panel("crypto_summary")
    assert result is None
    assert calls["n"] == 0


@pytest.mark.asyncio
async def test_get_panel_or_placeholder_returns_cached_value(monkeypatch):
    from api.admin import pwa
    from api.cache.advanced_cache import advanced_cache

    await advanced_cache.set(
        "cache:admin:dashboard:panel:crypto_summary",
        {"pqc_verdict": "ACTIVE"},
        ttl=90,
    )

    async def _should_not_compute(name: str):  # pragma: no cover
        raise AssertionError("compute must not run on a cache hit")

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _should_not_compute)

    value = await pwa.get_panel_or_placeholder("crypto_summary")
    assert value == {"pqc_verdict": "ACTIVE"}


@pytest.mark.asyncio
async def test_get_panel_or_placeholder_miss_returns_placeholder_and_warms(
    monkeypatch,
):
    from api.admin import pwa

    computed = {"name": None}

    async def _fake_compute(name: str):
        computed["name"] = name
        return {"computed": name}

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _fake_compute)

    value = await pwa.get_panel_or_placeholder("router_status")
    assert value == "unknown"

    for _ in range(10):
        await asyncio.sleep(0)
        if computed["name"] is not None:
            break
    assert computed["name"] == "router_status"


@pytest.mark.asyncio
async def test_refresh_heavy_panels_skips_without_active_admin(monkeypatch):
    from api.admin import dashboard_panel_refresher, pwa

    calls = {"n": 0}

    async def _capture(name: str):
        calls["n"] += 1

    monkeypatch.setattr(pwa, "compute_and_cache_panel", _capture)

    await dashboard_panel_refresher.refresh_heavy_panels()
    assert calls["n"] == 0


@pytest.mark.asyncio
async def test_refresh_heavy_panels_force_runs_all_panels(monkeypatch):
    from api.admin import dashboard_panel_refresher, pwa

    seen: list[str] = []

    async def _capture(name: str):
        seen.append(name)

    monkeypatch.setattr(pwa, "compute_and_cache_panel", _capture)

    await dashboard_panel_refresher.refresh_heavy_panels(force=True)
    assert sorted(seen) == sorted(pwa.HEAVY_PANEL_NAMES)


@pytest.mark.asyncio
async def test_refresh_heavy_panels_runs_when_admin_present(monkeypatch, mock_db):
    from api.admin import dashboard_panel_refresher, pwa

    await mock_db.sadd("admin:active_last_5min", "alice")

    seen: list[str] = []

    async def _capture(name: str):
        seen.append(name)

    monkeypatch.setattr(pwa, "compute_and_cache_panel", _capture)

    await dashboard_panel_refresher.refresh_heavy_panels()
    assert sorted(seen) == sorted(pwa.HEAVY_PANEL_NAMES)


@pytest.mark.asyncio
async def test_refresh_heavy_panels_one_wedged_panel_does_not_block_others(
    monkeypatch,
):
    from api.admin import dashboard_panel_refresher, pwa

    monkeypatch.setattr(
        dashboard_panel_refresher, "panel_refresh_timeout_seconds", lambda: 0.1
    )

    completed: list[str] = []
    wedged = pwa.HEAVY_PANEL_NAMES[0]

    async def _maybe_hang(name: str):
        if name == wedged:
            await asyncio.sleep(10)
        completed.append(name)

    monkeypatch.setattr(pwa, "compute_and_cache_panel", _maybe_hang)

    await dashboard_panel_refresher.refresh_heavy_panels(force=True)

    assert wedged not in completed
    assert sorted(completed) == sorted(n for n in pwa.HEAVY_PANEL_NAMES if n != wedged)
