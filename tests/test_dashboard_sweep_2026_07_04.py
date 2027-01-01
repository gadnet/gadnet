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


@pytest.mark.asyncio
async def test_panel_health_failure_counter_and_threshold():
    from api.admin import pwa

    await pwa._record_panel_health("crypto_summary", ok=False)
    snap = await pwa.get_panel_health_snapshot()
    entry = snap["crypto_summary"]
    assert entry["status"] == "error"
    assert entry["consecutive_failures"] == 1
    assert entry["failed"] is False

    await pwa._record_panel_health("crypto_summary", ok=False)
    snap = await pwa.get_panel_health_snapshot()
    entry = snap["crypto_summary"]
    assert entry["consecutive_failures"] == 2
    assert entry["failed"] is True
    assert entry["last_error_at"] is not None


@pytest.mark.asyncio
async def test_panel_health_success_resets_counter():
    from api.admin import pwa

    await pwa._record_panel_health("router_status", ok=False)
    await pwa._record_panel_health("router_status", ok=False)
    await pwa._record_panel_health("router_status", ok=True)
    snap = await pwa.get_panel_health_snapshot()
    entry = snap["router_status"]
    assert entry["status"] == "ok"
    assert entry["consecutive_failures"] == 0
    assert entry["failed"] is False
    assert entry["last_error_at"] is not None
    assert entry["last_ok_at"] is not None


@pytest.mark.asyncio
async def test_panel_health_snapshot_empty_by_default(mock_db):
    from api.admin import pwa

    await mock_db.set("unrelated:key", 1)
    assert await pwa.get_panel_health_snapshot() == {}


@pytest.mark.asyncio
async def test_compute_and_cache_panel_records_health(monkeypatch):
    from api.admin import pwa

    async def _ok_compute(name: str):
        return {"computed": name}

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _ok_compute)
    await pwa.compute_and_cache_panel("system_info")
    snap = await pwa.get_panel_health_snapshot()
    assert snap["system_info"]["status"] == "ok"

    async def _raise_compute(name: str):
        raise RuntimeError("probe exploded")

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _raise_compute)
    with pytest.raises(RuntimeError):
        await pwa.compute_and_cache_panel("health_checks")
    snap = await pwa.get_panel_health_snapshot()
    assert snap["health_checks"]["status"] == "error"


@pytest.mark.asyncio
async def test_compute_and_cache_panel_unavailable_sentinel_is_failure(monkeypatch):
    from api.admin import pwa

    async def _degraded_compute(name: str):
        return {"pqc_verdict": "UNKNOWN", "unavailable": True}

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _degraded_compute)
    await pwa.compute_and_cache_panel("crypto_summary")
    snap = await pwa.get_panel_health_snapshot()
    assert snap["crypto_summary"]["status"] == "error"


@pytest.mark.asyncio
async def test_refresher_timeout_records_panel_failure(monkeypatch):
    from api.admin import dashboard_panel_refresher, pwa

    monkeypatch.setattr(
        dashboard_panel_refresher, "panel_refresh_timeout_seconds", lambda: 0.05
    )
    wedged = pwa.HEAVY_PANEL_NAMES[0]

    async def _maybe_hang(name: str):
        if name == wedged:
            await asyncio.sleep(10)
        return {"computed": name}

    monkeypatch.setattr(pwa, "_compute_heavy_panel", _maybe_hang)

    await dashboard_panel_refresher.refresh_heavy_panels(force=True)

    snap = await pwa.get_panel_health_snapshot()
    assert snap[wedged]["status"] == "error"
    for name in pwa.HEAVY_PANEL_NAMES[1:]:
        assert snap[name]["status"] == "ok"


def test_failed_auth_series_whitelisted():
    from api.monitoring import metrics_history

    assert "failed_auth" in metrics_history.SERIES


@pytest.mark.asyncio
async def test_sampler_records_failed_auth_from_cached_panel(monkeypatch):
    ac_module = importlib.import_module("api.cache.advanced_cache")
    from api.monitoring import metrics_history
    from api.scheduling import scheduler

    recorded: dict[str, float] = {}

    async def _capture(series: str, value):
        recorded[series] = value

    monkeypatch.setattr(metrics_history, "record", _capture)

    async def _cached_panel(key: str):
        if key == "cache:admin:dashboard:panel:security_summary":
            return {"failed_auth_24h": 7, "blocked_24h": 3}
        return None

    monkeypatch.setattr(ac_module.advanced_cache, "get", _cached_panel)

    await scheduler.sample_metrics_history()
    assert recorded.get("failed_auth") == 7


@pytest.mark.asyncio
async def test_sampler_skips_failed_auth_when_panel_cold(monkeypatch):
    ac_module = importlib.import_module("api.cache.advanced_cache")
    from api.monitoring import metrics_history
    from api.scheduling import scheduler

    recorded: dict[str, float] = {}

    async def _capture(series: str, value):
        recorded[series] = value

    monkeypatch.setattr(metrics_history, "record", _capture)

    async def _cold_panel(key: str):
        return None

    monkeypatch.setattr(ac_module.advanced_cache, "get", _cold_panel)

    await scheduler.sample_metrics_history()
    assert "failed_auth" not in recorded


@pytest.mark.asyncio
async def test_crypto_summary_ships_reduced_handshakes(monkeypatch):
    from api.admin import pwa
    from api.admin.routes import pqc_status as pqc_module

    async def _fake_payload(force_refresh: bool = False):
        return {
            "verdict": "ACTIVE",
            "tls_groups": {"hybrid_pqc_members": ["X25519MLKEM768"]},
            "pq_listener": {"enabled": False},
            "handshakes_24h": {
                "total": 42,
                "window_hours": 24,
                "by_group": {"X25519MLKEM768": 40},
                "hybrid_pqc_count": 40,
                "hybrid_pqc_ratio": 0.952,
                "pq_leaf_served_count": 0,
                "newest_handshake_ts": None,
                "oldest_handshake_ts": None,
                "truncated": False,
            },
        }

    monkeypatch.setattr(pqc_module, "compute_pqc_status_payload", _fake_payload)

    async def _no_certs(warning_days: int = 30):
        return []

    monkeypatch.setattr(pwa, "_get_cert_expiry_soon", _no_certs)

    panel = await pwa._compute_crypto_summary_panel()
    assert panel["handshakes_24h"] == {
        "total": 42,
        "hybrid_pqc_count": 40,
        "hybrid_pqc_ratio": 0.952,
        "pq_leaf_served_count": 0,
    }


@pytest.mark.asyncio
async def test_crypto_summary_handshakes_null_tolerant(monkeypatch):
    from api.admin import pwa
    from api.admin.routes import pqc_status as pqc_module

    async def _fake_payload(force_refresh: bool = False):
        return {
            "verdict": "AWAITING_CLIENTS",
            "tls_groups": {"hybrid_pqc_members": []},
            "pq_listener": {"enabled": False},
            "handshakes_24h": None,
        }

    monkeypatch.setattr(pqc_module, "compute_pqc_status_payload", _fake_payload)

    async def _no_certs(warning_days: int = 30):
        return []

    monkeypatch.setattr(pwa, "_get_cert_expiry_soon", _no_certs)

    panel = await pwa._compute_crypto_summary_panel()
    assert panel["handshakes_24h"] is None


def test_traffic_summary_is_pii_field():
    from api.admin import pwa

    assert "traffic_summary" in pwa._DASHBOARD_PII_FIELDS
    assert "recent_activity" in pwa._DASHBOARD_PII_FIELDS
    assert "health_checks" in pwa._DASHBOARD_PII_FIELDS
