from __future__ import annotations

import asyncio
import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_admin_dash_helpers import FakeDb, install_fake_cache

from api.admin import dashboard_panel_refresher as refresher
from api.admin import dashboard_prewarm as prewarm
from api.admin import pwa


@pytest.fixture
def db(monkeypatch):
    fake = FakeDb()
    monkeypatch.setattr(prewarm, "db", fake)
    monkeypatch.setattr(refresher, "db", fake)
    return fake


async def test_refresher_gated_on_active_admin(db, monkeypatch):
    compute = AsyncMock(return_value={})
    monkeypatch.setattr(pwa, "compute_and_cache_panel", compute)
    await refresher.refresh_heavy_panels()
    compute.assert_not_awaited()

    db.sets[refresher.ACTIVE_ADMINS_SET_KEY] = {"boss"}
    await refresher.refresh_heavy_panels()
    assert [c.args[0] for c in compute.await_args_list] == list(pwa.HEAVY_PANEL_NAMES)


async def test_refresher_force_and_failures(db, monkeypatch):
    record = AsyncMock()
    monkeypatch.setattr(pwa, "_record_panel_health", record)
    monkeypatch.setattr(refresher, "panel_refresh_timeout_seconds", lambda: 0.05)

    async def _compute(name):
        if name == "router_status":
            await asyncio.sleep(1)
        if name == "system_info":
            raise RuntimeError("psutil")
        return {}

    monkeypatch.setattr(pwa, "compute_and_cache_panel", _compute)
    await refresher.refresh_heavy_panels(force=True)
    record.assert_awaited_once_with("router_status", ok=False)


async def test_refresher_active_admin_probe_failure(monkeypatch):
    monkeypatch.setattr(
        refresher, "db", SimpleNamespace(exists=AsyncMock(side_effect=OSError))
    )
    assert await refresher._has_active_admin() is False
    assert refresher.refresh_interval_seconds() > 0
    assert refresher.panel_refresh_timeout_seconds() > 0


async def test_refresher_tick_failure_is_swallowed(monkeypatch):
    def _broken():
        raise RuntimeError("conf")

    monkeypatch.setattr(refresher, "panel_refresh_timeout_seconds", _broken)
    await refresher.refresh_heavy_panels(force=True)


async def test_prewarm_gate_is_exclusive_and_released():
    async with prewarm._prewarm_gate("a") as first:
        async with prewarm._prewarm_gate("b") as second:
            assert (first, second) == (True, False)
    async with prewarm._prewarm_gate("c") as again:
        assert again is True
    assert prewarm._prewarm_in_flight is None


def test_synthetic_user_and_request():
    user = prewarm._build_synthetic_admin_user()
    assert user.username == "__prewarm__" and user.is_admin()
    req = prewarm._build_synthetic_request()
    assert req.url.path == "/admin/api/dashboard/aggregated"
    assert req.headers.get("if-none-match") is None


async def test_prewarm_dashboard_calls_handler(db, monkeypatch):
    handler = AsyncMock()
    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", handler)

    await prewarm.prewarm_dashboard()
    handler.assert_not_awaited()

    await prewarm.prewarm_dashboard(force=True)
    kwargs = handler.await_args.kwargs
    assert kwargs["current_user"].username == "__prewarm__"
    assert kwargs["request"].state.dashboard_force_rebuild is True

    install_fake_cache(monkeypatch).store[pwa._DASHBOARD_SHARED_DISPLAY_KEY] = {
        "data": {"_meta": {"generated_at": datetime.now(UTC).isoformat()}}
    }
    db.sets[prewarm.ACTIVE_ADMINS_SET_KEY] = {"boss"}
    await prewarm.prewarm_dashboard()
    req = handler.await_args.kwargs["request"]
    assert getattr(req.state, "dashboard_force_rebuild", False) is False

    handler.reset_mock()
    async with prewarm._prewarm_gate("other"):
        await prewarm.prewarm_dashboard(force=True)
    handler.assert_not_awaited()


async def test_prewarm_dashboard_timeout_and_error(db, monkeypatch):
    async def _slow(**_kw):
        await asyncio.sleep(1)

    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", _slow)
    monkeypatch.setattr(prewarm, "prewarm_timeout_seconds", lambda: 0.05)
    await prewarm.prewarm_dashboard(force=True)
    assert prewarm._prewarm_in_flight is None

    monkeypatch.setattr(
        pwa, "get_aggregated_dashboard_data", AsyncMock(side_effect=RuntimeError)
    )
    await prewarm.prewarm_dashboard(force=True)
    assert prewarm._prewarm_in_flight is None


async def test_shared_cache_due_for_refresh(monkeypatch):
    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "_dashboard_aggregated_ttl_seconds", lambda: 60)
    monkeypatch.setattr(prewarm, "_prewarm_refresh_margin_seconds", lambda: 20)
    key = pwa._DASHBOARD_SHARED_DISPLAY_KEY

    assert await prewarm._shared_cache_due_for_refresh() is True
    cache.store[key] = {"data": {}}
    assert await prewarm._shared_cache_due_for_refresh() is True
    cache.store[key] = {"data": {"_meta": {"generated_at": "not-a-date"}}}
    assert await prewarm._shared_cache_due_for_refresh() is True
    fresh = datetime.now(UTC).isoformat()
    cache.store[key] = {"data": {"_meta": {"generated_at": fresh}}}
    assert await prewarm._shared_cache_due_for_refresh() is False
    old = (datetime.now(UTC) - timedelta(seconds=45)).isoformat()
    cache.store[key] = {"data": {"_meta": {"generated_at": old}}}
    assert await prewarm._shared_cache_due_for_refresh() is True

    from api.cache.advanced_cache import advanced_cache

    monkeypatch.setattr(advanced_cache, "get", AsyncMock(side_effect=OSError))
    assert await prewarm._shared_cache_due_for_refresh() is True


@pytest.mark.parametrize(
    "entry",
    [
        {"data": "legacy payload"},
        {"data": True},
        {"data": ["legacy payload"]},
        {"data": {"_meta": "legacy metadata"}},
        {"data": {"_meta": True}},
        {"data": {"_meta": ["legacy metadata"]}},
    ],
)
async def test_malformed_shared_cache_requires_refresh(monkeypatch, entry):
    cache = install_fake_cache(monkeypatch)
    cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY] = entry
    assert await prewarm._shared_cache_due_for_refresh() is True


async def test_prewarm_rebuilds_malformed_shared_cache(db, monkeypatch):
    cache = install_fake_cache(monkeypatch)
    cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY] = {"data": {"_meta": "legacy"}}
    db.sets[prewarm.ACTIVE_ADMINS_SET_KEY] = {"boss"}
    handler = AsyncMock()
    monkeypatch.setattr(pwa, "get_aggregated_dashboard_data", handler)

    await prewarm.prewarm_dashboard()

    handler.assert_awaited_once()
    assert handler.await_args.kwargs["request"].state.dashboard_force_rebuild is True
    assert prewarm._prewarm_in_flight is None


def test_prewarm_knobs():
    assert prewarm.prewarm_interval_seconds() > 0
    assert prewarm.prewarm_timeout_seconds() > 0
    assert prewarm._prewarm_refresh_margin_seconds() >= 0
    assert prewarm.admin_prewarm_timeout_seconds() > 0
    assert prewarm._admin_prewarm_debounce_seconds() > 0
    assert prewarm.admin_prewarm_keepwarm_interval_seconds() > 0
    assert prewarm._network_map_refresh_margin_seconds() >= 0


async def test_network_map_due_for_refresh(db, monkeypatch):
    from api.network.ui import network_map

    monkeypatch.setattr(
        network_map.network_map_service, "_network_map_cache_ttl", lambda: 45
    )
    monkeypatch.setattr(prewarm, "_network_map_refresh_margin_seconds", lambda: 10)
    key = "network_map:None:None:True"
    assert await prewarm._network_map_due_for_refresh() is True
    db.store[key] = {}
    assert await prewarm._network_map_due_for_refresh() is True
    db.store[key] = {"timestamp": "bad"}
    assert await prewarm._network_map_due_for_refresh() is True
    db.store[key] = {"timestamp": datetime.now(UTC).isoformat()}
    assert await prewarm._network_map_due_for_refresh() is False
    db.store[key] = {
        "timestamp": (datetime.now(UTC) - timedelta(seconds=40)).isoformat()
    }
    assert await prewarm._network_map_due_for_refresh() is True

    monkeypatch.setattr(db, "get", AsyncMock(side_effect=OSError))
    assert await prewarm._network_map_due_for_refresh() is True


async def test_admin_dataset_warmers(db, monkeypatch):
    from api.admin.routes import config as config_routes
    from api.devices.manager import device_manager
    from api.network.ui import network_map

    install_fake_cache(monkeypatch)
    ui = AsyncMock()
    monkeypatch.setattr(config_routes, "get_ui_options", ui)
    monkeypatch.setattr(device_manager, "get_all_devices", AsyncMock())
    nm = AsyncMock()
    monkeypatch.setattr(network_map.network_map_service, "get_network_map", nm)
    monkeypatch.setattr(
        prewarm, "_network_map_due_for_refresh", AsyncMock(return_value=True)
    )

    await prewarm._warm_ui_options()
    assert ui.await_args.kwargs["current_user"].username == "__prewarm__"
    await prewarm._warm_devices()
    device_manager.get_all_devices.assert_awaited_once()
    await prewarm._warm_network_map()
    nm.assert_awaited_with(None, None, True, force_refresh=True)

    failing = AsyncMock(side_effect=RuntimeError("x"))
    await prewarm._safe_warm("broken", failing)
    failing.assert_awaited_once()


async def test_prewarm_admin_datasets_runs_every_dataset(db, monkeypatch):
    order: list[str] = []

    def _rec(name):
        async def _thunk(*_a, **_k):
            order.append(name)

        return _thunk

    monkeypatch.setattr(prewarm, "_prewarm_dashboard_unguarded", _rec("dashboard"))
    monkeypatch.setattr(prewarm, "_warm_ui_options", _rec("ui_options"))
    monkeypatch.setattr(prewarm, "_warm_devices", _rec("devices"))
    monkeypatch.setattr(prewarm, "_warm_network_map", _rec("network_map"))

    await prewarm.prewarm_admin_datasets()
    assert order == []
    await prewarm.prewarm_admin_datasets(force=True)
    assert order == ["dashboard", "ui_options", "devices", "network_map"]

    order.clear()
    async with prewarm._prewarm_gate("held"):
        await prewarm.prewarm_admin_datasets(force=True)
    assert order == []


async def test_prewarm_admin_datasets_timeout(db, monkeypatch):
    async def _slow(*_a, **_k):
        await asyncio.sleep(1)

    monkeypatch.setattr(prewarm, "_prewarm_dashboard_unguarded", _slow)
    monkeypatch.setattr(prewarm, "admin_prewarm_timeout_seconds", lambda: 0.05)
    await prewarm.prewarm_admin_datasets(force=True)
    assert prewarm._prewarm_in_flight is None

    monkeypatch.setattr(prewarm, "admin_prewarm_timeout_seconds", lambda: 5)
    monkeypatch.setattr(prewarm, "_safe_warm", AsyncMock(side_effect=RuntimeError))
    await prewarm.prewarm_admin_datasets(force=True)
    assert prewarm._prewarm_in_flight is None


async def test_prewarm_on_login_debounced(db, monkeypatch):
    warm = AsyncMock()
    monkeypatch.setattr(prewarm, "prewarm_admin_datasets", warm)
    await prewarm.prewarm_on_login("boss")
    assert db.sets[prewarm.ACTIVE_ADMINS_SET_KEY] == {"boss"}
    assert db.expires[prewarm.ACTIVE_ADMINS_SET_KEY] == prewarm.ACTIVE_ADMINS_TTL_SEC
    assert db.store[prewarm._ADMIN_PREWARM_DEBOUNCE_KEY] == "boss"
    warm.assert_awaited_once_with(force=True, rebuild_dashboard=True)

    await prewarm.prewarm_on_login("other")
    warm.assert_awaited_once()


async def test_prewarm_on_login_redis_down(monkeypatch):
    broken = SimpleNamespace(
        sadd=AsyncMock(side_effect=OSError),
        exists=AsyncMock(side_effect=OSError),
    )
    monkeypatch.setattr(prewarm, "db", broken)
    warm = AsyncMock()
    monkeypatch.setattr(prewarm, "prewarm_admin_datasets", warm)
    await prewarm.prewarm_on_login("boss")
    warm.assert_awaited_once_with(force=True, rebuild_dashboard=True)
    assert await prewarm._has_active_admin() is False


@pytest.fixture
def managers(monkeypatch):
    from api.auth import credentials
    from api.core import enforcer_mode, worker_mode
    from api.network import dns_filter, tls_fingerprint
    from api.network.dns_filter import conditional_manager, scheduler_tasks
    from api.network.wireless import wifi_config

    m = SimpleNamespace(
        wifi=AsyncMock(),
        creds=AsyncMock(),
        dns=AsyncMock(),
        proto=AsyncMock(),
        cat=AsyncMock(),
        tls=AsyncMock(),
        tls_sched=AsyncMock(),
        tls_web=MagicMock(),
        cond=AsyncMock(),
        cond_health=AsyncMock(return_value={"healthy": True, "issues": []}),
        monitor=AsyncMock(),
        dns_sched=AsyncMock(),
    )
    monkeypatch.setattr(wifi_config.wifi_config_manager, "initialize", m.wifi)
    monkeypatch.setattr(credentials.credential_manager, "initialize", m.creds)
    monkeypatch.setattr(dns_filter.dns_filter_manager, "initialize", m.dns)
    protocol_mod = importlib.import_module(
        "api.network.dns_filter.dns_protocol_manager"
    )
    monkeypatch.setattr(protocol_mod.dns_protocol_manager, "initialize", m.proto)
    monkeypatch.setattr(dns_filter.category_manager, "initialize", m.cat)
    monkeypatch.setattr(tls_fingerprint.tls_fingerprint_manager, "initialize", m.tls)
    monkeypatch.setattr(tls_fingerprint, "setup_tls_fingerprint_scheduler", m.tls_sched)
    monkeypatch.setattr(tls_fingerprint, "start_tls_fingerprint_web_jobs", m.tls_web)
    monkeypatch.setattr(
        conditional_manager.conditional_block_manager, "initialize", m.cond
    )
    monkeypatch.setattr(
        conditional_manager.conditional_block_manager, "get_health", m.cond_health
    )
    monkeypatch.setattr(scheduler_tasks, "start_conditional_monitor", m.monitor)
    monkeypatch.setattr(scheduler_tasks, "setup_dns_filter_scheduler", m.dns_sched)
    monkeypatch.setattr(worker_mode, "scheduler_runs_in_web", lambda: True)
    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: True)
    return m


async def test_initialize_admin_api_enforcing_web(managers):
    from api.admin.api import initialize_admin_api

    await initialize_admin_api()
    for mock in (managers.wifi, managers.creds, managers.dns, managers.proto):
        mock.assert_awaited_once()
    managers.tls_web.assert_called_once()
    managers.tls_sched.assert_awaited_once()
    managers.cond.assert_awaited_once_with(read_only=False)
    managers.monitor.assert_awaited_once()
    managers.dns_sched.assert_awaited_once()


async def test_initialize_admin_api_degrades(managers, monkeypatch):
    from api.admin.api import initialize_admin_api
    from api.core import enforcer_mode, worker_mode

    monkeypatch.setattr(worker_mode, "scheduler_runs_in_web", lambda: False)
    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: False)
    for mock in (
        managers.wifi,
        managers.creds,
        managers.dns,
        managers.proto,
        managers.cat,
        managers.tls,
    ):
        mock.side_effect = RuntimeError("init failed")
    managers.cond_health.return_value = {"healthy": False, "issues": ["no ipset"]}
    await initialize_admin_api()
    managers.cond.assert_awaited_once_with(read_only=True)
    managers.monitor.assert_not_awaited()
    managers.dns_sched.assert_not_awaited()
    managers.tls_sched.assert_not_awaited()

    managers.cond_health.side_effect = RuntimeError("health")
    await initialize_admin_api()
    managers.cond.side_effect = RuntimeError("cond")
    await initialize_admin_api()
    assert managers.cond.await_count == 3


@pytest.mark.parametrize("scheduler_here", [False, True])
@pytest.mark.parametrize("enforce_here", [False, True])
async def test_admin_startup_preserves_independent_job_ownership(
    managers, monkeypatch, scheduler_here, enforce_here
):
    from api.admin.api import initialize_admin_api
    from api.core import enforcer_mode, worker_mode

    monkeypatch.setattr(worker_mode, "scheduler_runs_in_web", lambda: scheduler_here)
    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: enforce_here)
    await initialize_admin_api()

    managers.cat.assert_awaited_once()
    managers.tls.assert_awaited_once()
    managers.tls_web.assert_called_once()
    assert managers.tls_sched.await_count == int(scheduler_here)
    managers.cond.assert_awaited_once_with(read_only=not enforce_here)
    assert managers.monitor.await_count == int(enforce_here)
    assert managers.dns_sched.await_count == int(enforce_here)
