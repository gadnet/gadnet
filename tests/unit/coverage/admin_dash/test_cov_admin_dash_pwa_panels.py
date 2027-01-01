from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import FakeDb, install_fake_cache

import api.core.database as core_database
from api.admin import pwa
from api.devices.manager import DeviceStats
from api.infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY


@pytest.fixture
def fake_db(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(core_database, "db", db)
    monkeypatch.setattr(pwa, "db", db)
    return db


async def _drain_warm_tasks() -> None:
    for _ in range(50):
        pending = [t for t in pwa._PANEL_WARM_TASKS if not t.done()]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        await asyncio.sleep(0)
        if not pwa._PANEL_WARM_TASKS:
            return


@pytest.mark.parametrize("operation", ["warm", "invalidate"])
async def test_dashboard_background_work_is_drained_on_shutdown(monkeypatch, operation):
    from api.cache.advanced_cache import advanced_cache
    from api.core.lifespan_context import LifespanContext

    install_fake_cache(monkeypatch)
    started = asyncio.Event()
    tasks = []

    async def blocked(*args, **kwargs):
        tasks.append(asyncio.current_task())
        started.set()
        await asyncio.Event().wait()

    if operation == "warm":
        monkeypatch.setattr(pwa, "_compute_heavy_panel", blocked)
        await pwa.get_panel_or_placeholder("crypto_summary")
    else:
        monkeypatch.setattr(advanced_cache, "invalidate_by_tags", blocked)
        pwa.invalidate_dashboard_cache(panels=["dns_summary"])
    try:
        await asyncio.wait_for(started.wait(), 1)
        await LifespanContext()._cancel_route_background_tasks()
        assert tasks[0].cancelled()
        assert not pwa._PANEL_WARM_TASKS
        assert "crypto_summary" not in pwa._HEAVY_PANEL_INFLIGHT
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def test_derive_environment(monkeypatch):
    monkeypatch.setattr(pwa, "_read_board_model", lambda: "Raspberry Pi 5")
    env = pwa._derive_environment(
        {
            "hostname": "gadnet",
            "versions": {"app_version": "0.1.36", "kernel_version": "6.18"},
            "cpu": {"model": "Cortex-A76", "cores": 4},
            "uptime": {"uptime_formatted": "1d", "boot_time": "t0"},
            "cpu_temperature": {"celsius": 51.5},
        }
    )
    assert env == {
        "model": "Raspberry Pi 5",
        "hostname": "gadnet",
        "app_version": "0.1.36",
        "alpine_version": None,
        "kernel_version": "6.18",
        "cpu_model": "Cortex-A76",
        "cpu_cores": 4,
        "cpu_temp_c": 51.5,
        "uptime_formatted": "1d",
        "boot_time": "t0",
    }
    assert pwa._derive_environment("garbage")["hostname"] is None


def test_read_board_model(monkeypatch, tmp_path):
    model = tmp_path / "model"
    model.write_bytes(b"Raspberry Pi 5 Model B\x00")
    real_path = pwa.Path
    monkeypatch.setattr(
        pwa, "Path", lambda p: model if p == "/proc/device-tree/model" else real_path(p)
    )
    assert pwa._read_board_model() == "Raspberry Pi 5 Model B"
    model.write_bytes(b"\x00")
    assert pwa._read_board_model() is None
    model.unlink()
    assert pwa._read_board_model() is None


def test_placeholders_and_heavy_detection():
    assert pwa._heavy_panel_placeholder("crypto_summary") == {
        "pqc_verdict": "PENDING",
        "unavailable": False,
    }
    assert pwa._heavy_panel_placeholder("router_status") == "unknown"
    assert pwa._heavy_panel_placeholder("system_info") == {}
    a = pwa._heavy_panel_placeholder("health_checks")
    a["x"] = 1
    assert pwa._heavy_panel_placeholder("health_checks") == {}

    full = {"crypto_summary": {"pqc_verdict": "OK"}, "system_info": {"a": 1}}
    assert (
        pwa._payload_has_heavy_placeholder({**full, "health_checks": {"b": 2}}) is False
    )
    assert pwa._payload_has_heavy_placeholder({**full, "health_checks": {}}) is True
    assert (
        pwa._payload_has_heavy_placeholder(
            {
                "crypto_summary": {"pqc_verdict": "PENDING"},
                "system_info": {"a": 1},
                "health_checks": {"b": 1},
            }
        )
        is True
    )


def test_meta_with_age():
    generated = (datetime.now(UTC) - timedelta(seconds=30)).isoformat()
    meta = pwa._meta_with_age({"generated_at": generated, "cache_ttl": 60})
    assert 29 <= meta["age_seconds"] <= 32
    assert meta["cache_ttl"] == 60
    future = (datetime.now(UTC) + timedelta(seconds=30)).isoformat()
    assert pwa._meta_with_age({"generated_at": future})["age_seconds"] == 0
    assert pwa._meta_with_age(None) == {}
    assert pwa._meta_with_age({"generated_at": "nope"}) == {"generated_at": "nope"}


def test_config_knobs_follow_system_conf(monkeypatch):
    import api.core.config as core_config

    values = {
        "DASHBOARD_AGGREGATED_TTL_SEC": 61,
        "DASHBOARD_PANEL_CACHE_TTL_SEC": 91,
        "DASHBOARD_PANEL_STALE_GRACE_SEC": 301,
        "DASHBOARD_AGGREGATED_STALE_GRACE_SEC": 121,
        "DASHBOARD_PANEL_HEALTH_TTL_SEC": 3601,
        "DASHBOARD_PANEL_FAIL_THRESHOLD": 3,
        "ADMIN_SHELL_CACHE_ENABLED": False,
        "ADMIN_SHELL_CACHE_TTL_SEC": 901,
        "ADMIN_SHELL_MAX_BYTES": 1024,
        "TIMEZONE": "UTC",
        "GADNET_HOSTNAME": "router.lan",
        "UI_ROUTE_HTML_STORAGE": "Session",
        "UI_DATA_PREFETCH_ENABLED": "off",
    }

    def fake(key, default=None, *_a, **_k):
        return values.get(key, default)

    monkeypatch.setattr(core_config, "_get_system_value", fake)
    assert pwa._dashboard_aggregated_ttl_seconds() == 61
    assert pwa._heavy_panel_cache_ttl() == 91
    assert pwa._heavy_panel_stale_grace() == 301
    assert pwa._dashboard_aggregated_stale_grace() == 121
    assert pwa._panel_health_ttl() == 3601
    assert pwa._panel_fail_threshold() == 3
    assert pwa._shell_cache_enabled() is False
    assert pwa._shell_cache_ttl() == 901
    assert pwa._shell_cache_max_bytes() == 1024
    assert pwa._system_timezone() == "UTC"
    assert pwa._system_hostname() == "router.lan"
    perf = pwa._ui_perf_config()
    assert perf["routeHtmlStorage"] == "session"
    assert perf["dataPrefetchEnabled"] is False
    assert perf["shellBulkWarmEnabled"] is True
    assert perf["idleWarmSpacingMs"] == 300

    values["UI_ROUTE_HTML_STORAGE"] = "cookie"
    assert pwa._ui_perf_config()["routeHtmlStorage"] == "local"


def test_template_globals():
    assert isinstance(pwa._app_name(), str) and pwa._app_name()
    assert isinstance(pwa._dev_mock_enabled(), bool)
    assert isinstance(pwa._dev_mock_data_enabled(), bool)


def test_push_page_links(monkeypatch):
    import api.core.config as core_config
    from api.onboarding import hosting

    monkeypatch.setattr(hosting, "onboarding_host", lambda: "onboarding.gadnet.lan")
    real = core_config._get_system_value

    def fake(key, default=None, *a, **k):
        if key == "GADNET_PORT":
            return "8443"
        if key == "GADNET_HOSTNAME":
            return "gadnet.lan"
        return real(key, default, *a, **k)

    monkeypatch.setattr(core_config, "_get_system_value", fake)
    links = pwa._push_page_links()
    assert links["page_base_url"] == "https://gadnet.lan:8443"
    assert links["onboarding_http_url"] == "http://onboarding.gadnet.lan/"
    assert links["webpush_page_url"].startswith("https://onboarding.gadnet.lan:")
    assert links["webpush_page_url"].endswith(links["webpush_page_path"])
    assert links["page_path_pending_restart"] is False
    assert isinstance(links["help_topics"], list)


async def test_cert_expiry_soon(monkeypatch):
    from api.certificates import internal_ca

    now = datetime.now(UTC)
    certs = {
        "01": {
            "common_name": "admin",
            "expiry_date": (now + timedelta(days=5)).isoformat(),
        },
        "02": {
            "subject": "late",
            "not_valid_after": (now + timedelta(days=400)).isoformat(),
        },
        "03": {"certificate_type": "server", "expiry_date": "2000-01-01T00:00:00"},
        "04": {
            "expiry_date": (now + timedelta(days=10)).isoformat().replace("+00:00", "Z")
        },
        "05": {"expiry_date": "not-a-date"},
        "06": {},
    }
    ca = SimpleNamespace(
        list_certificates=AsyncMock(return_value={"certificates": certs})
    )
    monkeypatch.setattr(internal_ca, "get_internal_ca_manager", lambda: ca)
    out = await pwa._get_cert_expiry_soon(30)
    assert [c["name"] for c in out] == ["server", "admin", "cert 04"]
    assert out[0]["days"] < 0

    ca.list_certificates.side_effect = RuntimeError("ca down")
    assert await pwa._get_cert_expiry_soon() == []


async def test_record_panel_health_counts_failures(fake_db, monkeypatch):
    monkeypatch.setattr(pwa, "_panel_fail_threshold", lambda: 2)
    await pwa._record_panel_health("system_info", ok=False)
    snap = await pwa.get_panel_health_snapshot()
    assert snap["system_info"]["consecutive_failures"] == 1
    assert snap["system_info"]["failed"] is False
    assert snap["system_info"]["last_error_at"] is not None

    await pwa._record_panel_health("system_info", ok=False)
    assert (await pwa.get_panel_health_snapshot())["system_info"]["failed"] is True

    await pwa._record_panel_health("system_info", ok=True)
    entry = (await pwa.get_panel_health_snapshot())["system_info"]
    assert entry["status"] == "ok"
    assert entry["consecutive_failures"] == 0
    assert entry["last_ok_at"] is not None
    assert fake_db.expires[pwa._PANEL_HEALTH_KEY] == pwa._panel_health_ttl()


async def test_record_panel_health_backend_without_durable(monkeypatch):
    stored = {}

    class NoDurableDb:
        async def get(self, key):
            return "corrupt"

        async def set(self, key, value, expire=None):
            stored[key] = value

    monkeypatch.setattr(core_database, "db", NoDurableDb())
    await pwa._record_panel_health("router_status", ok=True)
    assert stored[pwa._PANEL_HEALTH_KEY]["router_status"]["status"] == "ok"


async def test_panel_health_read_failure_is_empty(monkeypatch):
    broken = SimpleNamespace(get=AsyncMock(side_effect=ConnectionError))
    monkeypatch.setattr(core_database, "db", broken)
    assert await pwa.get_panel_health_snapshot() == {}
    await pwa._record_panel_health("x", ok=True)


async def test_compute_crypto_summary_panel(monkeypatch):
    from api.admin.routes import pqc_status

    payload = {
        "verdict": "ACTIVE",
        "tls_groups": {"hybrid_pqc_members": ["X25519MLKEM768"]},
        "openssl": {"pqc_available": True},
        "pq_listener": {"enabled": False},
        "handshakes_24h": {"total": 10, "hybrid_pqc_count": 4},
    }
    monkeypatch.setattr(
        pqc_status, "compute_pqc_status_payload", AsyncMock(return_value=payload)
    )
    monkeypatch.setattr(
        pwa, "_get_cert_expiry_soon", AsyncMock(return_value=[{"name": "a", "days": 1}])
    )
    panel = await pwa._compute_crypto_summary_panel()
    assert panel == {
        "pqc_verdict": "ACTIVE",
        "hybrid_active": True,
        "hybrid_groups": ["X25519MLKEM768"],
        "pq_listener_enabled": False,
        "cert_expiry_soon": [{"name": "a", "days": 1}],
        "handshakes_24h": {
            "total": 10,
            "hybrid_pqc_count": 4,
            "hybrid_pqc_ratio": 0.0,
            "pq_leaf_served_count": 0,
        },
    }

    monkeypatch.setattr(
        pqc_status,
        "compute_pqc_status_payload",
        AsyncMock(side_effect=RuntimeError("openssl missing")),
    )
    assert await pwa._compute_crypto_summary_panel() == {
        "pqc_verdict": "UNKNOWN",
        "unavailable": True,
    }


async def test_compute_heavy_panel_dispatch(monkeypatch):
    from api.monitoring import dashboard_health, system_info

    monkeypatch.setattr(
        pwa, "_compute_crypto_summary_panel", AsyncMock(return_value={"c": 1})
    )
    monkeypatch.setattr(pwa, "_check_router_status", AsyncMock(return_value="online"))
    monkeypatch.setattr(
        system_info.system_info_collector,
        "get_system_info",
        AsyncMock(return_value={"s": 1}),
    )
    monkeypatch.setattr(
        dashboard_health.dashboard_health_checker,
        "get_all_health_checks",
        AsyncMock(return_value={"h": 1}),
    )
    assert await pwa._compute_heavy_panel("crypto_summary") == {"c": 1}
    assert await pwa._compute_heavy_panel("router_status") == "online"
    assert await pwa._compute_heavy_panel("system_info") == {"s": 1}
    assert await pwa._compute_heavy_panel("health_checks") == {"h": 1}
    with pytest.raises(ValueError, match="unknown heavy panel"):
        await pwa._compute_heavy_panel("nope")


async def test_compute_and_cache_panel(fake_db, monkeypatch):
    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(
        pwa, "_compute_heavy_panel", AsyncMock(return_value={"cpu": 12})
    )
    assert await pwa.compute_and_cache_panel("system_info") == {"cpu": 12}
    key, value, kwargs = cache.set_calls[-1]
    assert key == "cache:admin:dashboard:panel:system_info"
    assert kwargs["tags"] == ["dashboard:system_info"]
    assert kwargs["stale_grace_sec"] == pwa._heavy_panel_stale_grace()
    assert fake_db.store[pwa._PANEL_HEALTH_KEY]["system_info"]["status"] == "ok"

    pwa._HEAVY_PANEL_INFLIGHT.add("system_info")
    try:
        assert await pwa.compute_and_cache_panel("system_info") is None
    finally:
        pwa._HEAVY_PANEL_INFLIGHT.discard("system_info")

    monkeypatch.setattr(
        pwa, "_compute_heavy_panel", AsyncMock(return_value={"unavailable": True})
    )
    await pwa.compute_and_cache_panel("crypto_summary")
    assert fake_db.store[pwa._PANEL_HEALTH_KEY]["crypto_summary"]["status"] == "error"

    monkeypatch.setattr(
        pwa, "_compute_heavy_panel", AsyncMock(side_effect=RuntimeError("ping"))
    )
    with pytest.raises(RuntimeError):
        await pwa.compute_and_cache_panel("router_status")
    assert fake_db.store[pwa._PANEL_HEALTH_KEY]["router_status"]["status"] == "error"
    assert "router_status" not in pwa._HEAVY_PANEL_INFLIGHT

    monkeypatch.setattr(pwa, "_compute_heavy_panel", AsyncMock(return_value={"a": 1}))
    from api.cache.advanced_cache import advanced_cache

    monkeypatch.setattr(advanced_cache, "set", AsyncMock(side_effect=OSError("ro")))
    assert await pwa.compute_and_cache_panel("health_checks") == {"a": 1}


async def test_get_panel_or_placeholder(fake_db, monkeypatch):
    cache = install_fake_cache(monkeypatch)
    compute = AsyncMock(return_value={"pqc_verdict": "ACTIVE"})
    monkeypatch.setattr(pwa, "_compute_heavy_panel", compute)

    first = await pwa.get_panel_or_placeholder("crypto_summary")
    assert first == {"pqc_verdict": "PENDING", "unavailable": False}
    await _drain_warm_tasks()
    key = "cache:admin:dashboard:panel:crypto_summary"
    assert cache.store[key] == {"pqc_verdict": "ACTIVE"}

    compute.reset_mock()
    assert await pwa.get_panel_or_placeholder("crypto_summary") == {
        "pqc_verdict": "ACTIVE"
    }
    await _drain_warm_tasks()
    compute.assert_not_awaited()

    cache.stale.add(key)
    compute.return_value = {"pqc_verdict": "NEW"}
    assert await pwa.get_panel_or_placeholder("crypto_summary") == {
        "pqc_verdict": "ACTIVE"
    }
    await _drain_warm_tasks()
    assert cache.store[key] == {"pqc_verdict": "NEW"}

    from api.cache.advanced_cache import advanced_cache

    monkeypatch.setattr(
        advanced_cache, "get_with_meta", AsyncMock(side_effect=OSError("redis"))
    )
    assert await pwa.get_panel_or_placeholder("router_status") == "unknown"
    await _drain_warm_tasks()


async def test_device_stats_panel_serves_but_never_pins_empty(monkeypatch):
    cache = install_fake_cache(monkeypatch)
    stats = AsyncMock(return_value=DeviceStats(total_devices=3))
    monkeypatch.setattr(pwa.device_manager, "get_device_stats", stats)
    key = "cache:admin:dashboard:panel:device_stats"

    assert (await pwa.get_device_stats_panel())["total_devices"] == 3
    assert key not in cache.store

    stats.return_value = DeviceStats(total_devices=4, all_devices_by_zone={"iot": 4})
    assert (await pwa.get_device_stats_panel())["total_devices"] == 4
    assert cache.store[key]["all_devices_by_zone"] == {"iot": 4}
    assert cache.set_calls[-1][2]["encrypt"] is False

    stats.reset_mock()
    assert (await pwa.get_device_stats_panel())["total_devices"] == 4
    stats.assert_not_awaited()


async def test_device_stats_panel_cache_errors(monkeypatch):
    from api.cache.advanced_cache import advanced_cache

    monkeypatch.setattr(advanced_cache, "get", AsyncMock(side_effect=OSError))
    monkeypatch.setattr(advanced_cache, "set", AsyncMock(side_effect=OSError))
    monkeypatch.setattr(
        pwa.device_manager,
        "get_device_stats",
        AsyncMock(return_value=DeviceStats(all_devices_by_zone={"a": 1})),
    )
    assert (await pwa.get_device_stats_panel())["all_devices_by_zone"] == {"a": 1}


async def test_invalidate_dashboard_cache_running_loop(fake_db, monkeypatch):
    cache = install_fake_cache(monkeypatch)
    recompute = AsyncMock(return_value={"x": 1})
    monkeypatch.setattr(pwa, "compute_and_cache_panel", recompute)

    pwa.invalidate_dashboard_cache(
        "ignored", panels=["device_stats", "system_info", "", 7]
    )
    await asyncio.sleep(0)
    await _drain_warm_tasks()
    await asyncio.sleep(0)
    assert ["dashboard:shared", "dashboard:device_stats"] in cache.invalidated
    recompute.assert_awaited_once_with("system_info")
    assert cache.invalidated.count(["dashboard:shared"]) == 1


async def test_recompute_then_evict_skips_when_in_flight(monkeypatch):
    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(pwa, "compute_and_cache_panel", AsyncMock(return_value=None))
    await pwa._recompute_heavy_panel_then_evict("system_info")
    assert cache.invalidated == []
    monkeypatch.setattr(
        pwa, "compute_and_cache_panel", AsyncMock(side_effect=RuntimeError("x"))
    )
    await pwa._recompute_heavy_panel_then_evict("system_info")
    assert cache.invalidated == []


def test_invalidate_dashboard_cache_without_loop(monkeypatch):
    calls = []

    async def _inv(tags):
        calls.append(tags)

    from api.cache.advanced_cache import advanced_cache

    monkeypatch.setattr(advanced_cache, "invalidate_by_tags", _inv)
    monkeypatch.setattr(
        asyncio, "get_event_loop", lambda: SimpleNamespace(is_running=lambda: False)
    )
    ran: list[bool] = []

    def _run(coro):
        loop = asyncio.new_event_loop()
        try:
            ran.append(True)
            return loop.run_until_complete(coro)
        finally:
            loop.close()

    monkeypatch.setattr(asyncio, "run", _run)
    pwa.invalidate_dashboard_cache(panels=["zones"])
    assert ran == [True]
    assert calls == [["dashboard:shared", "dashboard:zones"]]


async def test_blocked_connections(monkeypatch):
    from api.network.tls_fingerprint import manager

    monkeypatch.setattr(
        manager.tls_fingerprint_manager,
        "count_blocked_connections",
        AsyncMock(return_value=7),
    )
    assert await pwa._blocked_connections_24h() == 7
    manager.tls_fingerprint_manager.count_blocked_connections.assert_awaited_with(24)
    monkeypatch.setattr(
        manager.tls_fingerprint_manager,
        "count_blocked_connections",
        AsyncMock(side_effect=RuntimeError),
    )
    assert await pwa._blocked_connections_24h() is None


def test_group_activity_rows():
    rows = [
        {"event_type": "login", "username": "a", "timestamp": "t5", "event_id": 5},
        {"event_type": "login", "username": "a", "timestamp": "t4"},
        {"event_type": "zone", "username": "a", "timestamp": "t3", "ip_address": "x"},
        {"event_type": "login", "username": "a", "timestamp": "t2"},
        {"event_type": "cert", "username": "b", "timestamp": "t1"},
    ]
    groups = pwa._group_activity_rows(rows, limit=2)
    assert groups == [
        {
            "event_id": 5,
            "event_type": "login",
            "username": "a",
            "severity": None,
            "timestamp": "t5",
            "first_timestamp": "t4",
            "count": 2,
        },
        {
            "event_id": None,
            "event_type": "zone",
            "username": "a",
            "severity": None,
            "timestamp": "t3",
            "first_timestamp": "t3",
            "count": 1,
        },
    ]


async def test_recent_activity_batch_skips_noise_with_second_pass(fake_db, monkeypatch):
    import api.core.config as core_config

    conf = {
        "DASHBOARD_ACTIVITY_EXCLUDED_EVENTS": "api_access, ,noise",
        "DASHBOARD_ACTIVITY_SCAN_WINDOW": 2,
        "DASHBOARD_ACTIVITY_SCAN_WINDOW_MAX": 10,
        "DASHBOARD_ACTIVITY_ITEMS": 2,
    }
    monkeypatch.setattr(
        core_config, "_get_system_value", lambda k, d=None, *a, **kw: conf.get(k, d)
    )
    events = ["api_access", "noise", "device_added", "zone_changed", "api_access"]
    for i, et in enumerate(events):
        key = f"security_event:{i}"
        fake_db.store[key] = {"event_type": et, "username": "adm", "timestamp": str(i)}
        fake_db.zsets.setdefault(AUDIT_INDEX_SECURITY, {})[key] = 100 - i
    activity = await pwa._get_recent_activity_batch()
    assert [a["event_type"] for a in activity] == ["device_added", "zone_changed"]
    assert pwa._recent_activity_config()[0] == frozenset({"api_access", "noise"})


async def test_recent_activity_batch_failure_is_empty(fake_db, monkeypatch):
    monkeypatch.setattr(fake_db, "zrevrange", AsyncMock(side_effect=OSError))
    assert await pwa._get_recent_activity_batch() == []
    monkeypatch.setattr(fake_db, "zrevrange", AsyncMock(return_value=[]))
    assert await pwa._fetch_activity_rows("idx", 0, 5, frozenset()) == []
    monkeypatch.setattr(fake_db, "zrevrange", AsyncMock(return_value=[b"k1"]))
    fake_db.store["k1"] = {"event_type": "x"}
    assert await pwa._fetch_activity_rows("idx", 0, 5, frozenset()) == [
        {"event_type": "x"}
    ]


async def test_session_policy_stats(monkeypatch):
    from api.auth import user_context
    from api.auth.session import session_manager

    counts = {
        "active_sessions": 2,
        "active_users": 1,
        "idle_sessions": 1,
        "inactive_sessions": 0,
        "last_24h_sessions": 5,
    }
    monkeypatch.setattr(
        session_manager, "get_active_session_counts", AsyncMock(return_value=counts)
    )
    uca = SimpleNamespace(
        get_active_sessions_count=AsyncMock(return_value=3),
        get_total_policies_count=AsyncMock(return_value=4),
    )
    monkeypatch.setattr(user_context, "user_context_authenticator", uca)
    assert await pwa._session_policy_stats() == {
        "active_sessions": 5,
        "active_users": 1,
        "idle_sessions": 1,
        "inactive_sessions": 0,
        "last_24h_sessions": 5,
        "total_policies": 4,
    }

    monkeypatch.setattr(
        session_manager,
        "get_active_session_counts",
        AsyncMock(side_effect=RuntimeError("redis down")),
    )
    out = await pwa._session_policy_stats()
    assert out["active_sessions"] is None
    assert out["unavailable_reason"] == "redis down"
