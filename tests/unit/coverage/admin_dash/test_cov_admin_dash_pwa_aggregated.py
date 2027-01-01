from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import (
    FakeDb,
    install_fake_cache,
    make_request,
    make_user,
)

import api.detection as detection_pkg
from api.admin import _etag, pwa
from api.admin.dashboards import threat_summary as security_dash
from api.core.config import get_config
from api.core.exceptions import HTTPInternalError

HEAVY = {
    "system_info": {"hostname": "gadnet", "cpu": {"model": "A76", "cores": 4}},
    "health_checks": {"redis": "ok"},
    "router_status": "online",
    "crypto_summary": {"pqc_verdict": "ACTIVE"},
    "internet_connectivity": {"status": "online", "dns_ok": True, "https_ok": True},
}


@pytest.fixture
def sources(monkeypatch):
    from api.network import connection_geography
    from api.network.ai_access import catalog as ai_catalog
    from api.network.ai_access import service as ai_service
    from api.network.ai_access import usage as ai_usage
    from api.network.dns_filter import dns_stats
    from api.network.traffic_accounting import aggregator

    db = FakeDb()
    monkeypatch.setattr(pwa, "db", db)
    cache = install_fake_cache(monkeypatch)

    async def _panel(name):
        return HEAVY[name]

    monkeypatch.setattr(pwa, "get_panel_or_placeholder", _panel)
    monkeypatch.setattr(
        pwa,
        "get_device_stats_panel",
        AsyncMock(return_value={"total_devices": 3, "all_devices_by_zone": {"a": 3}}),
    )
    monkeypatch.setattr(
        pwa,
        "_get_recent_activity_batch",
        AsyncMock(return_value=[{"event_type": "login", "count": 1}]),
    )
    monkeypatch.setattr(
        pwa, "_session_policy_stats", AsyncMock(return_value={"active_sessions": 2})
    )
    monkeypatch.setattr(pwa, "_blocked_connections_24h", AsyncMock(return_value=9))
    monkeypatch.setattr(
        pwa, "get_panel_health_snapshot", AsyncMock(return_value={"x": {"failed": 0}})
    )
    monkeypatch.setattr(
        pwa.device_manager, "get_admin_device", AsyncMock(return_value={"mac": "aa"})
    )
    monkeypatch.setattr(
        pwa.device_manager, "get_pending_devices", AsyncMock(return_value=[{"m": 1}])
    )
    monkeypatch.setattr(
        connection_geography.connection_geography_aggregator,
        "get_cached",
        AsyncMock(return_value={"countries": ["PL"], "total_connections": 1}),
    )
    monkeypatch.setattr(
        security_dash,
        "_calculate_security_metrics",
        AsyncMock(
            return_value={
                "total_requests": 100,
                "blocked_requests": 4,
                "failed_auth_attempts": 1,
                "rate_limited_requests": 2,
            }
        ),
    )
    monkeypatch.setattr(
        detection_pkg.anomaly_detector,
        "get_detection_stats",
        AsyncMock(
            return_value={
                "active_alerts": 1,
                "model_trained": True,
                "model_stale": False,
                "active_severity_distribution": {"high": 1},
                "model_drift_detected": False,
                "model_drift_psi": 0.01,
                "model_age_hours": 5,
            }
        ),
    )
    monkeypatch.setattr(
        dns_stats.dns_stats_aggregator,
        "get_stats",
        AsyncMock(return_value={"qps": 1.5, "queries_24h": 100, "blocked_24h": 7}),
    )
    monkeypatch.setattr(ai_usage, "usage_enabled", lambda: True)
    monkeypatch.setattr(
        ai_usage, "read_usage_with_daily", AsyncMock(return_value=([{"r": 1}], {}))
    )
    monkeypatch.setattr(ai_usage, "attach_devices", AsyncMock())
    monkeypatch.setattr(
        ai_usage,
        "summarise_usage",
        lambda rows, top: {
            "queries": 12,
            "blocked": 3,
            "services_used": 2,
            "devices": 1,
            "top_services": [
                {"service": "chatgpt", "queries": 10, "blocked": 3},
                {"service": "unknown-ai", "queries": 2, "blocked": 0},
            ],
        },
    )
    known = {"chatgpt": SimpleNamespace(name="ChatGPT")}
    monkeypatch.setattr(
        ai_catalog, "load_catalog", lambda: SimpleNamespace(get=known.get)
    )
    monkeypatch.setattr(
        ai_service,
        "load_policy",
        AsyncMock(
            return_value=SimpleNamespace(
                rules=[
                    SimpleNamespace(scope="zone", enabled=True, mode="allow_all"),
                    SimpleNamespace(scope="all", enabled=True, mode="block_all"),
                ]
            )
        ),
    )
    monkeypatch.setattr(
        ai_service, "status", AsyncMock(return_value={"active_rules": [1, 2]})
    )
    monkeypatch.setattr(get_config().monitoring, "TRAFFIC_ACCT_MODE", "per-device")
    traffic = AsyncMock(
        return_value={
            "summary": {
                "total_bytes_out": 10,
                "total_bytes_in": 20,
                "unique_destinations": 2,
                "top_talker": {"device_id": "aa:bb:cc:dd:ee:ff"},
            },
            "items": [
                {"domain": "a.pl", "ip": "1.1.1.1", "bytes_out": 5, "bytes_in": None},
            ],
            "window": {"hours": 24},
        }
    )
    monkeypatch.setattr(
        aggregator.traffic_destinations_aggregator, "get_cached", traffic
    )
    from api.devices import identity

    monkeypatch.setattr(
        identity,
        "resolve_identity_for_device_id",
        AsyncMock(
            return_value=SimpleNamespace(
                name="Laptop", to_public_dict=lambda: {"name": "Laptop"}
            )
        ),
    )
    return SimpleNamespace(db=db, cache=cache, traffic=traffic)


async def test_aggregated_miss_builds_and_caches_payload(sources):
    req = make_request(path="/admin/api/dashboard/aggregated")
    resp = await pwa.get_aggregated_dashboard_data(req, make_user())
    assert resp.status_code == 200
    data = json.loads(resp.body)

    assert data["user"] == {"username": "admin1", "roles": ["admin"], "is_admin": True}
    assert data["device_stats"]["total_devices"] == 3
    assert data["network_status"]["router_status"] == "online"
    assert data["blocked_today"] == 9
    assert data["admin_device"]["pending_count"] == 1
    assert data["environment"]["cpu_cores"] == 4
    assert data["security_summary"]["blocked_24h"] == 4
    assert data["security_summary"]["anomaly_active"] == 1
    assert data["security_summary"]["ml_model_age_hours"] == 5
    assert data["dns_summary"]["blocked_24h"] == 7
    ai = data["ai_summary"]
    assert ai["top_services"][0] == {
        "id": "chatgpt",
        "name": "ChatGPT",
        "queries": 10,
        "blocked": 3,
    }
    assert ai["top_services"][1]["name"] == "unknown-ai"
    assert ai["active_rules"] == 2
    assert ai["default_mode"] == "block_all"
    traffic = data["traffic_summary"]
    assert traffic["enabled"] is True
    assert traffic["top_talker"]["name"] == "Laptop"
    assert traffic["top_destinations"] == [
        {"domain": "a.pl", "ip": "1.1.1.1", "bytes_total": 5, "country_code": None}
    ]
    assert set(data["_timings"]) >= {"device_stats", "traffic_summary"}
    assert data["_meta"]["cache_ttl"] == pwa._dashboard_aggregated_ttl_seconds()

    cache = sources.cache
    display = cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY]
    pii = cache.store[pwa._DASHBOARD_SHARED_PII_KEY]
    assert "recent_activity" in pii["data"] and "recent_activity" not in display["data"]
    assert "user" not in display["data"]
    assert display["etag"] == pii["etag"]
    writes = {k: kw for k, _v, kw in cache.set_calls}
    assert writes[pwa._DASHBOARD_SHARED_DISPLAY_KEY]["encrypt"] is False
    assert writes[pwa._DASHBOARD_SHARED_PII_KEY]["encrypt"] is True
    assert writes["cache:admin:dashboard:panel:traffic_summary"]["encrypt"] is True
    overlay_keys = [k for k in cache.store if ":admin_device:" in k]
    assert overlay_keys
    assert all(
        k.startswith("cache:admin:dashboard:admin_device:admin1:") for k in overlay_keys
    )
    assert pwa.device_manager.get_admin_device.await_args.kwargs["client_ip"]

    sources.traffic.reset_mock()
    hit = await pwa.get_aggregated_dashboard_data(req, make_user("other"))
    hit_data = json.loads(hit.body)
    assert hit_data["user"]["username"] == "other"
    assert hit_data["dns_summary"] == data["dns_summary"]
    assert "age_seconds" in hit_data["_meta"]
    assert hit.headers["ETag"] != resp.headers["ETag"]
    sources.traffic.assert_not_awaited()

    cond = make_request(headers={"If-None-Match": resp.headers["ETag"]})
    not_modified = await pwa.get_aggregated_dashboard_data(cond, make_user())
    assert not_modified.status_code == 304


@pytest.mark.parametrize("change", ["username", "roles", "device", "pending"])
async def test_aggregated_revalidates_user_specific_response(
    sources, monkeypatch, change
):
    monkeypatch.setattr(pwa, "_startup_state", lambda _: {"remaining_seconds": 0})
    user = make_user()
    first = await pwa.get_aggregated_dashboard_data(make_request(), user)
    old_etag = first.headers["ETag"]
    if change == "username":
        user = make_user("other-admin")
    elif change == "roles":
        user = make_user(roles=["admin", "viewer"])
    else:
        for key in list(sources.cache.store):
            if key.startswith("cache:admin:dashboard:admin_device:"):
                sources.cache.store.pop(key)
        if change == "device":
            pwa.device_manager.get_admin_device.return_value = {"mac": "bb"}
        else:
            pwa.device_manager.get_pending_devices.return_value = [{"m": 1}, {"m": 2}]
    updated = await pwa.get_aggregated_dashboard_data(
        make_request(headers={"If-None-Match": old_etag}), user
    )
    assert updated.status_code == 200
    assert updated.headers["ETag"] != old_etag
    data = json.loads(updated.body)
    assert data["user"]["username"] == user.username
    assert data["user"]["roles"] == user.roles
    if change == "device":
        assert data["admin_device"]["admin_device"] == {"mac": "bb"}
    elif change == "pending":
        assert data["admin_device"]["pending_count"] == 2
    assert sources.traffic.await_count == 1
    unchanged = await pwa.get_aggregated_dashboard_data(
        make_request(headers={"If-None-Match": updated.headers["ETag"]}), user
    )
    assert unchanged.status_code == 304


@pytest.mark.parametrize(
    ("display_data", "pii_data", "display_etag", "pii_etag"),
    [
        ({"dns_summary": {"qps": 999}}, {"recent_activity": []}, 'W/"old"', 'W/"new"'),
        ("invalid", {"recent_activity": []}, 'W/"same"', 'W/"same"'),
        ({"dns_summary": {"qps": 999}}, ["invalid"], 'W/"same"', 'W/"same"'),
        ({"dns_summary": {"qps": 999}}, {"recent_activity": []}, 42, 42),
    ],
)
async def test_aggregated_rebuilds_inconsistent_shared_cache(
    sources, display_data, pii_data, display_etag, pii_etag
):
    sources.cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY] = {
        "data": display_data,
        "etag": display_etag,
    }
    sources.cache.store[pwa._DASHBOARD_SHARED_PII_KEY] = {
        "data": pii_data,
        "etag": pii_etag,
    }
    response = await pwa.get_aggregated_dashboard_data(
        make_request(headers={"If-None-Match": 'W/"old"'}), make_user()
    )
    assert response.status_code == 200
    sources.traffic.assert_awaited_once()
    display = sources.cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY]
    pii = sources.cache.store[pwa._DASHBOARD_SHARED_PII_KEY]
    assert display["etag"] == pii["etag"]
    assert display["data"]["dns_summary"] != {"qps": 999}


async def test_forced_aggregate_rebuild_skips_reading_the_old_shared_value(
    sources, monkeypatch
):
    read_shared = AsyncMock()
    monkeypatch.setattr(pwa, "_read_shared_dashboard_cache", read_shared)
    req = make_request(path="/admin/api/dashboard/aggregated")
    req.state.dashboard_force_rebuild = True

    response = await pwa.get_aggregated_dashboard_data(req, make_user())

    assert response.status_code == 200
    assert pwa._DASHBOARD_SHARED_DISPLAY_KEY in sources.cache.store
    read_shared.assert_not_awaited()


async def test_aggregated_stale_hit_schedules_prewarm(sources, monkeypatch):
    from api.admin import dashboard_prewarm

    warm = AsyncMock()
    monkeypatch.setattr(dashboard_prewarm, "prewarm_dashboard", warm)
    cache = sources.cache
    cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY] = {
        "data": {"dns_summary": {"qps": 1}},
        "etag": None,
    }
    cache.store[pwa._DASHBOARD_SHARED_PII_KEY] = {
        "data": {"recent_activity": []},
        "etag": None,
    }
    cache.stale.add(pwa._DASHBOARD_SHARED_DISPLAY_KEY)
    monkeypatch.setattr(
        pwa.device_manager,
        "get_admin_device",
        AsyncMock(side_effect=RuntimeError("arp read failed")),
    )
    user = make_user("viewer", roles=["viewer"])
    monkeypatch.setattr(
        pwa.policy_manager,
        "get_user_policies",
        AsyncMock(return_value=[SimpleNamespace(model_dump=lambda: {"p": 1})]),
    )
    resp = await pwa.get_aggregated_dashboard_data(make_request(), user)
    data = json.loads(resp.body)
    assert data["dns_summary"] == {"qps": 1}
    assert data["admin_device"]["admin_device"] is None
    assert data["user_devices"] == [{"p": 1}]
    assert resp.headers["ETag"].startswith('W/"')
    import asyncio

    await asyncio.sleep(0)
    warm.assert_awaited_once_with(force=True)


async def test_aggregated_degrades_failing_panels(sources, monkeypatch):
    from api.network import connection_geography
    from api.network.ai_access import service as ai_service
    from api.network.dns_filter import dns_stats

    monkeypatch.setattr(
        security_dash,
        "_calculate_security_metrics",
        AsyncMock(side_effect=RuntimeError("scan")),
    )
    monkeypatch.setattr(
        dns_stats.dns_stats_aggregator, "get_stats", AsyncMock(side_effect=OSError)
    )
    monkeypatch.setattr(ai_service, "load_policy", AsyncMock(side_effect=OSError))
    monkeypatch.setattr(
        connection_geography.connection_geography_aggregator,
        "get_cached",
        AsyncMock(side_effect=OSError),
    )
    sources.traffic.side_effect = RuntimeError("conntrack")
    monkeypatch.setattr(
        pwa, "_blocked_connections_24h", AsyncMock(side_effect=RuntimeError("tls"))
    )
    monkeypatch.setattr(
        pwa.device_manager, "get_pending_devices", AsyncMock(side_effect=OSError)
    )

    async def _cold(name):
        return pwa._heavy_panel_placeholder(name)

    monkeypatch.setattr(pwa, "get_panel_or_placeholder", _cold)
    viewer = make_user("vwr", roles=["viewer"])
    monkeypatch.setattr(
        pwa.policy_manager, "get_user_policies", AsyncMock(side_effect=OSError)
    )

    data = json.loads(
        (await pwa.get_aggregated_dashboard_data(make_request(), viewer)).body
    )
    security_summary = data["security_summary"]
    assert security_summary["threat_level"] == "high"
    assert security_summary["blocked_24h"] is None
    assert security_summary["metrics_available"] is False
    assert security_summary["anomaly_active"] == 1
    assert security_summary["anomaly_available"] is True
    assert security_summary["partial"] is True
    assert security_summary["unavailable"] is False
    assert data["dns_summary"] == {"qps": 0.0, "unavailable": True}
    assert data["ai_summary"] == {"enabled": False, "unavailable": True}
    assert data["traffic_summary"] == {"enabled": False, "unavailable": True}
    assert data["connection_geography"]["geoip_available"] is False
    assert data["blocked_today"] is None
    assert data["admin_device"]["admin_device"] is None
    assert data["user_devices"] == []
    assert data["crypto_summary"]["pqc_verdict"] == "PENDING"
    write = {k: kw for k, _v, kw in sources.cache.set_calls}[
        pwa._DASHBOARD_SHARED_DISPLAY_KEY
    ]
    assert write["stale_grace_sec"] == 0
    assert write["ttl"] <= 5


async def test_aggregated_traffic_disabled_and_aggregate_mode(sources, monkeypatch):
    import api.core.config as core_config

    monkeypatch.setattr(get_config().monitoring, "TRAFFIC_ACCT_MODE", "off")
    monkeypatch.setattr(core_config, "IS_DEVELOPMENT", False)
    data = json.loads(
        (await pwa.get_aggregated_dashboard_data(make_request(), make_user())).body
    )
    assert data["traffic_summary"] == {"enabled": False, "mode": "off"}

    sources.cache.store.clear()
    sources.cache.set_calls.clear()
    monkeypatch.setattr(get_config().monitoring, "TRAFFIC_ACCT_MODE", "aggregate")
    sources.traffic.return_value = {"summary": {}, "items": []}
    data = json.loads(
        (await pwa.get_aggregated_dashboard_data(make_request(), make_user())).body
    )
    assert data["traffic_summary"]["mode"] == "aggregate"
    assert data["traffic_summary"]["unique_destinations"] == 0
    from api.core.database_keys import DatabaseKeys

    assert (
        sources.traffic.await_args.args[0] == DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID
    )
    assert "cache:admin:dashboard:panel:traffic_summary" not in sources.cache.store


async def test_aggregated_unexpected_failure_is_500(sources, monkeypatch):
    def _broken_ttl():
        raise KeyError("DASHBOARD_AGGREGATED_TTL_SEC")

    monkeypatch.setattr(pwa, "_dashboard_aggregated_ttl_seconds", _broken_ttl)
    with pytest.raises(HTTPInternalError):
        await pwa.get_aggregated_dashboard_data(make_request(), make_user())
    assert pwa._DASHBOARD_SHARED_DISPLAY_KEY not in sources.cache.store


async def test_legacy_dashboard(sources, monkeypatch):
    from api.auth.services import admin_authenticator

    sources.db.users["admin1"] = {"username": "admin1", "roles": ["admin"]}
    monkeypatch.setattr(
        admin_authenticator,
        "admin_authenticator_kind",
        AsyncMock(return_value="certificate"),
    )
    data = await pwa.get_dashboard_data(make_request(), make_user())
    assert data["user"]["has_credentials"] is True
    assert data["user"]["has_passkey"] is False
    assert data["user"]["authenticator_kind"] == "certificate"
    assert data["system_info"] == HEAVY["system_info"]
    assert data["admin_device"]["pending_count"] == 1
    assert data["network_status"]["router_status"] == "online"
    assert data["blocked_today"] == 9

    monkeypatch.setattr(
        pwa.device_manager, "get_admin_device", AsyncMock(side_effect=OSError)
    )
    viewer = make_user("vwr", roles=["viewer"])
    monkeypatch.setattr(
        pwa.policy_manager,
        "get_user_policies",
        AsyncMock(return_value=[SimpleNamespace(model_dump=lambda: {"d": 1})]),
    )
    data = await pwa.get_dashboard_data(make_request(), viewer)
    assert data["admin_device"]["admin_device"] is None
    assert data["user_devices"] == [{"d": 1}]

    monkeypatch.setattr(
        pwa.policy_manager, "get_user_policies", AsyncMock(side_effect=OSError)
    )
    with pytest.raises(HTTPInternalError):
        await pwa.get_dashboard_data(make_request(), viewer)


async def test_admin_credential_summary(monkeypatch):
    from api.auth.services import admin_authenticator

    db = FakeDb()
    monkeypatch.setattr(pwa, "db", db)
    user = make_user()
    assert await pwa._admin_credential_summary(user) == {
        "has_credentials": False,
        "has_passkey": False,
        "authenticator_kind": None,
    }
    db.users[user.username] = {"username": user.username}
    monkeypatch.setattr(
        admin_authenticator,
        "admin_authenticator_kind",
        AsyncMock(return_value="passkey"),
    )
    assert (await pwa._admin_credential_summary(user))["has_passkey"] is True

    monkeypatch.setattr(
        db, "get_user_safe", AsyncMock(side_effect=ConnectionError("redis"))
    )
    assert await pwa._admin_credential_summary(user) == {
        "has_credentials": True,
        "has_passkey": True,
        "authenticator_kind": None,
    }


async def test_session_user_and_certificate_tristate(monkeypatch):
    from api.certificates import mtls_mode

    monkeypatch.setattr(
        pwa,
        "_admin_credential_summary",
        AsyncMock(
            return_value={
                "has_credentials": True,
                "has_passkey": False,
                "authenticator_kind": "certificate",
            }
        ),
    )
    monkeypatch.setattr(mtls_mode, "mtls_active", lambda: True)
    req = make_request()
    req.state.tls_cert_verified = False
    out = await pwa.get_session_user(req, make_user())
    assert out["certificate_presented"] is False
    assert out["user"]["authenticator_kind"] == "certificate"

    req2 = make_request()
    assert pwa._certificate_presented_on(req2, "certificate") is None
    req2.state.tls_cert_verified = 1
    assert pwa._certificate_presented_on(req2, "certificate") is True
    assert pwa._certificate_presented_on(req2, "passkey") is None
    monkeypatch.setattr(mtls_mode, "mtls_active", lambda: False)
    assert pwa._certificate_presented_on(req2, "certificate") is None


async def test_live_metrics_etag(monkeypatch):
    from api.monitoring import system_info

    cache = install_fake_cache(monkeypatch)
    monkeypatch.setattr(
        system_info.system_info_collector,
        "get_system_info",
        AsyncMock(return_value={"cpu": 5}),
    )
    resp = await pwa.get_live_metrics(make_request(), make_user())
    assert json.loads(resp.body) == {"cpu": 5}
    assert cache.store["cache:admin:dashboard:live_metrics"] == {"cpu": 5}
    etag = resp.headers["ETag"]
    again = await pwa.get_live_metrics(
        make_request(headers={"If-None-Match": etag}), make_user()
    )
    assert again.status_code == 304


def test_etag_helpers(monkeypatch):
    import api.admin._etag as etag_mod

    a = etag_mod.make_etag({"b": 1, "a": 2})
    assert a == etag_mod.make_etag({"a": 2, "b": 1})
    assert a.startswith('W/"') and len(a) == 3 + 16 + 1
    assert etag_mod.maybe_304(make_request(), a) is None
    resp = etag_mod.maybe_304(make_request(headers={"If-None-Match": a}), a)
    assert resp.status_code == 304 and resp.headers["ETag"] == a

    from starlette.responses import Response

    out = Response()
    etag_mod.apply_etag_headers(out, a)
    assert out.headers["ETag"] == a
    assert out.headers["Cache-Control"] == etag_mod.ETAG_CACHE_CONTROL

    monkeypatch.setattr(etag_mod, "_get_system_value", lambda *a, **k: 30)
    assert etag_mod._cache_control() == "private, max-age=30, must-revalidate"
    monkeypatch.setattr(etag_mod, "_get_system_value", lambda *a, **k: "bad")
    assert etag_mod._cache_control() == "private, max-age=0, must-revalidate"


def _state_with(monkeypatch, *, uptime, started_ago, grace="180"):
    import time as _time

    from api.core import config as _config

    monkeypatch.setattr(pwa, "_read_uptime_seconds", lambda: uptime)
    monkeypatch.setattr(
        _config,
        "_get_system_value",
        lambda key, default=None, *a, **k: (
            grace if key == "DASHBOARD_STARTUP_GRACE_SECONDS" else default
        ),
    )
    app = SimpleNamespace(
        state=SimpleNamespace(
            start_time=None if started_ago is None else _time.time() - started_ago
        )
    )
    return pwa._startup_state(SimpleNamespace(app=app))


def test_startup_state_fresh_boot(monkeypatch):
    s = _state_with(monkeypatch, uptime=40.0, started_ago=20)
    assert s["grace_seconds"] == 180
    assert 155 <= s["remaining_seconds"] <= 160


def test_startup_state_long_running(monkeypatch):
    assert (
        _state_with(monkeypatch, uptime=3600.0, started_ago=3500)["remaining_seconds"]
        == 0
    )


def test_startup_state_api_restart_on_an_old_boot(monkeypatch):
    s = _state_with(monkeypatch, uptime=86400.0, started_ago=30)
    assert 145 <= s["remaining_seconds"] <= 150


def test_startup_state_off_and_clamped(monkeypatch):
    assert (
        _state_with(monkeypatch, uptime=5.0, started_ago=5, grace="0")[
            "remaining_seconds"
        ]
        == 0
    )
    assert (
        _state_with(monkeypatch, uptime=5.0, started_ago=5, grace="99999")[
            "grace_seconds"
        ]
        == 900
    )
    assert (
        _state_with(monkeypatch, uptime=5.0, started_ago=5, grace="x")["grace_seconds"]
        == 180
    )


def test_startup_state_without_any_clock(monkeypatch):
    assert (
        _state_with(monkeypatch, uptime=None, started_ago=None)["remaining_seconds"]
        == 0
    )


async def test_aggregated_carries_startup_per_request(sources, monkeypatch):
    state = {
        "uptime_seconds": 30,
        "process_age_seconds": 20,
        "grace_seconds": 180,
        "remaining_seconds": 160,
    }
    monkeypatch.setattr(pwa, "_startup_state", lambda request: dict(state))
    req = make_request(path="/admin/api/dashboard/aggregated")
    resp = await pwa.get_aggregated_dashboard_data(req, make_user())
    assert json.loads(resp.body)["_meta"]["startup"] == state
    display = sources.cache.store[pwa._DASHBOARD_SHARED_DISPLAY_KEY]["data"]
    assert "startup" not in display.get("_meta", {})

    hit = await pwa.get_aggregated_dashboard_data(req, make_user())
    assert json.loads(hit.body)["_meta"]["startup"] == state

    cond = make_request(headers={"If-None-Match": resp.headers["ETag"]})
    assert (
        await pwa.get_aggregated_dashboard_data(cond, make_user())
    ).status_code == 200
    state["remaining_seconds"] = 0
    assert (
        await pwa.get_aggregated_dashboard_data(cond, make_user())
    ).status_code == 304
