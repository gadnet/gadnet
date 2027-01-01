from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import FakeDb, audit_mock, make_user

from api.admin.dashboards import wifi_security as ws
from api.core.exceptions import HTTPInternalError, HTTPNotFoundError

USER = make_user("wifiadm")

METRICS = {
    "time_period_hours": 24,
    "failed_auth_attempts": 25,
    "blocked_devices": 11,
    "config_changes": 1,
    "rate_limit_violations": 6,
    "active_sessions": 2,
    "pending_devices": 51,
    "timestamp": "2026-10-13T00:00:00+00:00",
}


@pytest.fixture
def env(monkeypatch):
    db = FakeDb()
    monitor = SimpleNamespace(
        get_security_metrics=AsyncMock(return_value=dict(METRICS)),
        get_recent_security_events=AsyncMock(
            return_value=[
                {
                    "event_type": "auth_failed",
                    "timestamp": "t1",
                    "mac_address": "aa:bb:cc:dd:ee:01",
                }
            ]
        ),
    )
    wifi = SimpleNamespace(
        get_wifi_status=AsyncMock(
            return_value={
                "service_active": False,
                "config_exists": True,
                "ssid": "Home",
                "channel": 6,
                "connected_clients": 3,
            }
        )
    )
    portal = SimpleNamespace(get_statistics=AsyncMock(return_value={"sessions": 1}))
    monkeypatch.setattr(ws, "db", db)
    monkeypatch.setattr(ws, "wifi_security_monitor", monitor)
    monkeypatch.setattr(ws, "wifi_config_manager", wifi)
    monkeypatch.setattr(ws, "captive_portal_manager", portal)
    return SimpleNamespace(db=db, monitor=monitor, wifi=wifi, portal=portal)


async def test_metrics(env):
    out = await ws.get_wifi_security_metrics(hours=12, current_user=USER)
    assert out.failed_auth_attempts == 25
    env.monitor.get_security_metrics.assert_awaited_with(hours=12)

    env.monitor.get_security_metrics.return_value = {}
    with pytest.raises(HTTPInternalError):
        await ws.get_wifi_security_metrics(hours=1, current_user=USER)
    env.monitor.get_security_metrics.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await ws.get_wifi_security_metrics(hours=1, current_user=USER)


async def test_events(env):
    out = await ws.get_wifi_security_events(limit=5, current_user=USER)
    assert out[0].event_type == "auth_failed" and out[0].details == {}
    env.monitor.get_recent_security_events.assert_awaited_with(limit=5)
    env.monitor.get_recent_security_events.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await ws.get_wifi_security_events(limit=5, current_user=USER)


async def test_status(env):
    out = await ws.get_wifi_system_status(current_user=USER)
    assert (out.ap_running, out.ssid, out.channel, out.connected_clients) == (
        False,
        "Home",
        6,
        3,
    )
    env.wifi.get_wifi_status.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await ws.get_wifi_system_status(current_user=USER)


async def test_dashboard_summary(env):
    out = await ws.get_wifi_security_dashboard(hours=24, current_user=USER)
    assert out["captive_portal"] == {"sessions": 1}
    summary = out["summary"]
    assert summary["security_health"] == "poor"
    assert summary["active_threats"] == 3
    assert len(summary["recommendations"]) == 5

    env.portal.get_statistics.side_effect = RuntimeError
    with pytest.raises(HTTPInternalError):
        await ws.get_wifi_security_dashboard(hours=24, current_user=USER)


@pytest.mark.parametrize(
    ("metrics", "health"),
    [
        ({}, "excellent"),
        ({"failed_auth_attempts": 3}, "good"),
        ({"blocked_devices": 3}, "fair"),
        ({"rate_limit_violations": 20}, "poor"),
        (None, "unknown"),
    ],
)
def test_security_health(metrics, health):
    assert ws._calculate_security_health(metrics) == health


def test_threat_count_and_recommendations():
    assert ws._count_active_threats({}) == 0
    assert ws._count_active_threats(None) == 0
    assert ws._generate_recommendations({}, {"service_active": True}) == [
        "No security issues detected. System is healthy."
    ]
    assert ws._generate_recommendations({}, None) == [
        "Unable to generate recommendations due to error."
    ]


async def test_active_alerts(env):
    env.db.store["wifi_security:alerts:brute_force"] = {"count": 9}
    env.db.store["wifi_security:alerts:empty"] = None
    out = await ws.get_active_wifi_alerts(current_user=USER)
    assert out["count"] == 1
    assert out["active_alerts"][0]["type"] == "brute_force"
    assert out["active_alerts"][0]["data"] == {"count": 9}

    env.db.store.clear()
    assert (await ws.get_active_wifi_alerts(current_user=USER))["count"] == 0

    env.db.keys = AsyncMock(side_effect=OSError)
    with pytest.raises(HTTPInternalError):
        await ws.get_active_wifi_alerts(current_user=USER)


async def test_acknowledge_missing_alert(env, monkeypatch):
    audit_mock(monkeypatch)
    with pytest.raises(HTTPNotFoundError):
        await ws.acknowledge_wifi_alert("nope", current_user=USER)
    env.db.exists = AsyncMock(side_effect=OSError)
    with pytest.raises(HTTPInternalError):
        await ws.acknowledge_wifi_alert("x", current_user=USER)


async def test_acknowledge_alert_with_real_user(env, monkeypatch):
    audit_mock(monkeypatch)
    env.db.store["wifi_security:alerts:a1"] = {"count": 1}
    out = await ws.acknowledge_wifi_alert("a1", current_user=USER)
    assert out == {"success": True, "message": "Alert acknowledged", "alert_id": "a1"}
