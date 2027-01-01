from __future__ import annotations

import json
from unittest.mock import AsyncMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes import plugins as plugins_route
from api.admin.routes import wp_agents as wp_agents_route
from api.auth.dependencies import (
    rate_limit_dependency,
    require_admin,
    verify_csrf_token_state_changing,
)
from api.auth.models import User
from api.wp_agent import plugin_host, store


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    async def get(self, key: str):
        raw = self.data.get(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return raw

    async def set(self, key: str, value, expire=None, **_kw):
        self.data[key] = value if isinstance(value, str) else json.dumps(value)
        return True

    async def delete(self, key: str):
        self.data.pop(key, None)
        return True


def _build_client(monkeypatch, initial_conf: dict[str, object] | None = None):
    conf: dict[str, object] = {
        "WP_AGENT_ENABLED": False,
        "WP_AGENT_DIRECT_ENABLED": False,
        "WP_AGENT_DIRECT_PORT": 8449,
        "WP_AGENT_ALLOWED_ZONES": "trusted",
        "WP_AGENT_RELAY_URL": "",
        "BROWSER_REMOTE_RELAY_URL": "wss://relay.example.test/remote/v1",
        "WP_AGENT_ENROLL_TOKEN_TTL_SECONDS": 900,
        "WP_AGENT_CERT_VALIDITY_DAYS": 30,
        "WP_AGENT_DEFAULT_HEARTBEAT_TIMEOUT_SECONDS": 180,
    }
    if initial_conf:
        conf.update(initial_conf)

    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(plugin_host, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: conf.get(k, d),
    )

    saved_batches: list[dict[str, str]] = []

    def _fake_set_values(values: dict[str, str], **_kwargs):
        saved_batches.append(dict(values))
        for k, v in values.items():
            if v == "true":
                conf[k] = True
            elif v == "false":
                conf[k] = False
            elif v.isdigit():
                conf[k] = int(v)
            else:
                conf[k] = v

    start_mock = AsyncMock(return_value=True)
    stop_mock = AsyncMock(return_value=None)
    audit_mock = AsyncMock(return_value=None)
    lbu_calls: list[str] = []

    monkeypatch.setattr(plugins_route, "_set_system_values", _fake_set_values)
    monkeypatch.setattr(wp_agents_route, "_set_system_values", _fake_set_values)
    monkeypatch.setattr(plugins_route, "start_wp_agent_listener", start_mock)
    monkeypatch.setattr(plugins_route, "stop_wp_agent_listener", stop_mock)
    monkeypatch.setattr(wp_agents_route, "start_wp_agent_listener", start_mock)
    monkeypatch.setattr(plugins_route.audit_logger, "log_security_event", audit_mock)
    monkeypatch.setattr(wp_agents_route.audit_logger, "log_security_event", audit_mock)
    monkeypatch.setattr(
        plugins_route,
        "schedule_lbu_commit_debounced",
        lambda reason="": lbu_calls.append(reason),
    )
    monkeypatch.setattr(
        wp_agents_route,
        "schedule_lbu_commit_debounced",
        lambda reason="": lbu_calls.append(reason),
    )
    monkeypatch.setattr(
        wp_agents_route,
        "get_wp_agent_listener_state",
        lambda: {"enabled": False, "running": False, "port": 8449, "last_error": None},
    )

    monkeypatch.setattr(
        "api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=True)
    )
    app = FastAPI()
    app.include_router(plugins_route.plugins_router)
    app.include_router(wp_agents_route.wp_agents_router)
    admin = User(
        uuid="u-1",
        username="admin",
        full_name="Admin User",
        email="admin@gadnet.lan",
        hashed_password="x",
        roles=["admin"],
        is_active=True,
        is_admin=True,
    )
    app.dependency_overrides[require_admin] = lambda: admin
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: None
    app.dependency_overrides[rate_limit_dependency] = lambda: None
    return (
        TestClient(app),
        conf,
        saved_batches,
        start_mock,
        stop_mock,
        audit_mock,
        lbu_calls,
    )


def test_list_and_toggle_plugins(monkeypatch) -> None:
    client, _conf, saved, start_mock, stop_mock, audit_mock, lbu = _build_client(
        monkeypatch
    )

    r_list = client.get("/plugins")
    assert r_list.status_code == 200
    plugins = r_list.json()["plugins"]
    assert len(plugins) == 1
    assert plugins[0]["id"] == "wp-agent"
    assert plugins[0]["enabled"] is False
    assert plugins[0]["hosts_count"] == 0

    r_404 = client.put("/plugins/nonexistent", json={"enabled": True})
    assert r_404.status_code == 404

    r_on = client.put("/plugins/wp-agent", json={"enabled": True})
    assert r_on.status_code == 200
    assert r_on.json()["plugin"]["enabled"] is True
    assert {"WP_AGENT_ENABLED": "true"} in saved
    start_mock.assert_awaited_once()
    audit_mock.assert_awaited()
    assert "plugin:wp-agent" in lbu

    r_off = client.put("/plugins/wp-agent", json={"enabled": False})
    assert r_off.status_code == 200
    assert r_off.json()["plugin"]["enabled"] is False
    assert {"WP_AGENT_ENABLED": "false"} in saved
    stop_mock.assert_awaited_once()
    assert "wp_agent:tunnel_withdrawn:all" in plugin_host.db.data


def test_wp_agent_config_get_update_and_validation(monkeypatch) -> None:
    client, _conf, saved, start_mock, _stop_mock, audit_mock, lbu = _build_client(
        monkeypatch, initial_conf={"WP_AGENT_ENABLED": True}
    )

    r_get = client.get("/wp-agents/config")
    assert r_get.status_code == 200
    data = r_get.json()
    assert data["enabled"] is True
    assert data["direct_port"] == 8449
    assert data["host_defaults"] == {
        "cert_validity_days": 30,
        "allowed_zones": ["trusted"],
        "tunnel_enabled": False,
        "tunnel_require_mtls": False,
        "vuln_check_enabled": True,
        "site_check_enabled": True,
    }
    avail_ids = {z["zone_id"] for z in data["available_zones"]}
    assert "trusted" in avail_ids
    assert not (avail_ids & {"wan", "isolation", "admin"})

    r_put = client.put(
        "/wp-agents/config",
        json={
            "relay_url": "wss://custom.example.test/remote/v1",
            "direct_enabled": True,
            "direct_port": 9449,
        },
    )
    assert r_put.status_code == 200
    updated = r_put.json()
    assert updated["relay_url"] == "wss://custom.example.test/remote/v1"
    assert updated["direct_enabled"] is True
    assert updated["direct_port"] == 9449
    assert saved
    start_mock.assert_awaited_once()
    audit_mock.assert_awaited()
    assert "wp-agent:config" in lbu

    r_bad_relay = client.put(
        "/wp-agents/config",
        json={"relay_url": "http://insecure.example.test/remote"},
    )
    assert r_bad_relay.status_code == 422

    r_host = client.put("/wp-agents/config", json={"tunnel_enabled": True})
    assert r_host.status_code == 422


def test_a_reserved_port_is_refused_and_nothing_is_saved(monkeypatch) -> None:
    client, _conf, saved, start_mock, *_ = _build_client(
        monkeypatch, initial_conf={"WP_AGENT_ENABLED": True, "GADNET_PORT": 9443}
    )
    for port in (9443, 8445, 8446, 8447):
        r = client.put(
            "/wp-agents/config",
            json={"direct_port": port, "direct_enabled": True},
        )
        assert r.status_code == 422, port
        assert str(port) in r.text
    assert not saved
    start_mock.assert_not_awaited()


def test_monitoring_is_turned_off_only_with_a_fresh_proof(monkeypatch) -> None:
    client, _conf, saved, _start, stop_mock, *_ = _build_client(
        monkeypatch, initial_conf={"WP_AGENT_ENABLED": True}
    )
    monkeypatch.setattr(
        "api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=False)
    )
    revoke = AsyncMock()
    monkeypatch.setattr(wp_agents_route.service, "revoke_agent", revoke)

    for response in (
        client.put("/plugins/wp-agent", json={"enabled": False}),
        client.post("/wp-agents/agent-0001/revoke"),
    ):
        assert response.status_code == 401
        assert response.json()["detail"]["step_up_required"] is True
        assert response.json()["detail"]["username"] == "admin"
    assert not saved
    stop_mock.assert_not_awaited()
    revoke.assert_not_awaited()

    assert client.put("/plugins/wp-agent", json={"enabled": True}).status_code == 200


def test_bulk_review_route(monkeypatch) -> None:
    client, *_ = _build_client(monkeypatch)
    review = AsyncMock(return_value=2)
    monkeypatch.setattr(wp_agents_route.service, "acknowledge_alerts", review)
    url = "/wp-agents/agent-0001/alerts/ack"
    r = client.post(url, json={"event_ids": ["a", "b"]})
    assert r.json() == {"success": True, "acknowledged": 2}
    review.assert_awaited_once_with("agent-0001", {"a", "b"}, "admin")
    assert client.post(url, json={"event_ids": []}).status_code == 422
    assert client.post(url, json={"event_ids": ["x"] * 501}).status_code == 422
