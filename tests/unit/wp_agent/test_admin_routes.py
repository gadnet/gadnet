from __future__ import annotations

import json
from unittest.mock import AsyncMock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes.wp_agents import wp_agents_router
from api.auth.dependencies import (
    rate_limit_dependency,
    require_admin,
    verify_csrf_token_state_changing,
)
from api.auth.models import User
from api.wp_agent import service, store
from api.wp_agent.models import EnrollBundleResponse, EnrollTransportBundle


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


def _build_client(monkeypatch) -> tuple[TestClient, FakeDB]:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_RELAY_URL": "wss://relay.example.test/remote/v1",
        }.get(k, d),
    )

    app = FastAPI()
    app.include_router(wp_agents_router)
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
    return TestClient(app), fake_db


def test_admin_wp_agents_crud_and_no_secret_leak(monkeypatch) -> None:
    client, _ = _build_client(monkeypatch)

    bundle = EnrollBundleResponse(
        agent_id="550e8400-e29b-41d4-a716-446655440099",
        label="srv-test",
        enroll_token="tok_id.supersecret",
        expires_at="2026-12-26T15:00:00+00:00",
        ca_chain_pem="-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        heartbeat_timeout_s=180,
        transport=EnrollTransportBundle(
            mode="relay",
            relay_url="wss://relay.example.test/remote/v1",
            relay_channel_id="ch_1",
            relay_client_secret="relay_supersecret",
            server_hostname="gadnet.lan",
        ),
    )
    monkeypatch.setattr(
        service, "create_agent_enrollment", AsyncMock(return_value=bundle)
    )

    r_create = client.post(
        "/wp-agents/enroll-tokens",
        json={"label": "srv-test", "transport_mode": "relay"},
    )
    assert r_create.status_code == 201
    assert r_create.headers.get("cache-control") == "no-store"

    r_list = client.get("/wp-agents")
    assert r_list.status_code == 200
    body = r_list.text
    assert "supersecret" not in body
    assert "relay_supersecret" not in body


def test_owasp_route_answers_for_a_known_host_only(monkeypatch) -> None:
    from api.wp_agent import platform_versions, vulnerabilities

    client, fake_db = _build_client(monkeypatch)
    monkeypatch.setattr(platform_versions, "db", fake_db)
    monkeypatch.setattr(vulnerabilities, "db", fake_db)
    agent_id = "550e8400-e29b-41d4-a716-446655440779"
    assert client.get(f"/wp-agents/{agent_id}/owasp").status_code == 404
    record = {"agent_id": agent_id, "label": "Shop", "status": "pending"}
    record |= {"created_by": "admin", "created_at": "2026-12-28T10:00:00+00:00"}
    fake_db.data[f"wp_agent:record:{agent_id}"] = json.dumps(record)
    answer = client.get(f"/wp-agents/{agent_id}/owasp")
    assert answer.status_code == 200, answer.text
    states = {c["id"]: c["state"] for c in answer.json()["categories"]}
    assert len(states) == 10
    assert "ok" not in states.values()
