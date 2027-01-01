from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_helpers import FakeDb, make_user
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes import devices, dns_filter, users, vm_simulator
from api.auth.dependencies import (
    get_current_user_from_request,
    verify_csrf_token_state_changing,
)
from api.core import database as database_module
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


@pytest.fixture
def make_client():
    clients = []

    def _make(user):
        app = FastAPI()
        for router in (
            devices.devices_router,
            dns_filter.dns_filter_router,
            users.users_router,
            vm_simulator.vm_simulator_router,
        ):
            app.include_router(router)
        app.dependency_overrides[get_current_user_from_request] = lambda: user
        app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
        client = TestClient(app)
        clients.append(client)
        return client

    with (
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_authorization_failure",
            AsyncMock(),
        ) as denied,
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
    ):
        _make.denied = denied
        yield _make
    for client in clients:
        client.close()


def test_non_admin_is_refused_by_router_gate(make_client):
    client = make_client(make_user("bob", roles=["user"]))
    for path in (
        "/devices",
        "/users",
        "/dns-filter/settings",
        "/vm/zone-compatibility",
    ):
        assert client.get(path).status_code == 403, path
    assert make_client.denied.await_count >= 4


def test_device_list_and_zone_status_over_http(make_client):
    db = FakeDb()
    dm = MagicMock()
    dm.get_all_devices = AsyncMock(
        return_value=[{"mac_address": "aa:bb:cc:dd:ee:01", "zone": "trusted"}]
    )
    own = MagicMock()
    own.owners_for = AsyncMock(return_value={"aa:bb:cc:dd:ee:01": "alice"})
    client = make_client(make_user("admin1"))
    with (
        patch.object(devices, "db", db),
        patch.object(devices, "device_manager", dm),
        patch.object(devices, "device_ownership_manager", own),
    ):
        listed = client.get("/devices?zone=trusted")
        cached = client.get(
            "/devices?zone=trusted", headers={"If-None-Match": listed.headers["etag"]}
        )
        status = client.get("/devices/AA:BB:CC:DD:EE:01/zone-change-status")
        bad_limit = client.get("/devices?limit=0")
    assert listed.status_code == 200
    assert listed.json()["devices"][0]["owner"] == "alice"
    assert cached.status_code == 304
    assert status.status_code == 200
    assert status.json()["stage"] == "idle"
    assert bad_limit.status_code == 422


def test_device_revoke_rejects_malformed_mac(make_client):
    client = make_client(make_user("admin1"))
    assert client.post("/devices/revoke?mac_address=nope").status_code == 422


def test_user_detail_404_and_found(make_client):
    db = FakeDb(
        users={
            "alice": {
                "uuid": "u-1",
                "username": "alice",
                "full_name": "Alice",
                "roles": ["user"],
            }
        }
    )
    client = make_client(make_user("admin1"))
    with patch.object(users, "db", db):
        missing = client.get("/users/ghost")
        found = client.get("/users/alice")
        bad = client.get("/users/9bad")
    assert missing.status_code == 404
    assert found.status_code == 200
    assert found.json()["display_name"] == "Alice"
    assert found.json()["credential_count"] == 0
    assert bad.status_code == 422


def test_dns_filter_zone_update_passes_response_model(make_client):
    mgr = AsyncMock()
    mgr.update_zone_assignment.return_value = MagicMock(
        model_dump=MagicMock(return_value={"zone_id": "guest", "enabled": True})
    )
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    client = make_client(make_user("admin1"))
    with (
        patch.object(dns_filter, "dns_filter_manager", mgr),
        patch.object(
            dns_filter.zone_manager, "get_zone_info", AsyncMock(return_value=object())
        ),
        patch("api.cache.advanced_cache.advanced_cache", MagicMock()),
    ):
        response = client.put("/dns-filter/zones/guest", json={})
        bad_zone = client.put("/dns-filter/zones/Bad Zone", json={})
    assert response.status_code == 200
    assert response.json()["zone_id"] == "guest"
    assert bad_zone.status_code == 422


def test_vm_terminal_over_http(make_client):
    db = FakeDb()
    db.store["device_info:aa:bb:cc:dd:ee:01"] = {
        "mac_address": "AA:BB:CC:DD:EE:01",
        "ip_address": "192.168.1.10",
        "zone": "trusted",
        "name": "laptop",
    }
    client = make_client(make_user("admin1"))
    with (
        patch.object(database_module, "_db_instance", db),
        patch("api.network.zones.zone_manager", SimpleNamespace(zones={})),
    ):
        ok = client.post(
            "/vm/terminal/execute",
            json={"device_mac": "aa:bb:cc:dd:ee:01", "command": "whoami"},
        )
        bad = client.post(
            "/vm/terminal/execute",
            json={"device_mac": "zz", "command": "whoami"},
        )
    assert ok.status_code == 200
    body = ok.json()
    assert body["success"] is True
    assert "Device:     laptop" in body["output"]
    assert bad.status_code == 422
