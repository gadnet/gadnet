#!/usr/bin/env python3

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.skip(
    reason=(
        "E2E HTTP tests — require a fully initialized FastAPI app "
        "(DB, security manager, audit logger). Use "
        "tests/unit/network/test_network_map_iter2_contracts.py for the "
        "always-on regression coverage."
    )
)


def _build_admin_user():
    user = MagicMock()
    user.username = "admin"
    user.is_active = True
    user.roles = ["admin"]
    user.id = "admin-id"
    return user


@pytest.fixture
def admin_client():
    from fastapi.testclient import TestClient

    admin_user = _build_admin_user()

    with (
        patch(
            "api.infrastructure.configuration.env_initializer.initialize_secure_environment",
            return_value=True,
        ),
        patch("api.auth.dependencies.require_admin", return_value=admin_user),
        patch(
            "api.auth.dependencies.require_roles",
            return_value=lambda: admin_user,
        ),
        patch(
            "api.auth.dependencies.verify_csrf_token_state_changing",
            return_value=True,
        ),
        patch("api.network.ui.network_map.db") as db_mock,
    ):
        db_mock.get = AsyncMock(
            return_value={
                "mac_address": "AA:BB:CC:DD:EE:FF",
                "ip_address": "10.0.0.5",
                "device_type": "laptop",
            }
        )
        db_mock.set = AsyncMock(return_value=True)
        db_mock.delete = AsyncMock(return_value=True)
        db_mock.mget = AsyncMock(return_value=[])
        db_mock.pipeline = MagicMock()

        from api.app_factory import create_app

        app = create_app()
        client = TestClient(app)
        yield client


class TestNetworkMapApiContracts:

    def test_create_connection_rule_returns_201(self, admin_client):
        payload = {
            "from_device": "AA:BB:CC:DD:EE:01",
            "to_device": "AA:BB:CC:DD:EE:02",
            "connection_type": "allow_communication",
        }
        response = admin_client.post(
            "/admin/api/network-map/connection-rules", json=payload
        )
        assert response.status_code == 201, (
            "POST /connection-rules must return 201 Created — "
            "see audit-reports/network-map/api-contract-2026-04-27.md"
        )

    def test_delete_connection_rule_returns_typed_payload(self, admin_client):
        response = admin_client.delete(
            "/admin/api/network-map/connection-rules/rule-abc"
        )
        assert response.status_code == 200
        body = response.json()
        assert set(body.keys()) >= {"success", "rule_id", "message"}
        assert body["rule_id"] == "rule-abc"

    def test_update_position_returns_typed_payload(self, admin_client):
        response = admin_client.post(
            "/admin/api/network-map/device/AA:BB:CC:DD:EE:FF/position",
            json={"x": 10.0, "y": 20.0},
        )
        assert response.status_code == 200
        body = response.json()
        assert set(body.keys()) >= {
            "success",
            "mac_address",
            "position",
            "message",
        }
        assert body["position"] == {"x": 10.0, "y": 20.0}


class TestNetworkMapAdminGate:

    def test_topology_unauthenticated_rejected(self):
        from fastapi.testclient import TestClient

        with patch(
            "api.infrastructure.configuration.env_initializer.initialize_secure_environment",
            return_value=True,
        ):
            from api.app_factory import create_app

            app = create_app()
            client = TestClient(app)

            response = client.get("/admin/api/network-map/topology")
            assert response.status_code in (401, 403), (
                "Unauthenticated request to /topology must be rejected — "
                "see audit-reports/network-map/security-2026-04-27.md"
            )
