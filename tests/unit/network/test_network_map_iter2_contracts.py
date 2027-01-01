from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionRuleDeleteResponse,
    DevicePositionUpdateResponse,
    NetworkMapService,
    Position,
    network_map_router,
)


def _route_by_path_and_method(path: str, method: str):
    full = f"{network_map_router.prefix}{path}"
    upper = method.upper()
    for route in network_map_router.routes:
        route_path = getattr(route, "path", None)
        route_methods = getattr(route, "methods", None)
        if route_path == full and route_methods and upper in route_methods:
            return route
    raise AssertionError(f"Route {upper} {full} not found on network_map_router")


class TestApiContracts:

    def test_post_device_position_uses_typed_response_model(self):
        route = _route_by_path_and_method("/device/{mac_address}/position", "POST")
        assert route.response_model is DevicePositionUpdateResponse, (
            "POST /device/{mac}/position must declare a Pydantic "
            "response_model (DevicePositionUpdateResponse), not dict — "
            "see audit-reports/network-map/api-contract-2026-04-27.md."
        )

    def test_post_connection_rules_returns_201(self):
        route = _route_by_path_and_method("/connection-rules", "POST")
        assert route.status_code == 201, (
            "POST /connection-rules must return 201 Created (resource "
            "creation), not the FastAPI default 200."
        )
        assert route.response_model is ConnectionRule

    def test_delete_connection_rule_uses_typed_response_model(self):
        route = _route_by_path_and_method("/connection-rules/{rule_id}", "DELETE")
        assert route.response_model is ConnectionRuleDeleteResponse, (
            "DELETE /connection-rules/{rule_id} must declare a Pydantic "
            "response_model (ConnectionRuleDeleteResponse), not dict."
        )


class TestBulkUpdateBatching:

    @pytest.mark.asyncio
    async def test_bulk_update_uses_single_mget_for_all_devices(self):
        from unittest.mock import MagicMock

        from api.network.ui.network_map import DevicePositionUpdate

        updates = [
            DevicePositionUpdate(
                mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
                position=Position(x=float(i), y=float(i)),
            )
            for i in range(5)
        ]

        service = NetworkMapService()

        mget_payload = [
            {
                "mac_address": u.mac_address,
                "ip_address": "10.0.0.1",
                "device_type": "laptop",
            }
            for u in updates
        ]

        db_mock = MagicMock()
        db_mock.mget = AsyncMock(return_value=mget_payload)
        db_mock.get = AsyncMock(return_value=None)

        pipeline_mock = MagicMock()
        pipeline_mock.set = MagicMock()
        pipeline_mock.execute = AsyncMock(return_value=[True] * 5)
        db_mock.pipeline = MagicMock(return_value=pipeline_mock)

        with (
            patch("api.network.ui.network_map.db", db_mock),
            patch.object(service, "_invalidate_network_map_cache", new=AsyncMock()),
        ):
            result = await service.bulk_update_positions(updates, "admin")

        assert db_mock.mget.await_count == 1, (
            "bulk_update_positions must do a single batched mget — "
            f"got {db_mock.mget.await_count} calls. N+1 regressed."
        )
        called_keys = db_mock.mget.await_args.args[0]
        assert len(called_keys) == 5, (
            f"mget should receive all 5 device keys at once, got "
            f"{len(called_keys)}: {called_keys}"
        )
        assert db_mock.get.await_count == 0, (
            "bulk_update_positions must NOT use per-row await db.get(...) "
            f"inside the loop; saw {db_mock.get.await_count} calls."
        )
        assert result.updated_count == 5
        assert not result.failed_updates


class TestPydanticResponseSchemas:

    def test_device_position_update_response_round_trips(self):
        payload = DevicePositionUpdateResponse(
            success=True,
            mac_address="AA:BB:CC:11:22:33",
            position=Position(x=10.0, y=20.0),
            message="Position updated successfully",
        )
        dumped = payload.model_dump()
        assert dumped["success"] is True
        assert dumped["mac_address"] == "AA:BB:CC:11:22:33"
        assert dumped["position"] == {"x": 10.0, "y": 20.0}

    def test_connection_rule_delete_response_round_trips(self):
        payload = ConnectionRuleDeleteResponse(
            success=True,
            rule_id="rule-123",
            message="Connection rule deleted successfully",
        )
        dumped = payload.model_dump()
        assert dumped == {
            "success": True,
            "rule_id": "rule-123",
            "message": "Connection rule deleted successfully",
        }
