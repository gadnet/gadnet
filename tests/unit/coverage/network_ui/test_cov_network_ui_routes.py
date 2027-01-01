from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_ui_helpers import (  # noqa: F401
    fake_db,
    make_user,
    put_device,
    rule,
)
from starlette.requests import Request

from api.core.database_keys import DatabaseKeys
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.infrastructure.validation.core.base import ValidationResult
from api.network.ui import network_map as nm

MAC_A = "aa:00:00:00:00:01"
MAC_B = "aa:00:00:00:00:02"


@pytest.fixture
def svc(monkeypatch):
    target = nm.network_map_service
    for name in (
        "get_network_map",
        "get_filtered_devices",
        "get_active_connection_rules",
        "get_network_topology_data",
        "get_network_map_stats",
        "search_devices",
        "update_device",
        "update_device_position",
        "bulk_update_positions",
        "reset_positions",
        "create_connection_rule",
        "delete_connection_rule",
        "reorder_connection_rule",
        "get_rule_audit_history",
        "force_topology_discovery",
    ):
        monkeypatch.setattr(target, name, AsyncMock(name=name))
    return target


@pytest.fixture
def broadcast(monkeypatch):
    from api.admin.routes import websocket

    mock = AsyncMock()
    monkeypatch.setattr(websocket, "broadcast", mock)
    return mock


@pytest.fixture
def allow_rate(monkeypatch):
    monkeypatch.setattr(nm, "_enforce_connection_rule_rate_limit", AsyncMock())


def _request(headers: dict[str, str] | None = None) -> Request:
    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request(
        {
            "type": "http",
            "method": "PUT",
            "path": "/",
            "headers": raw,
            "client": ("10.0.0.7", 1234),
        }
    )


class TestReadRoutes:
    async def test_simple_delegations(self, svc):
        user = make_user()
        await nm.get_network_map("iot", "camera", False, current_user=user)
        svc.get_network_map.assert_awaited_once_with("iot", "camera", False)
        await nm.get_devices("guest", None, True, current_user=user)
        svc.get_filtered_devices.assert_awaited_once_with("guest", None, True)
        await nm.get_connections(current_user=user)
        svc.get_active_connection_rules.assert_awaited_once_with()
        await nm.get_topology(current_user=user)
        svc.get_network_topology_data.assert_awaited_once_with()
        await nm.get_network_map_stats(current_user=user)
        svc.get_network_map_stats.assert_awaited_once_with()
        await nm.search_devices("tv", 5, "iot", "mobile", current_user=user)
        svc.search_devices.assert_awaited_once_with(
            query="tv", limit=5, zone_id="iot", device_type="mobile"
        )
        await nm.get_connection_rule_audit("r1", 7, current_user=user)
        svc.get_rule_audit_history.assert_awaited_once_with("r1", 7)

    async def test_device_connections_filter_by_mac_and_uuid(self, svc, monkeypatch):
        found = ValidationResult()
        found.data = {"mac_address": MAC_A, "device_uuid": "UUID-A"}
        monkeypatch.setattr(
            svc.security_validator,
            "validate_device_existence",
            AsyncMock(return_value=found),
        )
        monkeypatch.setattr(nm, "validate_device_access", AsyncMock(return_value=True))
        by_mac = rule(rule_id="m", from_device=MAC_A.upper())
        by_uuid = rule(
            rule_id="u",
            from_device="aa:00:00:00:00:09",
            to_device=MAC_B,
            to_device_uuid="uuid-a",
        )
        other = rule(rule_id="o", from_device="aa:00:00:00:00:09", to_device=MAC_B)
        svc.get_active_connection_rules.return_value = [by_mac, by_uuid, other]
        out = await nm.get_device_connections(MAC_A, current_user=make_user())
        assert [r.rule_id for r in out] == ["m", "u"]

        monkeypatch.setattr(nm, "validate_device_access", AsyncMock(return_value=False))
        with pytest.raises(nm.HTTPAuthorizationError):
            await nm.get_device_connections(MAC_A, current_user=make_user("viewer"))

        missing = ValidationResult()
        missing.add_error("device: not found")
        svc.security_validator.validate_device_existence.return_value = missing
        with pytest.raises(nm.HTTPNotFoundError) as exc:
            await nm.get_device_connections(MAC_A, current_user=make_user())
        assert "not found" in str(exc.value.detail)

    async def test_get_device_filters_sensitive_fields(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        monkeypatch.setattr(nm, "validate_device_access", AsyncMock(return_value=True))
        put_device(fake_db, MAC_A, zone="trusted", credentials="secret")
        fake_db.store[DatabaseKeys.device_key(MAC_A)] = {"name": "Desk PC"}
        admin_view = await nm.get_device(MAC_A, current_user=make_user())
        assert admin_view.name == "Desk PC"
        viewer = make_user("viewer", roles=["viewer"])
        await nm.get_device(MAC_A, current_user=viewer)
        assert "credentials" not in fake_db.store[f"device_info:{MAC_A}"]
        with pytest.raises(nm.HTTPNotFoundError):
            await nm.get_device(MAC_B, current_user=make_user())
        monkeypatch.setattr(nm, "validate_device_access", AsyncMock(return_value=False))
        with pytest.raises(nm.HTTPAuthorizationError):
            await nm.get_device(MAC_A, current_user=viewer)


class TestWriteRoutes:
    async def test_update_device_forwards_client_ip(self, svc):
        req = nm.DeviceUpdateRequest(description="x")
        await nm.update_device(
            MAC_A,
            req,
            _request({"X-Forwarded-For": "10.1.1.1, 10.0.0.1"}),
            current_user=make_user(),
        )
        svc.update_device.assert_awaited_once_with(
            MAC_A, req, "admin1", admin_ip="10.1.1.1"
        )

    async def test_positions(self, svc):
        svc.update_device_position.return_value = True
        resp = await nm.update_device_position(
            MAC_A, nm.Position(x=3, y=4), current_user=make_user()
        )
        assert resp.success is True and resp.position.x == 3
        body = nm.BulkPositionUpdateRequest(
            updates=[
                nm.DevicePositionUpdate(
                    mac_address=MAC_A, position=nm.Position(x=1, y=2)
                )
            ]
        )
        await nm.bulk_update_positions(body, current_user=make_user())
        svc.bulk_update_positions.assert_awaited_once_with(body.updates, "admin1")
        await nm.reset_positions(current_user=make_user())
        svc.reset_positions.assert_awaited_once_with("admin1")

    async def test_rule_crud_broadcasts(self, svc, broadcast, allow_rate):
        svc.create_connection_rule.return_value = SimpleNamespace(rule_id="r9")
        req = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.ALLOW_COMMUNICATION,
            ports=[80],
        )
        created = await nm.create_connection_rule(req, current_user=make_user())
        assert created.rule_id == "r9"
        broadcast.assert_awaited_with(
            "connections", "rule_added", {"rule_id": "r9", "actor": "admin1"}
        )

        svc.delete_connection_rule.return_value = True
        resp = await nm.delete_connection_rule("r9", current_user=make_user())
        assert resp.success is True and resp.rule_id == "r9"
        broadcast.assert_awaited_with(
            "connections", "rule_removed", {"rule_id": "r9", "actor": "admin1"}
        )

        broadcast.reset_mock()
        svc.reorder_connection_rule.return_value = {
            "rule_id": "r9",
            "swapped_with": None,
            "new_priority": 100,
            "message": "edge",
        }
        out = await nm.reorder_connection_rule(
            "r9", nm.ReorderConnectionRuleRequest(direction="up"), make_user()
        )
        assert out.swapped_with is None
        broadcast.assert_not_awaited()
        svc.reorder_connection_rule.return_value = {
            "rule_id": "r9",
            "swapped_with": "r8",
            "new_priority": 99,
            "message": "Reordered.",
        }
        out = await nm.reorder_connection_rule(
            "r9", nm.ReorderConnectionRuleRequest(direction="up"), make_user()
        )
        assert out.new_priority == 99
        assert broadcast.call_args.args[1] == "rule_reordered"

    async def test_discover_rate_limited(self, svc, monkeypatch):
        limiter = SimpleNamespace(
            check_rate_limit=AsyncMock(
                return_value=(RateLimitStatus.ALLOWED, {"reset_at": 0})
            )
        )
        monkeypatch.setattr(nm, "redis_rate_limiter", limiter)
        await nm.force_topology_discovery(current_user=make_user())
        svc.force_topology_discovery.assert_awaited_once_with("admin1")
        assert limiter.check_rate_limit.call_args.kwargs == {
            "identifier": "admin:topology_discover:admin1",
            "max_requests": 1,
            "window_seconds": 60,
        }
        blocked = next(s for s in RateLimitStatus if s != RateLimitStatus.ALLOWED)
        limiter.check_rate_limit.return_value = (blocked, {"reset_at": 0})
        with pytest.raises(nm.HTTPRateLimitError):
            await nm.force_topology_discovery(current_user=make_user())


class TestReachabilityRoute:
    async def test_invalid_missing_and_found(self, monkeypatch):
        from api.network import dhcp_verification, firewall_verification, reachability

        with pytest.raises(nm.HTTPValidationError):
            await nm.get_device_reachability("nope", current_user=make_user())

        context = SimpleNamespace(enforced=False)
        monkeypatch.setattr(
            reachability, "build_reachability_context", AsyncMock(return_value=context)
        )
        seen = []

        def _compute(mac, ctx):
            seen.append((mac, ctx))

        monkeypatch.setattr(reachability, "compute_device_reachability", _compute)
        with pytest.raises(nm.HTTPNotFoundError):
            await nm.get_device_reachability(MAC_A.upper(), current_user=make_user())
        assert seen == [(MAC_A, context)]

        sentinel = SimpleNamespace(recorded_zone="isolation", notes=[])
        structure = SimpleNamespace(status="not_applicable", connection_rules=None)
        forward_check = AsyncMock(return_value=structure)
        dhcp_check = AsyncMock(return_value=object())
        monkeypatch.setattr(
            firewall_verification, "check_forward_structure", forward_check
        )
        monkeypatch.setattr(dhcp_verification, "check_device_dhcp_dns", dhcp_check)
        monkeypatch.setattr(
            reachability, "compute_device_reachability", lambda mac, ctx: sentinel
        )
        assert (
            await nm.get_device_reachability(MAC_A, current_user=make_user())
            is sentinel
        )
        forward_check.assert_awaited_once_with(enforced=False, device_mac=MAC_A)
        dhcp_check.assert_awaited_once_with(MAC_A, "isolation", enforced=False)
        assert sentinel.firewall_structure is structure
        assert sentinel.dhcp_dns is dhcp_check.return_value
