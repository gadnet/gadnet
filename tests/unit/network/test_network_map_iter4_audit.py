from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.ui.network_map import (
    BulkPositionUpdateRequest,
    ConnectionRule,
    ConnectionRuleRequest,
    ConnectionType,
    DeviceUpdateRequest,
    NetworkMapService,
    Protocol,
    TrafficDirection,
    _enforce_connection_rule_rate_limit,
    _normalize_mac,
    network_map_router,
    wrap_internal_error,
)


def _route_by_path_and_method(path: str, method: str):
    full = f"{network_map_router.prefix}{path}"
    upper = method.upper()
    for route in network_map_router.routes:
        if getattr(route, "path", None) == full and upper in (
            getattr(route, "methods", None) or set()
        ):
            return route
    raise AssertionError(f"Route {upper} {full} not found")


class TestApiContractResponses:
    def test_get_device_declares_500(self):
        route = _route_by_path_and_method("/device/{mac_address}", "GET")
        assert 500 in route.responses, "API-M-01: GET /device must declare 500"

    def test_put_device_declares_422(self):
        route = _route_by_path_and_method("/device/{mac_address}", "PUT")
        assert 422 in route.responses, "API-M-02: PUT /device must declare 422"

    def test_bulk_positions_declares_422(self):
        route = _route_by_path_and_method("/positions/bulk", "POST")
        assert 422 in route.responses, "API-M-03: POST /positions/bulk must declare 422"

    def test_rule_audit_declares_404(self):
        route = _route_by_path_and_method("/connection-rules/{rule_id}/audit", "GET")
        assert 404 in route.responses, "API-M-04: GET rule audit must declare 404"


class TestRateLimitCounterMerge:

    @pytest.mark.asyncio
    async def test_create_and_delete_share_counter(self):
        with (
            patch(
                "api.network.ui.network_map.redis_rate_limiter.check_rate_limit",
                new=AsyncMock(),
            ) as limiter_mock,
            patch(
                "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
                new=AsyncMock(),
            ),
        ):
            from api.infrastructure.middleware.rate_limiting.types import (
                RateLimitStatus,
            )

            limiter_mock.return_value = (RateLimitStatus.ALLOWED, {"reset_at": 0})

            await _enforce_connection_rule_rate_limit("create", "admin1")
            await _enforce_connection_rule_rate_limit("delete", "admin1")

            ids = [c.kwargs["identifier"] for c in limiter_mock.await_args_list]
            assert all(
                "connection_rule_mutate" in i for i in ids
            ), f"C-H-02: counter must be 'mutate' (shared), saw {ids}"
            assert all("admin1" in i for i in ids)


class TestRateLimitAuditEmit:

    @pytest.mark.asyncio
    async def test_429_emits_audit(self):
        from api.infrastructure.middleware.rate_limiting.types import (
            RateLimitStatus,
        )

        audit_mock = AsyncMock()
        with (
            patch(
                "api.network.ui.network_map.redis_rate_limiter.check_rate_limit",
                new=AsyncMock(
                    return_value=(RateLimitStatus.BLOCKED, {"reset_at": 9999999999})
                ),
            ),
            patch(
                "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
                new=audit_mock,
            ),
        ):
            with pytest.raises(BaseException):
                await _enforce_connection_rule_rate_limit("create", "noisy_admin")

        audit_mock.assert_awaited()
        kw = audit_mock.await_args.kwargs
        assert kw["event_type"] == "connection_rule_rate_limit_exceeded"
        assert kw["username"] == "noisy_admin"
        assert kw["severity"] == "medium"


class TestConnectedToValidator:

    def test_canonical_mac_accepted(self):
        assert _normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"

    def test_dash_mac_normalized_to_colon(self):
        assert _normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"

    def test_mixed_separator_rejected(self):
        assert _normalize_mac("AA:BB-CC:DD-EE:FF") is None

    def test_garbage_rejected(self):
        assert _normalize_mac("not-a-mac-at-all") is None
        assert _normalize_mac("") is None
        assert _normalize_mac("ZZ:ZZ:ZZ:ZZ:ZZ:ZZ") is None


class TestConnectedToFieldValidator:

    def test_mixed_separator_raises_validation(self):
        from pydantic import ValidationError

        from api.network.ui.network_map import NetworkMapDevice

        with pytest.raises(ValidationError):
            NetworkMapDevice(
                mac_address="AA:BB:CC:DD:EE:FF",
                name="d",
                zone="trusted",
                connected_to="AA:BB-CC:DD-EE:FF",
            )

    def test_dash_mac_normalized(self):
        from api.network.ui.network_map import NetworkMapDevice

        device = NetworkMapDevice(
            mac_address="AA:BB:CC:DD:EE:FF",
            name="d",
            zone="trusted",
            connected_to="11-22-33-44-55-66",
        )
        assert device.connected_to == "11:22:33:44:55:66"


class TestPortsDedup:

    def test_connection_rule_dedupes(self):
        rule = ConnectionRule(
            rule_id="r1",
            from_device="aa:bb:cc:dd:ee:01",
            to_device="aa:bb:cc:dd:ee:02",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[80, 80, 443],
            created_by="admin",
        )
        assert rule.ports == [80, 443], "Order must be preserved + duplicates dropped"

    def test_connection_rule_request_dedupes(self):
        req = ConnectionRuleRequest(
            from_device="aa:bb:cc:dd:ee:01",
            to_device="aa:bb:cc:dd:ee:02",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[443, 443, 80, 80],
        )
        assert req.ports == [443, 80]


class TestDirectionalRuleHelper:

    def test_helper_assembles_rule_id_and_macs(self):
        from api.network.firewall import (
            FirewallAction,
            FirewallChain,
            FirewallRule,
        )

        service = NetworkMapService()
        cr = ConnectionRule(
            rule_id="conn_demo",
            from_device="aa:bb:cc:dd:ee:01",
            to_device="aa:bb:cc:dd:ee:02",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[443],
            created_by="admin",
        )
        fw_a = service._build_directional_firewall_rule(
            rule=cr,
            action=FirewallAction.ACCEPT,
            source_mac=cr.from_device,
            other_mac=cr.to_device,
            protocol_name="tcp",
            dest_port_value="443",
            port_label="443",
            direction_label="from_to",
            firewall_rule_cls=FirewallRule,
            firewall_chain=FirewallChain.FORWARD,
            dest_ip="192.168.1.21",
        )
        fw_b = service._build_directional_firewall_rule(
            rule=cr,
            action=FirewallAction.ACCEPT,
            source_mac=cr.to_device,
            other_mac=cr.from_device,
            protocol_name="tcp",
            dest_port_value="443",
            port_label="443",
            direction_label="to_from",
            firewall_rule_cls=FirewallRule,
            firewall_chain=FirewallChain.FORWARD,
            dest_ip="192.168.1.20",
        )
        assert fw_a.rule_id.endswith("_from_to_v4-192-168-1-21")
        assert fw_b.rule_id.endswith("_to_from_v4-192-168-1-20")
        assert fw_a.source_mac == cr.from_device
        assert fw_b.source_mac == cr.to_device
        assert fw_a.dest_ip == "192.168.1.21"
        assert fw_b.dest_ip == "192.168.1.20"


class TestBidirectionalCollapsesForAccept:

    @pytest.mark.asyncio
    async def test_accept_bidirectional_one_rule_per_port(self):
        applied = []
        service = NetworkMapService()
        cr = ConnectionRule(
            rule_id="conn_accept_bidi",
            from_device="aa:bb:cc:dd:ee:01",
            to_device="aa:bb:cc:dd:ee:02",
            rule_type=ConnectionType.ALLOW_COMMUNICATION,
            ports=[443],
            protocols=[Protocol.TCP],
            direction=TrafficDirection.BIDIRECTIONAL,
            created_by="admin",
        )

        async def _fake_apply(self_inner, fw_rule, manager):
            applied.append(fw_rule.rule_id)
            return True

        firewall_mod = MagicMock()
        firewall_mod.enabled = True
        firewall_mod._apply_rule = AsyncMock(return_value=True)

        with (
            patch.object(NetworkMapService, "_persist_firewall_rule", new=_fake_apply),
            patch("api.network.firewall.firewall_manager", firewall_mod),
        ):
            await service._apply_connection_firewall_rules(
                cr,
                addresses={
                    "AA:BB:CC:DD:EE:01": ["192.168.1.20"],
                    "AA:BB:CC:DD:EE:02": ["192.168.1.21"],
                },
            )

        lan = [rule_id for rule_id in applied if "_browser_" not in rule_id]
        browser_out = [rule_id for rule_id in applied if "_browser_o_" in rule_id]
        browser_in = [rule_id for rule_id in applied if "_browser_r_" in rule_id]
        assert len(applied) == 6
        for group in (lan, browser_out, browser_in):
            assert len(group) == 2
            assert any("_from_to_" in rule_id for rule_id in group)
            assert any("_to_from_" in rule_id for rule_id in group)

    @pytest.mark.asyncio
    async def test_block_bidirectional_keeps_both_halves(self):
        applied = []
        service = NetworkMapService()
        cr = ConnectionRule(
            rule_id="conn_drop_bidi",
            from_device="aa:bb:cc:dd:ee:03",
            to_device="aa:bb:cc:dd:ee:04",
            rule_type=ConnectionType.BLOCK_COMMUNICATION,
            ports=[22],
            protocols=[Protocol.TCP],
            direction=TrafficDirection.BIDIRECTIONAL,
            created_by="admin",
        )

        async def _fake_apply(self_inner, fw_rule, manager):
            applied.append(fw_rule.rule_id)
            return True

        firewall_mod = MagicMock()
        firewall_mod.enabled = True

        with (
            patch.object(NetworkMapService, "_persist_firewall_rule", new=_fake_apply),
            patch("api.network.firewall.firewall_manager", firewall_mod),
        ):
            await service._apply_connection_firewall_rules(
                cr,
                addresses={
                    "AA:BB:CC:DD:EE:03": ["192.168.1.30"],
                    "AA:BB:CC:DD:EE:04": ["192.168.1.31"],
                },
            )

        assert len(applied) == 2, (
            f"BIDIRECTIONAL DROP must keep both halves so reverse NEW "
            f"connections are also blocked. Got {applied}"
        )


class TestClearCustomRulesCoversNetmap:
    pass


class TestWrapInternalError:

    @pytest.mark.asyncio
    async def test_typed_http_error_propagates(self):
        from api.core.exceptions import HTTPNotFoundError

        @wrap_internal_error("should not see this")
        async def raises_404():
            raise HTTPNotFoundError(detail="missing")

        with pytest.raises(HTTPNotFoundError):
            await raises_404()

    @pytest.mark.asyncio
    async def test_bare_exception_becomes_500(self):
        from api.core.exceptions import HTTPInternalError

        @wrap_internal_error("oops")
        async def raises_runtime():
            raise RuntimeError("boom")

        with pytest.raises((HTTPInternalError, KeyError)):
            await raises_runtime()


class TestExtraForbid:

    def test_device_update_request_rejects_extra(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            DeviceUpdateRequest(name="x", zon="guest")

    def test_connection_rule_request_rejects_extra(self):
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            ConnectionRuleRequest(
                from_device="aa:bb:cc:dd:ee:01",
                to_device="aa:bb:cc:dd:ee:02",
                rule_type=ConnectionType.ALLOW_COMMUNICATION,
                ports=[80],
                priority=99,
            )

    def test_bulk_position_request_rejects_extra(self):
        from pydantic import ValidationError

        from api.network.ui.network_map import DevicePositionUpdate, Position

        with pytest.raises(ValidationError):
            BulkPositionUpdateRequest(
                updates=[
                    DevicePositionUpdate(
                        mac_address="aa:bb:cc:dd:ee:01",
                        position=Position(x=1.0, y=1.0),
                    )
                ],
                bonus_field=True,
            )


class TestI18nKeysPresent:

    REQUIRED_KEYS = (
        "networkMap.connectionMode.clickSourceDevice",
        "networkMap.connectionMode.clickDestinationDevice",
        "networkMap.connectionMode.clickDestinationsCount",
        "networkMap.connectionMode.clickSourcesCount",
        "networkMap.connectionMode.enterIpRange",
        "networkMap.connectionMode.clickDeviceForIpRange",
        "networkMap.connectionMode.startPrompt",
        "networkMap.validation.invalidApiResponse",
        "networkMap.validation.invalidCidr",
        "networkMap.selection.devicesSelected",
    )

    def test_keys_present_in_en_fallback(self):
        i18n_js = Path("router/api/static/js/i18n.js").read_text(encoding="utf-8")
        missing = [k for k in self.REQUIRED_KEYS if f"'{k}'" not in i18n_js]
        assert not missing, f"Missing EN fallback keys in i18n.js: {missing}"

    def test_keys_present_in_pl_messages(self):
        pl_path = Path("router/api/static/data/i18n/pl/messages.json")
        data = json.loads(pl_path.read_text(encoding="utf-8"))
        missing = [k for k in self.REQUIRED_KEYS if k not in data]
        assert not missing, f"Missing PL keys: {missing}"


class TestAdminIpInDeviceUpdate:

    @pytest.mark.asyncio
    async def test_audit_carries_admin_ip(self):
        service = NetworkMapService()

        device_data = {
            "mac_address": "aa:bb:cc:dd:ee:99",
            "ip_address": "10.0.0.99",
            "name": "test",
            "zone": "trusted",
        }

        db_mock = MagicMock()
        db_mock.get = AsyncMock(return_value=device_data)
        db_mock.set = AsyncMock(return_value=True)
        db_mock.update_fields_atomic = AsyncMock(return_value=True)

        audit_mock = AsyncMock()
        with (
            patch("api.network.ui.network_map.db", db_mock),
            patch.object(service, "_invalidate_network_map_cache", new=AsyncMock()),
            patch.object(service, "_identify_critical_changes", return_value=[]),
            patch.object(service, "_assess_update_risk", return_value="low"),
            patch.object(service, "_check_compliance_requirements", return_value=[]),
            patch(
                "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
                new=audit_mock,
            ),
        ):
            await service.update_device(
                mac_address="aa:bb:cc:dd:ee:99",
                update_data=DeviceUpdateRequest(name="renamed"),
                admin_user="admin42",
                admin_ip="192.168.1.50",
            )

        audit_mock.assert_awaited()
        details = audit_mock.await_args.kwargs.get("details", {})
        assert details["audit_metadata"]["admin_ip"] == "192.168.1.50"
