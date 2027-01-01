from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_ui_helpers import (  # noqa: F401
    audit,
    event_types,
    fake_db,
    make_user,
    rule,
    store_rule,
)
from pydantic import ValidationError

from api.core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.ui import network_map as nm

MAC_A = "aa:00:00:00:00:01"
MAC_B = "aa:00:00:00:00:02"


class TestSmallHelpers:
    def test_normalize_mac(self):
        assert nm._normalize_mac(" AA-BB-CC-DD-EE-FF ") == "aa:bb:cc:dd:ee:ff"
        assert nm._normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
        assert nm._normalize_mac("aa:bb-cc:dd-ee:ff") is None
        assert nm._normalize_mac(123) is None  # type: ignore[arg-type]

    def test_infra_persist_interval_falls_back_on_config_error(self, monkeypatch):
        from api.core import config as config_module

        def boom():
            raise RuntimeError("no env")

        monkeypatch.setattr(config_module, "get_config", boom)
        assert nm._infra_persist_interval() == 300.0

    def test_infra_persist_interval_reads_config(self, monkeypatch):
        from api.core import config as config_module

        cfg = SimpleNamespace(
            monitoring=SimpleNamespace(NETWORK_MAP_INFRA_PERSIST_SEC=12)
        )
        monkeypatch.setattr(config_module, "get_config", lambda: cfg)
        assert nm._infra_persist_interval() == 12.0

    async def test_wrap_internal_error_maps_generic_exception(self):
        @nm.wrap_internal_error("Boom happened")
        async def broken():
            raise KeyError("x")

        with pytest.raises(HTTPInternalError):
            await broken()

    async def test_wrap_internal_error_passes_typed_errors(self):
        @nm.wrap_internal_error("Boom happened")
        async def missing():
            raise HTTPNotFoundError(detail="gone")

        with pytest.raises(HTTPNotFoundError):
            await missing()

    def test_extract_client_ip_prefers_first_forwarded_hop(self):
        req = SimpleNamespace(headers={"x-forwarded-for": " 10.0.0.5 , 10.0.0.9"})
        assert nm._extract_client_ip(req) == "10.0.0.5"

    def test_extract_client_ip_falls_back(self, monkeypatch):
        monkeypatch.setattr(nm, "get_client_ip", lambda request: "192.168.1.40")
        req = SimpleNamespace(headers={"x-forwarded-for": " "})
        assert nm._extract_client_ip(req) == "192.168.1.40"

    def test_extract_client_ip_swallows_errors(self):
        assert nm._extract_client_ip(SimpleNamespace()) is None

    def test_action_mapping(self):
        from api.network.firewall import FirewallAction

        assert (
            nm._action_for_connection_type(nm.ConnectionType.ALLOW_COMMUNICATION)
            == FirewallAction.ACCEPT
        )
        assert (
            nm._action_for_connection_type(nm.ConnectionType.LOG_ONLY)
            == FirewallAction.LOG
        )
        assert (
            nm._action_for_connection_type(nm.ConnectionType.QUARANTINE)
            == FirewallAction.DROP
        )
        assert (
            nm._action_for_connection_type(nm.ConnectionType.HUB_ONLY)
            == FirewallAction.DROP
        )

    def test_validation_result_with_warnings(self):
        result = nm.create_validation_result_with_warnings(["a", "b"])
        assert result.is_valid is True
        assert result.warnings == ["a", "b"]


class TestRebuildIndex:
    async def test_noop_when_sentinel_present(self, fake_db):  # noqa: F811
        fake_db.store["connection_rule_index_rebuilt"] = {"rebuilt_count": 3}
        assert await nm.rebuild_rule_by_device_index() == 0

    async def test_indexes_rules_and_skips_bad_rows(self, fake_db):  # noqa: F811
        good = rule()
        fake_db.store[f"connection_rule:{good.rule_id}"] = good.model_dump()
        fake_db.store["connection_rule:broken"] = {"rule_id": "broken"}
        fake_db.store["connection_rule:empty"] = {}
        assert await nm.rebuild_rule_by_device_index() == 1
        assert fake_db.sets[f"connection_rule_by_device:{MAC_A}"] == {good.rule_id}
        assert fake_db.sets[f"connection_rule_by_device:{MAC_B}"] == {good.rule_id}
        assert fake_db.store["connection_rule_index_rebuilt"] == {"rebuilt_count": 1}

    async def test_returns_zero_on_backend_failure(self, fake_db):  # noqa: F811
        fake_db.fail.add("exists")
        assert await nm.rebuild_rule_by_device_index() == 0


class TestRateLimit:
    async def test_allowed_passes(self, monkeypatch):
        limiter = SimpleNamespace(
            check_rate_limit=AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
        )
        monkeypatch.setattr(nm, "redis_rate_limiter", limiter)
        await nm._enforce_connection_rule_rate_limit("create", "admin1")
        assert limiter.check_rate_limit.await_args.kwargs == {
            "identifier": "admin:connection_rule_mutate:admin1",
            "max_requests": 10,
            "window_seconds": 60,
        }

    async def test_blocked_raises_and_audits(self, monkeypatch, audit):  # noqa: F811
        blocked = [s for s in RateLimitStatus if s != RateLimitStatus.ALLOWED][0]
        limiter = SimpleNamespace(
            check_rate_limit=AsyncMock(return_value=(blocked, {"reset_at": 0}))
        )
        monkeypatch.setattr(nm, "redis_rate_limiter", limiter)
        with pytest.raises(HTTPRateLimitError):
            await nm._enforce_connection_rule_rate_limit("delete", "admin1")
        assert event_types(audit) == ["connection_rule_rate_limit_exceeded"]
        details = audit.log_security_event.await_args.kwargs["details"]
        assert details["action"] == "delete"
        assert details["remaining_seconds"] == 1

    async def test_blocked_audit_failure_still_raises(
        self, monkeypatch, audit
    ):  # noqa: F811
        blocked = [s for s in RateLimitStatus if s != RateLimitStatus.ALLOWED][0]
        monkeypatch.setattr(
            nm,
            "redis_rate_limiter",
            SimpleNamespace(check_rate_limit=AsyncMock(return_value=(blocked, {}))),
        )
        audit.log_security_event.side_effect = RuntimeError("audit down")
        with pytest.raises(HTTPRateLimitError):
            await nm._enforce_connection_rule_rate_limit("create", "admin1")


class TestValidateDeviceAccess:
    async def test_admin_always_allowed(self, fake_db):  # noqa: F811
        assert await nm.validate_device_access(MAC_A, make_user()) is True

    async def test_unknown_device_denied(self, fake_db):  # noqa: F811
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user) is False

    async def test_owner_allowed(self, fake_db):  # noqa: F811
        fake_db.store[f"device_info:{MAC_A}"] = {"owner": "bob"}
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user, "write") is True

    async def test_explicit_permission(self, fake_db):  # noqa: F811
        fake_db.store[f"device_info:{MAC_A}"] = {"username": "carol"}
        fake_db.store[f"device_permission:bob:{MAC_A}"] = {"permissions": ["write"]}
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user, "write") is True

    async def test_zone_grants_read_only(self, fake_db):  # noqa: F811
        fake_db.store[f"device_info:{MAC_A}"] = {"owner": "carol", "zone": "iot"}
        fake_db.store["user_zones:bob"] = {"allowed_zones": ["iot"]}
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user, "read") is True
        assert await nm.validate_device_access(MAC_A, user, "write") is False

    async def test_denied_emits_idor_audit(self, fake_db, audit):  # noqa: F811
        fake_db.store[f"device_info:{MAC_A}"] = {"owner": "carol", "zone": "iot"}
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user) is False
        assert event_types(audit) == ["idor_attempt_blocked"]

    async def test_denied_audit_failure_still_denies(
        self, fake_db, audit
    ):  # noqa: F811
        fake_db.store[f"device_info:{MAC_A}"] = {"owner": "carol"}
        audit.log_security_event.side_effect = RuntimeError("down")
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user) is False

    async def test_backend_error_fails_closed(self, fake_db):  # noqa: F811
        fake_db.fail.add("get")
        user = make_user("bob", roles=["user"])
        assert await nm.validate_device_access(MAC_A, user) is False


class TestModels:
    def test_device_parameters_validation(self):
        assert nm.DeviceParameters(subnet="10.0.0.0/24").subnet == "10.0.0.0/24"
        with pytest.raises(ValidationError, match="Invalid subnet"):
            nm.DeviceParameters(subnet="nope")
        with pytest.raises(ValidationError, match="Too many firewall rules"):
            nm.DeviceParameters(firewall_rules=["x"] * 51)
        with pytest.raises(ValidationError, match="too long"):
            nm.DeviceParameters(firewall_rules=["x" * 201])

    def test_network_map_device_field_normalisation(self):
        device = nm.NetworkMapDevice(
            mac_address=MAC_A,
            ip_address="10.0.0.2",
            name="dev",
            zone="trusted",
            hostname="  unknown ",
            os="x" * 200,
            identity_confidence="0.5",
            connected_to="AA-00-00-00-00-02",
        )
        assert device.hostname is None
        assert device.os == "x" * 128
        assert device.identity_confidence == 0.5
        assert device.connected_to == MAC_B

    def test_network_map_device_rejects_bad_values(self):
        with pytest.raises(ValidationError, match="Invalid IP address"):
            nm.NetworkMapDevice(
                mac_address=MAC_A, ip_address="999.1.1.1", name="d", zone="z"
            )
        with pytest.raises(ValidationError, match="connected_to"):
            nm.NetworkMapDevice(
                mac_address=MAC_A, name="d", zone="z", connected_to="00connectedto00"
            )

    def test_confidence_out_of_range_or_garbage_is_none(self):
        hi = nm.NetworkMapDevice(
            mac_address=MAC_A, name="d", zone="z", identity_confidence=3
        )
        bad = nm.NetworkMapDevice(
            mac_address=MAC_A, name="d", zone="z", identity_confidence="abc"
        )
        assert hi.identity_confidence is None
        assert bad.identity_confidence is None

    def test_connection_rule_aliases(self):
        r = rule(
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            from_aliases=["AA-00-00-00-00-09", "aa:00:00:00:00:09"],
        )
        assert r.from_aliases == ["aa:00:00:00:00:09"]
        with pytest.raises(ValidationError, match="alias is not a MAC"):
            rule(to_aliases=["nope"])

    def test_connection_rule_port_and_expiry_checks(self):
        assert rule(ports=[80, 80, 443]).ports == [80, 443]
        with pytest.raises(ValidationError, match="out of valid range"):
            rule(ports=[70000])
        with pytest.raises(ValidationError, match="only be set for temporary"):
            rule(expires_at=datetime.now(UTC) + timedelta(hours=1))
        with pytest.raises(ValidationError, match="required for temporary"):
            rule(temporary=True)
        with pytest.raises(ValidationError, match="in the future"):
            rule(temporary=True, expires_at=datetime.now(UTC) - timedelta(hours=1))

    def test_device_update_request_validation(self):
        req = nm.DeviceUpdateRequest(device_type="Smart_TV", tags=[" a ", "", "a", "b"])
        assert req.device_type == "tv"
        assert req.tags == ["a", "b"]
        assert nm.DeviceUpdateRequest(device_type=None).device_type is None
        assert nm.DeviceUpdateRequest(tags=None).tags is None
        with pytest.raises(ValidationError, match="Unknown device type"):
            nm.DeviceUpdateRequest(device_type="toaster")
        with pytest.raises(ValidationError, match="assign-zone"):
            nm.DeviceUpdateRequest(zone="guest")
        with pytest.raises(ValidationError, match="Tag too long"):
            nm.DeviceUpdateRequest(tags=["t" * 33])
        with pytest.raises(ValidationError):
            nm.DeviceUpdateRequest(zon="guest")

    def test_connection_rule_request_identifiers_and_protocols(self):
        with pytest.raises(ValidationError, match="from_device"):
            nm.ConnectionRuleRequest(
                to_device=MAC_B, rule_type=nm.ConnectionType.ALLOW_COMMUNICATION
            )
        with pytest.raises(ValidationError, match="to_device"):
            nm.ConnectionRuleRequest(
                from_device=MAC_A, rule_type=nm.ConnectionType.ALLOW_COMMUNICATION
            )
        allow = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.ALLOW_COMMUNICATION,
            ports=[80, 80],
        )
        assert allow.ports == [80]
        assert allow.protocols == [nm.Protocol.TCP]
        block_ports = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            ports=[22],
        )
        assert block_ports.protocols == [nm.Protocol.TCP, nm.Protocol.UDP]
        block_all = nm.ConnectionRuleRequest(
            from_device_uuid="u1",
            to_device_uuid="u2",
            rule_type=nm.ConnectionType.QUARANTINE,
        )
        assert block_all.protocols == [
            nm.Protocol.TCP,
            nm.Protocol.UDP,
            nm.Protocol.ICMP,
        ]
        explicit = nm.ConnectionRuleRequest(
            from_device=MAC_A,
            to_device=MAC_B,
            rule_type=nm.ConnectionType.BLOCK_COMMUNICATION,
            protocols=[nm.Protocol.UDP],
        )
        assert explicit.protocols == [nm.Protocol.UDP]
