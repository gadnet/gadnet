from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_network_ui_helpers import (  # noqa: F401
    audit,
    event_types,
    fake_db,
    rule,
    store_rule,
)

from api.network.ui import network_map as nm

MAC_A = "aa:00:00:00:00:01"
MAC_B = "aa:00:00:00:00:02"


def _validator() -> nm.NetworkSecurityValidator:
    return nm.NetworkSecurityValidator()


def _zones(db, from_zone: str, to_zone: str) -> None:
    db.store[f"device_info:{MAC_A}"] = {"mac_address": MAC_A, "zone": from_zone}
    db.store[f"device_info:{MAC_B}"] = {"mac_address": MAC_B, "zone": to_zone}


class TestDeviceExistence:
    async def test_mac_found(self, fake_db):  # noqa: F811
        fake_db.store[f"device_info:{MAC_A}"] = {"device_uuid": "uuid-1"}
        result = await _validator().validate_device_existence(MAC_A, "from_device")
        assert result.is_valid
        assert result.data == {"mac_address": MAC_A, "device_uuid": "uuid-1"}

    async def test_mac_missing(self, fake_db):  # noqa: F811
        result = await _validator().validate_device_existence(MAC_A, "from_device")
        assert not result.is_valid
        assert "from_device: Device with MAC" in result.errors[0]

    async def test_uuid_found_and_missing(self, fake_db):  # noqa: F811
        fake_db.store["device_uuid:abc-1"] = {"mac_address": MAC_B}
        found = await _validator().validate_device_existence("ABC-1", "to_device")
        assert found.data == {"mac_address": MAC_B, "device_uuid": "ABC-1"}
        missing = await _validator().validate_device_existence("zzz", "to_device")
        assert not missing.is_valid
        assert "UUID 'zzz' not found" in missing.errors[0]

    async def test_backend_error(self, fake_db):  # noqa: F811
        fake_db.fail.add("get")
        result = await _validator().validate_device_existence(MAC_A)
        assert not result.is_valid
        assert "Validation failed" in result.errors[0]


class TestZoneCompatibility:
    async def test_missing_device(self, fake_db):  # noqa: F811
        result = await _validator()._validate_zone_compatibility(rule())
        assert result.errors == ["One or both devices not found"]

    async def test_bidirectional_trusted_pair_allowed(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "trusted")
        result = await _validator()._validate_zone_compatibility(
            rule(direction=nm.TrafficDirection.BIDIRECTIONAL)
        )
        assert result.is_valid and result.warnings == []

    async def test_bidirectional_trusted_guest_refused(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "guest")
        result = await _validator()._validate_zone_compatibility(
            rule(direction=nm.TrafficDirection.BIDIRECTIONAL)
        )
        assert not result.is_valid
        assert "Bidirectional communication not allowed" in result.errors[0]

    async def test_from_to_and_to_from(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "guest")
        forward = await _validator()._validate_zone_compatibility(rule())
        reverse = await _validator()._validate_zone_compatibility(
            rule(direction=nm.TrafficDirection.TO_FROM)
        )
        assert forward.is_valid
        assert not reverse.is_valid
        assert reverse.errors == [
            "Communication not allowed from trusted to guest zone"
        ]

    async def test_dynamic_override_both_directions_with_warnings(
        self, fake_db  # noqa: F811
    ):
        _zones(fake_db, "guest", "trusted")
        fake_db.store["network_zone:guest"] = {"inter_zone_access": {"trusted": True}}
        fake_db.store["network_zone:trusted"] = {"inter_zone_access": {"guest": True}}
        result = await _validator()._validate_zone_compatibility(
            rule(direction=nm.TrafficDirection.BIDIRECTIONAL)
        )
        assert result.is_valid
        assert result.warnings == [
            "Cross-zone rule: guest -> trusted (allowed by zone config)",
            "Cross-zone rule: trusted -> guest (allowed by zone config)",
            "Guest to trusted communication should be carefully reviewed",
        ]

    async def test_iot_to_trusted_override_warns(self, fake_db):  # noqa: F811
        _zones(fake_db, "iot", "trusted")
        fake_db.store["network_zone:iot"] = {"inter_zone_access": {"trusted": True}}
        result = await _validator()._validate_zone_compatibility(rule())
        assert result.is_valid
        assert "IoT to trusted communication should be limited and monitored" in (
            result.warnings
        )

    async def test_isolation_override_blocked_and_audited(
        self, fake_db, audit  # noqa: F811
    ):
        _zones(fake_db, "isolation", "trusted")
        fake_db.store["network_zone:isolation"] = {
            "inter_zone_access": {"trusted": True}
        }
        fake_db.store["network_zone:trusted"] = {
            "inter_zone_access": {"isolation": True}
        }
        result = await _validator()._validate_zone_compatibility(
            rule(direction=nm.TrafficDirection.BIDIRECTIONAL)
        )
        assert not result.is_valid
        assert event_types(audit) == [
            "isolation_override_blocked",
            "isolation_override_blocked",
        ]
        directions = [
            c.kwargs["details"]["direction"]
            for c in audit.log_security_event.call_args_list
        ]
        assert directions == ["forward", "reverse"]

    async def test_isolation_audit_failure_is_swallowed(
        self, fake_db, audit  # noqa: F811
    ):
        audit.log_security_event.side_effect = RuntimeError("down")
        await _validator()._audit_isolation_override_blocked("a", "b", "forward")
        audit.log_security_event.assert_awaited_once()

    async def test_zone_config_read_error_uses_matrix(
        self, fake_db, monkeypatch
    ):  # noqa: F811
        _zones(fake_db, "trusted", "iot")
        real_get = fake_db.get

        async def flaky(key, default=None):
            if key.startswith("network_zone:"):
                raise RuntimeError("zone read failed")
            return await real_get(key, default)

        monkeypatch.setattr(fake_db, "get", flaky)
        result = await _validator()._validate_zone_compatibility(rule())
        assert result.is_valid

    async def test_unexpected_error(self, fake_db):  # noqa: F811
        fake_db.fail.add("get")
        result = await _validator()._validate_zone_compatibility(rule())
        assert not result.is_valid
        assert result.errors[0].startswith("Zone validation failed")


class TestPureChecks:
    def test_permissiveness(self):
        v = _validator()
        many = rule(ports=list(range(1000, 1012)))
        assert v._validate_permissiveness(many).warnings == [
            "Large number of ports specified (12)"
        ]
        r = rule()
        r.ports = list(range(1, 25))
        assert not v._validate_permissiveness(r).is_valid
        r.ports = []
        result = v._validate_permissiveness(r)
        assert result.errors == [
            "ALLOW_COMMUNICATION rules must specify specific ports"
        ]
        assert v._validate_permissiveness(rule(ports=[], all_traffic=True)).is_valid
        assert v._validate_permissiveness(rule(ports=[], protocols=["icmp"])).is_valid

    def test_time_constraints(self):
        v = _validator()
        assert v._validate_time_constraints(rule()).is_valid
        long = rule(temporary=True, expires_at=datetime.now(UTC) + timedelta(days=10))
        assert v._validate_time_constraints(long).warnings == [
            "Long-duration temporary rule (>7 days)"
        ]
        too_long = rule(
            temporary=True, expires_at=datetime.now(UTC) + timedelta(days=40)
        )
        assert v._validate_time_constraints(too_long).errors == [
            "Temporary rules cannot exceed 30 days duration"
        ]
        r = rule(temporary=True, expires_at=datetime.now(UTC) + timedelta(hours=1))
        r.expires_at = None
        assert not v._validate_time_constraints(r).is_valid

    def test_port_security(self):
        result = _validator()._validate_port_security(rule(ports=[22, 443, 50000]))
        assert result.warnings == [
            "Rule includes sensitive system ports: [22, 443]",
            "Rule includes high-numbered ports: [50000]",
        ]


class TestConflicts:
    async def test_no_candidates(self, fake_db):  # noqa: F811
        assert (await _validator()._check_rule_conflicts(rule())).is_valid

    async def test_overlap_detected_including_reverse(self, fake_db):  # noqa: F811
        existing = rule(rule_id="old", ports=[8080, 22])
        store_rule(fake_db, existing)
        reverse = rule(
            rule_id="new",
            from_device=MAC_B,
            to_device=MAC_A,
            direction=nm.TrafficDirection.BIDIRECTIONAL,
            ports=[22],
        )
        result = await _validator()._check_rule_conflicts(reverse)
        assert not result.is_valid
        assert "Rule old (ports: [22])" in result.errors[0]

    async def test_orphans_malformed_and_disjoint_ports(self, fake_db):  # noqa: F811
        existing = rule(rule_id="old", ports=[443])
        store_rule(fake_db, existing)
        fake_db.sets[f"connection_rule_by_device:{MAC_A}"].update({"ghost", "bad"})
        fake_db.store["connection_rule:bad"] = {"rule_id": "bad"}
        result = await _validator()._check_rule_conflicts(rule(ports=[80]))
        assert result.is_valid

    async def test_backend_error(self, fake_db):  # noqa: F811
        fake_db.fail.add("smembers")
        result = await _validator()._check_rule_conflicts(rule())
        assert result.errors[0].startswith("Conflict check failed")


class TestFullValidation:
    async def test_happy_path_collects_warnings(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "trusted")
        result = await _validator().validate_connection_rule(rule(ports=[22]))
        assert result.is_valid
        assert result.warnings == ["Rule includes sensitive system ports: [22]"]

    @pytest.mark.parametrize("missing", [MAC_A, MAC_B])
    async def test_missing_endpoint(self, fake_db, missing):  # noqa: F811
        _zones(fake_db, "trusted", "trusted")
        del fake_db.store[f"device_info:{missing}"]
        result = await _validator().validate_connection_rule(rule())
        assert not result.is_valid
        assert "not found" in result.errors[0]

    async def test_zone_refusal(self, fake_db):  # noqa: F811
        _zones(fake_db, "guest", "trusted")
        result = await _validator().validate_connection_rule(rule())
        assert result.errors == ["Communication not allowed from guest to trusted zone"]

    async def test_permissiveness_refusal(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "trusted")
        r = rule()
        r.ports = []
        result = await _validator().validate_connection_rule(r)
        assert result.errors == [
            "ALLOW_COMMUNICATION rules must specify specific ports"
        ]

    async def test_conflict_refusal(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "trusted")
        store_rule(fake_db, rule(rule_id="old"))
        result = await _validator().validate_connection_rule(rule(rule_id="new"))
        assert "conflicts with existing rules" in result.errors[0]

    async def test_time_refusal(self, fake_db):  # noqa: F811
        _zones(fake_db, "trusted", "trusted")
        r = rule(temporary=True, expires_at=datetime.now(UTC) + timedelta(days=60))
        result = await _validator().validate_connection_rule(r)
        assert result.errors == ["Temporary rules cannot exceed 30 days duration"]

    async def test_unexpected_exception(self, fake_db, monkeypatch):  # noqa: F811
        v = _validator()
        monkeypatch.setattr(
            v, "validate_device_existence", AsyncMock(side_effect=RuntimeError("x"))
        )
        result = await v.validate_connection_rule(rule())
        assert result.errors == ["Validation error: x"]
