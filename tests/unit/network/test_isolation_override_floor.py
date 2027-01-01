from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkSecurityValidator,
    Protocol,
    TrafficDirection,
)


def _make_rule(from_device: str, to_device: str) -> ConnectionRule:
    return ConnectionRule(
        rule_id="test-iso-1",
        from_device=from_device,
        to_device=to_device,
        rule_type=ConnectionType.ALLOW_COMMUNICATION,
        ports=[80],
        protocols=[Protocol.TCP],
        direction=TrafficDirection.FROM_TO,
        created_by="test",
    )


def _make_db_mock(
    *,
    from_zone: str,
    to_zone: str,
    isolation_override: dict | None = None,
) -> MagicMock:

    from_device_record = {
        "mac_address": "AA:BB:CC:DD:EE:01",
        "zone": from_zone,
    }
    to_device_record = {
        "mac_address": "AA:BB:CC:DD:EE:02",
        "zone": to_zone,
    }

    zone_records: dict[str, dict] = {
        from_zone: {"name": from_zone, "inter_zone_access": {}},
        to_zone: {"name": to_zone, "inter_zone_access": {}},
    }
    if isolation_override is not None:
        zone_records["isolation"] = {
            "name": "isolation",
            "inter_zone_access": isolation_override,
        }

    async def fake_get(key: str):
        if key.startswith("device_info:"):
            mac = key.split(":", 1)[1]
            if mac.endswith("01"):
                return from_device_record
            return to_device_record
        if key.startswith("network_zone:"):
            zone = key.split(":", 1)[1]
            return zone_records.get(zone)
        return None

    db_mock = MagicMock()
    db_mock.get = AsyncMock(side_effect=fake_get)
    return db_mock


@pytest.mark.asyncio
async def test_isolation_to_trusted_blocked_even_with_redis_override():
    validator = NetworkSecurityValidator()
    rule = _make_rule("AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02")

    db_mock = _make_db_mock(
        from_zone="isolation",
        to_zone="trusted",
        isolation_override={"trusted": True},
    )

    audit_mock = AsyncMock()
    fake_audit_module = MagicMock()
    fake_audit_module.audit_logger = MagicMock(log_security_event=audit_mock)

    with (
        patch("api.network.ui.network_map.db", db_mock),
        patch.dict(
            "sys.modules",
            {"api.infrastructure.logging.audit_logger": fake_audit_module},
        ),
        patch.object(
            validator,
            "validate_device_existence",
            new=AsyncMock(return_value=MagicMock(is_valid=True)),
        ),
    ):
        result = await validator._validate_zone_compatibility(rule)

    assert result.is_valid is False, (
        "isolation → trusted with Redis override must still be denied "
        "(hard-floor); the matrix entry is False and dynamic override "
        "must not win for isolation."
    )
    audit_mock.assert_awaited()
    awaited_kwargs = audit_mock.await_args.kwargs
    assert awaited_kwargs["event_type"] == "isolation_override_blocked"
    assert awaited_kwargs["severity"] == "high"


@pytest.mark.asyncio
async def test_trusted_to_trusted_dynamic_override_still_works():
    validator = NetworkSecurityValidator()
    rule = _make_rule("AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02")

    from_device_record = {"mac_address": "AA:BB:CC:DD:EE:01", "zone": "guest"}
    to_device_record = {"mac_address": "AA:BB:CC:DD:EE:02", "zone": "trusted"}

    async def fake_get(key: str):
        if key.startswith("device_info:"):
            mac = key.split(":", 1)[1]
            return from_device_record if mac.endswith("01") else to_device_record
        if key == "network_zone:guest":
            return {"name": "guest", "inter_zone_access": {"trusted": True}}
        if key == "network_zone:trusted":
            return {
                "name": "trusted",
                "inter_zone_access": {"guest": True},
            }
        return None

    db_mock = MagicMock()
    db_mock.get = AsyncMock(side_effect=fake_get)

    audit_mock = AsyncMock()
    fake_audit_module = MagicMock()
    fake_audit_module.audit_logger = MagicMock(log_security_event=audit_mock)

    with (
        patch("api.network.ui.network_map.db", db_mock),
        patch.dict(
            "sys.modules",
            {"api.infrastructure.logging.audit_logger": fake_audit_module},
        ),
        patch.object(
            validator,
            "validate_device_existence",
            new=AsyncMock(return_value=MagicMock(is_valid=True)),
        ),
    ):
        result = await validator._validate_zone_compatibility(rule)

    assert result.is_valid is True, (
        "guest → trusted with inter_zone_access override should pass "
        "(no isolation involved → hard-floor must not fire)."
    )
    audit_mock.assert_not_awaited()
