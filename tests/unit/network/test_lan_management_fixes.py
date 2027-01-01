import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.auth.models import ActiveUserSession, UserSessionPolicy
from api.auth.user_context.auth import UserContextAuthenticator
from api.infrastructure.validation.core.base import ValidationResult
from api.network import firewall as fw
from api.network.ui import network_map as nm

A = "AA:00:00:00:00:01"
B = "AA:00:00:00:00:02"
C = "AA:00:00:00:00:03"
ADDRESSES = {A: ["192.168.1.20"], B: ["192.168.1.30"], C: ["192.168.1.40"]}


def make_rule(**overrides):
    data = {
        "rule_id": "test_rule",
        "from_device": A,
        "to_device": B,
        "ports": [443],
        "protocols": [nm.Protocol.TCP],
        "rule_type": nm.ConnectionType.ALLOW_COMMUNICATION,
        "direction": nm.TrafficDirection.BIDIRECTIONAL,
        "created_by": "admin",
        "priority": 100,
    }
    return nm.ConnectionRule(**(data | overrides))


def plan(r):
    return nm.NetworkMapService.__new__(
        nm.NetworkMapService
    ).plan_connection_firewall_rules(r, ADDRESSES, warn=False, ipv6_failsafe=False)


def test_lan_03_bidirectional_allow_installs_both_directions():
    entries = plan(make_rule(direction=nm.TrafficDirection.BIDIRECTIONAL))
    pairs = [(x.source_mac, x.dest_ip) for x in entries]
    assert (A, ADDRESSES[B][0]) in pairs
    assert (B, ADDRESSES[A][0]) in pairs
    assert len(entries) == 2


def test_lan_04_priority_propagates_to_firewall_rules():
    entries_high = plan(make_rule(priority=50))
    entries_low = plan(make_rule(priority=900))
    assert all(x.priority == 50 for x in entries_high)
    assert all(x.priority == 900 for x in entries_low)


@pytest.mark.asyncio
async def test_lan_02_rapid_creates_do_not_collide_or_overwrite(monkeypatch):
    fixed = datetime.now(UTC)

    class Frozen(datetime):
        @classmethod
        def now(cls, *args, **kwargs):  # noqa: ARG003
            return fixed

    monkeypatch.setattr(nm, "datetime", Frozen)
    store = {}

    async def save(key, value, **kwargs):
        store[key] = value

    db = SimpleNamespace(get=AsyncMock(return_value=None), set=save, sadd=AsyncMock())
    monkeypatch.setattr(nm, "db", db)

    service = nm.NetworkMapService.__new__(nm.NetworkMapService)
    service._rule_creation_lock = asyncio.Lock()
    service.security_validator = SimpleNamespace(
        validate_connection_rule=AsyncMock(return_value=ValidationResult())
    )
    service._apply_connection_firewall_rules = AsyncMock(return_value=[])
    service._sync_scope_ip_index = AsyncMock()
    service._log_rule_creation = AsyncMock()
    service._invalidate_network_map_cache = AsyncMock()

    def request(peer):
        return nm.ConnectionRuleRequest(
            from_device=A,
            to_device=peer,
            from_device_uuid="uuid-a",
            to_device_uuid=f"uuid-{peer[-1]}",
            rule_type="allow_communication",
            ports=[443],
        )

    first = await service.create_connection_rule(request(B), "admin")
    second = await service.create_connection_rule(request(C), "admin")

    assert first.rule_id != second.rule_id
    assert len(store) == 2
    assert service._apply_connection_firewall_rules.await_count == 2


@pytest.mark.asyncio
async def test_lan_05_auth_apply_returns_false_on_firewall_rejection(monkeypatch):
    manager = SimpleNamespace(add_device_to_zone=AsyncMock(return_value=False))
    monkeypatch.setattr(fw, "FirewallManager", MagicMock(return_value=manager))
    session = ActiveUserSession(
        device_mac=A,
        username="alice",
        zone="trusted",
        policy_id="audit",
        ip_address=ADDRESSES[A][0],
    )
    policy = UserSessionPolicy(
        username="alice",
        device_name="Laptop",
        created_by="admin",
        allowed_zones=["trusted"],
    )
    assert (
        await UserContextAuthenticator()._apply_firewall_rules(session, policy) is False
    )
    manager.add_device_to_zone.assert_awaited_once()


@pytest.mark.asyncio
async def test_lan_07_custom_zone_accepts_and_is_cleaned_up(monkeypatch):
    config = SimpleNamespace(
        network=SimpleNamespace(allowed_zones=lambda: {"trusted", "custom_lan"})
    )
    monkeypatch.setattr("api.core.config.get_config", lambda: config)

    manager = object.__new__(fw.FirewallManager)
    manager.remove_device_rule = AsyncMock(return_value=True)
    manager.add_device_rule = AsyncMock(return_value="device_a")

    assert await manager.add_device_to_zone(A, "custom_lan", temporary=True)
    assert (
        manager.add_device_rule.await_args.kwargs["action"] == fw.FirewallAction.ACCEPT
    )

    removed_zones = [
        call.args[1] for call in manager.remove_device_rule.await_args_list
    ]
    assert "custom_lan" in removed_zones
