from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.firewall import FirewallChain, FirewallRule
from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkMapService,
    Protocol,
    TrafficDirection,
)

PEER = {"AA:BB:CC:DD:EE:02": ["192.168.1.50"]}


def _make_rule(ports: list[int]) -> ConnectionRule:
    return ConnectionRule.model_construct(
        rule_id="iter3-h03",
        from_device="AA:BB:CC:DD:EE:01",
        to_device="AA:BB:CC:DD:EE:02",
        rule_type=ConnectionType.BLOCK_COMMUNICATION,
        ports=ports,
        protocols=[Protocol.TCP],
        direction=TrafficDirection.FROM_TO,
        created_by="test",
        active=True,
        firewall_rule_ids=[],
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("ports_input", [[], [0]])
async def test_empty_ports_creates_one_rule_without_dport(
    ports_input: list[int],
) -> None:
    rule = _make_rule(ports=ports_input)
    service = NetworkMapService()

    captured_rules: list[FirewallRule] = []

    async def fake_apply_rule(fw_rule: FirewallRule) -> bool:
        captured_rules.append(fw_rule)
        return True

    fw_module = MagicMock()
    fw_module.firewall_manager = MagicMock(
        enabled=True, _apply_rule=AsyncMock(side_effect=fake_apply_rule)
    )
    fw_module.FirewallRule = FirewallRule
    fw_module.FirewallChain = FirewallChain
    from api.network.firewall import FirewallAction

    fw_module.FirewallAction = FirewallAction

    db_mock = MagicMock()
    db_mock.set = AsyncMock(return_value=True)

    with (
        patch.dict(
            "sys.modules",
            {"api.network.firewall": fw_module},
        ),
        patch("api.network.ui.network_map.db", db_mock),
    ):
        rule.created_at = datetime.now(UTC)
        rule_ids = await service._apply_connection_firewall_rules(rule, addresses=PEER)

    assert len(captured_rules) == 1, (
        f"Expected exactly one firewall rule for all-ports, got "
        f"{len(captured_rules)}: {[r.rule_id for r in captured_rules]}"
    )
    fw_rule = captured_rules[0]
    assert fw_rule.dest_port is None, (
        "All-ports rule must have dest_port=None so FirewallManager "
        f"omits --dport; got dest_port={fw_rule.dest_port!r}."
    )
    assert (
        "_all_" in fw_rule.rule_id
    ), f"Rule ID must use the 'all' label for the port slot; got {fw_rule.rule_id}"
    assert fw_rule.dest_ip == "192.168.1.50"
    db_mock.set.assert_awaited()
    assert rule_ids == [fw_rule.rule_id]


@pytest.mark.asyncio
async def test_explicit_port_list_still_emits_per_port_rules() -> None:
    rule = ConnectionRule(
        rule_id="iter3-h03-sanity",
        from_device="AA:BB:CC:DD:EE:01",
        to_device="AA:BB:CC:DD:EE:02",
        rule_type=ConnectionType.BLOCK_COMMUNICATION,
        ports=[80, 443],
        protocols=[Protocol.TCP],
        direction=TrafficDirection.FROM_TO,
        created_by="test",
    )
    service = NetworkMapService()

    captured_rules: list[FirewallRule] = []

    async def fake_apply_rule(fw_rule: FirewallRule) -> bool:
        captured_rules.append(fw_rule)
        return True

    fw_module = MagicMock()
    fw_module.firewall_manager = MagicMock(
        enabled=True, _apply_rule=AsyncMock(side_effect=fake_apply_rule)
    )
    fw_module.FirewallRule = FirewallRule
    fw_module.FirewallChain = FirewallChain
    from api.network.firewall import FirewallAction

    fw_module.FirewallAction = FirewallAction

    db_mock = MagicMock()
    db_mock.set = AsyncMock(return_value=True)

    with (
        patch.dict(
            "sys.modules",
            {"api.network.firewall": fw_module},
        ),
        patch("api.network.ui.network_map.db", db_mock),
    ):
        rule_ids = await service._apply_connection_firewall_rules(rule, addresses=PEER)

    assert len(captured_rules) == 2
    for fw_rule, expected_port in zip(captured_rules, ["80", "443"], strict=True):
        assert fw_rule.dest_port == expected_port
    assert len(rule_ids) == 2
