from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallRule,
)
from api.network.firewall_nft import render_rule


def _conn_rule():
    from api.network.ui.network_map import (
        ConnectionRule,
        ConnectionType,
        Protocol,
        TrafficDirection,
    )

    return ConnectionRule(
        rule_id=str(uuid4())[:8],
        rule_type=ConnectionType.ALLOW_COMMUNICATION,
        from_device="AA:BB:CC:DD:EE:01",
        to_device="AA:BB:CC:DD:EE:02",
        ports=[80],
        protocols=[Protocol.TCP],
        direction=TrafficDirection.FROM_TO,
        created_by="admin",
        created_at=datetime.now(UTC),
    )


@pytest.mark.asyncio
async def test_connection_rule_lines_carry_one_destination_per_peer_address():
    from api.network.ui.network_map import NetworkMapService

    service = NetworkMapService()
    fake_manager = AsyncMock()
    fake_manager.enabled = True
    fake_manager._apply_rule = AsyncMock(return_value=True)
    fake_db = AsyncMock()

    with patch("api.network.firewall.firewall_manager", fake_manager), patch(
        "api.network.ui.network_map.db", fake_db
    ):
        await service._apply_connection_firewall_rules(
            _conn_rule(),
            addresses={"AA:BB:CC:DD:EE:02": ["fd00::2", "192.168.1.50"]},
        )

    lines = [call.args[0] for call in fake_manager._apply_rule.await_args_list]
    assert [fw.dest_ip for fw in lines] == ["192.168.1.50", "fd00::2"]
    assert all(fw.source_mac == "AA:BB:CC:DD:EE:01" for fw in lines)


def _fw_rule(**kw) -> FirewallRule:
    data = {
        "rule_id": "netmap_ab12_from_to",
        "chain": FirewallChain.FORWARD,
        "action": FirewallAction.ACCEPT,
        "source_mac": "aa:bb:cc:dd:ee:01",
        "created_at": datetime.now(UTC),
        "created_by": "admin",
    }
    return FirewallRule(**(data | kw))


def test_each_family_renders_its_own_destination():
    v4 = render_rule(_fw_rule(dest_ip="192.168.1.50", family="ipv4"), "x")
    v6 = render_rule(_fw_rule(dest_ip="fd00::2", family="ipv6"), "x")
    assert v4.startswith("meta nfproto ipv4 ip daddr 192.168.1.50 ")
    assert v6.startswith("meta nfproto ipv6 ip6 daddr fd00::2 ")


def test_ipv6_failsafe_drop_never_touches_ipv4():
    rule = render_rule(_fw_rule(action=FirewallAction.DROP, family="ipv6"), "x")
    assert rule.startswith("meta nfproto ipv6 ether saddr aa:bb:cc:dd:ee:01 ")
    assert " drop " in rule


def test_an_ipv6_address_without_a_family_is_refused():
    with pytest.raises(ValueError):
        render_rule(_fw_rule(rule_id="device_1", dest_ip="fd00::2"), "x")


def test_an_address_less_mac_rule_covers_both_families_in_one_rule():
    rule = render_rule(_fw_rule(rule_id="device_1"), "x")
    assert rule.startswith("ether saddr aa:bb:cc:dd:ee:01 ")
