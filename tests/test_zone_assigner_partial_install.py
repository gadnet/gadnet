from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.services.firewall_result import FirewallRuleCreationResult
from api.auth.services.zone_assigner import ZoneAssigner


@pytest.mark.asyncio
async def test_pre_create_reports_partial_failure_when_static_rule_fails() -> None:
    assigner = ZoneAssigner()
    assigner._logger = MagicMock()

    calls = {"count": 0}

    async def fake_rule(**kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return
        raise RuntimeError("iptables command failed")

    fake_firewall_mgr = MagicMock()
    fake_firewall_mgr.add_certificate_rule = AsyncMock(side_effect=fake_rule)

    with patch.dict(
        "sys.modules",
        {},
    ), patch(
        "api.network.firewall.firewall_manager",
        fake_firewall_mgr,
    ):
        result = await assigner._pre_create_firewall_rules(
            cert_serial="ABC123",
            current_ip="192.168.100.25",
            target_ip="192.168.5.100",
            zone="trusted",
        )

    assert isinstance(result, FirewallRuleCreationResult)
    assert result.setup_ap_rule_ok is True
    assert result.static_ip_rule_ok is False
    assert result.success is False
    assert any("Static IP" in e for e in result.errors)


@pytest.mark.asyncio
async def test_pre_create_success_when_both_rules_succeed() -> None:
    assigner = ZoneAssigner()
    assigner._logger = MagicMock()

    fake_firewall_mgr = MagicMock()
    fake_firewall_mgr.add_certificate_rule = AsyncMock(return_value="rule-id")

    with patch("api.network.firewall.firewall_manager", fake_firewall_mgr):
        result = await assigner._pre_create_firewall_rules(
            cert_serial="ABC123",
            current_ip="192.168.100.25",
            target_ip="192.168.5.100",
            zone="trusted",
        )

    assert result.success is True
    assert result.setup_ap_rule_ok is True
    assert result.static_ip_rule_ok is True
    assert result.errors == []


@pytest.mark.asyncio
async def test_pre_create_no_static_rule_required_returns_success() -> None:
    assigner = ZoneAssigner()
    assigner._logger = MagicMock()

    fake_firewall_mgr = MagicMock()
    fake_firewall_mgr.add_certificate_rule = AsyncMock(return_value="rule-id")

    with patch("api.network.firewall.firewall_manager", fake_firewall_mgr):
        result = await assigner._pre_create_firewall_rules(
            cert_serial="ABC123",
            current_ip="192.168.100.25",
            target_ip=None,
            zone="trusted",
        )

    assert result.success is True
    assert result.static_ip_rule_ok is True
    assert fake_firewall_mgr.add_certificate_rule.await_count == 1
