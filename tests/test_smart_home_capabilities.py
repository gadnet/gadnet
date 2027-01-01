from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.smart_home.capabilities import reapply_smart_home_artefacts


@pytest.fixture
def stub_zones():
    z = MagicMock()
    z.bridge_name = "br-trusted"
    return {"trusted": z}


@pytest.fixture
def stub_device_service():
    svc = MagicMock()
    svc.get_zone_devices = AsyncMock(return_value=[])
    return svc


@pytest.fixture
def stub_firewall_service():
    svc = MagicMock()
    svc.apply_smart_home_firewall_rules = AsyncMock(
        return_value=(True, "no capability-flagged devices")
    )
    return svc


@pytest.mark.asyncio
async def test_empty_device_list_succeeds(
    stub_zones, stub_device_service, stub_firewall_service
):
    with (
        patch(
            "api.network.smart_home.capabilities.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(return_value=(True, "applied")),
        ),
    ):
        ok, msg = await reapply_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-empty",
        )
    assert ok is True
    assert msg == "reapplied"
    stub_firewall_service.apply_smart_home_firewall_rules.assert_awaited_once()


@pytest.mark.asyncio
async def test_firewall_failure_short_circuits(
    stub_zones, stub_device_service, stub_firewall_service
):
    stub_firewall_service.apply_smart_home_firewall_rules = AsyncMock(
        return_value=(False, "iptables-restore rc=1")
    )
    with (
        patch(
            "api.network.smart_home.capabilities.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(return_value=(True, "applied")),
        ),
    ):
        ok, msg = await reapply_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-fwfail",
        )
    assert ok is False
    assert "firewall:" in msg


@pytest.mark.asyncio
async def test_mdns_apply_raises_returns_failure(
    stub_zones, stub_device_service, stub_firewall_service
):
    with (
        patch(
            "api.network.smart_home.capabilities.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(side_effect=RuntimeError("boom")),
        ),
    ):
        ok, msg = await reapply_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-mdnsraise",
        )
    assert ok is False
    assert "mdns_reflector failed" in msg
    stub_firewall_service.apply_smart_home_firewall_rules.assert_not_awaited()
