from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.smart_home.capabilities import disable_smart_home_artefacts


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
    svc.tear_down_smart_home_firewall_rules = AsyncMock(
        return_value=(True, "torn down")
    )
    return svc


@pytest.mark.asyncio
async def test_disable_happy_path_calls_teardown_and_stop(
    stub_zones, stub_device_service, stub_firewall_service
):
    with (
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(return_value=(True, "applied")),
        ),
        patch(
            "api.network.smart_home.capabilities.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ) as run_cmd,
    ):
        ok, msg = await disable_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-disable",
        )

    assert ok is True
    assert msg == "disabled"
    stub_firewall_service.tear_down_smart_home_firewall_rules.assert_awaited_once()
    run_cmd.assert_awaited_once()
    cmd_args = run_cmd.await_args.args[0]
    assert cmd_args == ["doas", "/sbin/rc-service", "avahi-daemon", "stop"]


@pytest.mark.asyncio
async def test_disable_stub_write_failure_short_circuits(
    stub_zones, stub_device_service, stub_firewall_service
):
    with (
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(side_effect=RuntimeError("disk full")),
        ),
        patch(
            "api.network.smart_home.capabilities.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ) as run_cmd,
    ):
        ok, msg = await disable_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-stubfail",
        )

    assert ok is False
    assert "stub write failed" in msg
    stub_firewall_service.tear_down_smart_home_firewall_rules.assert_not_awaited()
    run_cmd.assert_not_awaited()


@pytest.mark.asyncio
async def test_disable_firewall_failure_returns_failure(
    stub_zones, stub_device_service, stub_firewall_service
):
    stub_firewall_service.tear_down_smart_home_firewall_rules = AsyncMock(
        return_value=(False, "iptables-restore rc=1")
    )
    with (
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(return_value=(True, "applied")),
        ),
        patch(
            "api.network.smart_home.capabilities.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ) as run_cmd,
    ):
        ok, msg = await disable_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-fwfail",
        )

    assert ok is False
    assert "firewall:" in msg
    run_cmd.assert_not_awaited()


@pytest.mark.asyncio
async def test_disable_daemon_stop_failure_is_non_fatal(
    stub_zones, stub_device_service, stub_firewall_service
):
    with (
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(return_value=(True, "applied")),
        ),
        patch(
            "api.network.smart_home.capabilities.run_command_with_timeout",
            new=AsyncMock(return_value=(1, "", "service avahi-daemon not running")),
        ),
    ):
        ok, msg = await disable_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-stop-rc1",
        )

    assert ok is True
    assert msg == "disabled"


@pytest.mark.asyncio
async def test_disable_idempotent_two_back_to_back_calls(
    stub_zones, stub_device_service, stub_firewall_service
):
    with (
        patch(
            "api.network.smart_home.mdns_reflector.MDNSReflectorConfigManager.apply_configuration",
            new=AsyncMock(return_value=(True, "config unchanged")),
        ),
        patch(
            "api.network.smart_home.capabilities.run_command_with_timeout",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        ok1, _ = await disable_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-idem-1",
        )
        ok2, _ = await disable_smart_home_artefacts(
            device_service=stub_device_service,
            firewall_service=stub_firewall_service,
            zones_dict=stub_zones,
            reason="test-idem-2",
        )

    assert ok1 is True and ok2 is True
    assert stub_firewall_service.tear_down_smart_home_firewall_rules.await_count == 2
