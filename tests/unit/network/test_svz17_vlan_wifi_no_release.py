from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.infrastructure.dhcp_events import DHCPEventHandler

MAC = "aa:bb:cc:dd:ee:01"
TRUSTED = SimpleNamespace(
    flat_mode_ip_start="192.168.1.11",
    flat_mode_ip_end="192.168.1.50",
    dhcp_range_start="192.168.20.100",
    dhcp_range_end="192.168.20.200",
)


@pytest.fixture
def zm(monkeypatch):
    from api.network.zones import zone_manager

    monkeypatch.setattr(zone_manager, "get_zone_info", AsyncMock(return_value=TRUSTED))
    return zone_manager


@pytest.mark.asyncio
async def test_vlan_mode_never_reports_out_of_range(zm, monkeypatch):
    monkeypatch.setattr(zm, "_is_flat_mode", lambda: False)
    handler = DHCPEventHandler()
    assert await handler._is_ip_in_zone_range("192.168.1.120", "trusted") is True
    zm.get_zone_info.assert_not_awaited()


@pytest.mark.asyncio
async def test_flat_mode_still_checks_the_flat_range(zm, monkeypatch):
    monkeypatch.setattr(zm, "_is_flat_mode", lambda: True)
    handler = DHCPEventHandler()
    assert await handler._is_ip_in_zone_range("192.168.1.20", "trusted") is True
    assert await handler._is_ip_in_zone_range("192.168.1.120", "trusted") is False


@pytest.mark.asyncio
async def test_vlan_mode_wifi_device_is_not_released(zm, monkeypatch):
    monkeypatch.setattr(zm, "_is_flat_mode", lambda: False)
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    handler = DHCPEventHandler()
    db = SimpleNamespace(get=AsyncMock(return_value=None), set=AsyncMock())
    monkeypatch.setattr("api.network.infrastructure.dhcp_events.db", db)
    monkeypatch.setattr(
        handler, "_find_zone_for_mac", AsyncMock(return_value="trusted")
    )
    monkeypatch.setattr(handler, "_port_fixes_zone", AsyncMock(return_value=False))
    monkeypatch.setattr(
        handler, "_lease_already_in_zone_range", AsyncMock(return_value=False)
    )
    release = AsyncMock()
    monkeypatch.setattr(handler, "_trigger_wrong_ip_release", release)
    await handler._auto_isolate_device(MAC, "192.168.1.120", "phone")
    release.assert_not_awaited()
