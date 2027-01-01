from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.admin import dashboard_prewarm


@pytest.mark.asyncio
async def test_warm_devices_does_not_force_refresh():
    with patch(
        "api.devices.manager.device_manager.get_all_devices",
        new=AsyncMock(return_value=[]),
    ) as mock_get:
        await dashboard_prewarm._warm_devices()
    mock_get.assert_awaited_once_with()


@pytest.mark.asyncio
async def test_warm_network_map_passes_force_refresh():
    with patch(
        "api.network.ui.network_map.network_map_service.get_network_map",
        new=AsyncMock(return_value=None),
    ) as mock_get:
        await dashboard_prewarm._warm_network_map()
    mock_get.assert_awaited_once_with(None, None, True, force_refresh=True)
