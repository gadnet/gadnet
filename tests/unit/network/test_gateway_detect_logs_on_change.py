from __future__ import annotations

import logging
from unittest.mock import AsyncMock, patch

import pytest

from api.network import gateway_detector as gd


@pytest.mark.asyncio
async def test_repeat_detection_is_debug_and_a_change_is_info(caplog) -> None:
    det = gd.GatewayDetector()
    det._last_info = None
    mac = {"value": "aa:bb:cc:dd:ee:01"}

    async def resolve(_ip):
        return mac["value"]

    with (
        patch.object(
            det,
            "_detect_default_gateway",
            AsyncMock(return_value=("192.0.2.1", "eth0")),
        ),
        patch.object(det, "_resolve_mac_for_ip", side_effect=resolve),
        patch.object(
            det,
            "_detect_local_interface_info",
            AsyncMock(return_value=("192.0.2.10", "02:00:00:00:00:01")),
        ),
        patch.object(
            det, "_detect_lan_bridge_interface", AsyncMock(return_value="br-lan")
        ),
        patch.object(det, "_cache_info", AsyncMock()),
        caplog.at_level(logging.DEBUG, logger=gd._logger.name),
    ):
        await det.detect_gateway()
        await det.detect_gateway()
        mac["value"] = "aa:bb:cc:dd:ee:02"
        await det.detect_gateway()

    levels = [r.levelno for r in caplog.records if "Gateway detected" in r.getMessage()]
    assert levels == [logging.INFO, logging.DEBUG, logging.INFO]
