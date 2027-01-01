from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

from api.network.zones.manager import ZoneManager


def test_notify_zone_change_invalidates_config_ui_tags():
    mgr = ZoneManager.__new__(ZoneManager)

    notify = AsyncMock()
    invalidate = AsyncMock()

    async def _run():
        with patch("api.admin.routes.websocket.notify_zone_change", notify), patch(
            "api.cache.advanced_cache.advanced_cache.invalidate_by_tags", invalidate
        ):
            await mgr._notify_zone_change("created", "guest", "Guest")

    asyncio.run(_run())
    notify.assert_awaited_once()
    invalidate.assert_awaited_once_with(["config", "ui"])


def test_notify_zone_change_survives_invalidation_failure():
    mgr = ZoneManager.__new__(ZoneManager)

    async def _run():
        with patch("api.admin.routes.websocket.notify_zone_change", AsyncMock()), patch(
            "api.cache.advanced_cache.advanced_cache.invalidate_by_tags",
            AsyncMock(side_effect=RuntimeError("redis down")),
        ):
            await mgr._notify_zone_change("deleted", "iot", "IoT")

    asyncio.run(_run())
