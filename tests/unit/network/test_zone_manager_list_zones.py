#!/usr/bin/env python3

from __future__ import annotations

import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.network.zones.services.device_service import zone_count_key


def _patch_module_db(monkeypatch, fake_db) -> None:
    mod = importlib.import_module("api.network.zones.manager")
    monkeypatch.setattr(mod, "db", fake_db)


def _make_manager(zone_ids):
    from api.network.zones.manager import ZoneManager

    mgr = ZoneManager.__new__(ZoneManager)
    mgr.zones = {
        zid: MagicMock(spec=["zone_id", "device_count"], zone_id=zid, device_count=0)
        for zid in zone_ids
    }
    mgr._ensure_initialized = MagicMock(return_value=None)
    return mgr


@pytest.mark.asyncio
async def test_list_zones_reads_counter_via_single_mget(monkeypatch):
    mgr = _make_manager(["trusted", "isolation", "guest"])
    fake_db = SimpleNamespace(mget=AsyncMock(return_value=["5", "0", None]))
    _patch_module_db(monkeypatch, fake_db)

    zones = await mgr.list_zones()

    fake_db.mget.assert_awaited_once_with(
        [
            zone_count_key("trusted"),
            zone_count_key("isolation"),
            zone_count_key("guest"),
        ]
    )
    assert [z.device_count for z in zones] == [5, 0, 0]


@pytest.mark.asyncio
async def test_list_zones_falls_back_to_zero_on_mget_failure(monkeypatch):
    mgr = _make_manager(["trusted", "isolation"])
    fake_db = SimpleNamespace(mget=AsyncMock(side_effect=RuntimeError("redis down")))
    _patch_module_db(monkeypatch, fake_db)

    zones = await mgr.list_zones()

    assert [z.device_count for z in zones] == [0, 0]


@pytest.mark.asyncio
async def test_list_zones_coerces_invalid_counter_to_zero(monkeypatch):
    mgr = _make_manager(["trusted", "isolation", "guest"])
    fake_db = SimpleNamespace(mget=AsyncMock(return_value=["not-an-int", -3, "7"]))
    _patch_module_db(monkeypatch, fake_db)

    zones = await mgr.list_zones()

    assert [z.device_count for z in zones] == [0, 0, 7]


@pytest.mark.asyncio
async def test_list_zones_empty_returns_without_mget(monkeypatch):
    mgr = _make_manager([])
    fake_db = SimpleNamespace(mget=AsyncMock())
    _patch_module_db(monkeypatch, fake_db)

    zones = await mgr.list_zones()

    assert zones == []
    fake_db.mget.assert_not_awaited()


async def test_primary_statistics_preserve_missing_counters_and_shared_models(
    monkeypatch,
):
    from api.network.zones.models import ZoneStatus, ZoneType

    mgr = _make_manager([])
    mgr.zones = {
        zone_id: SimpleNamespace(
            zone_id=zone_id,
            zone_name=zone_id.title(),
            device_count=7,
            status=ZoneStatus.ACTIVE,
            zone_type=ZoneType.TRUSTED,
            subnet="192.0.2.0/24",
            internet_access=True,
        )
        for zone_id in ("trusted", "guest")
    }
    mgr.list_primary_zone_definitions = AsyncMock(return_value=list(mgr.zones.values()))
    keys = [zone_count_key("trusted"), zone_count_key("guest")]
    primary = AsyncMock(return_value=[0, None])
    _patch_module_db(monkeypatch, SimpleNamespace(mget_primary=primary))

    stats = await mgr.get_zone_statistics(primary_only=True)
    primary.assert_awaited_once_with(keys)
    assert stats["total_devices"] is None
    assert stats["zone_details"]["trusted"]["device_count"] == 0
    assert stats["zone_details"]["guest"]["device_count"] is None
    assert {zone.device_count for zone in mgr.zones.values()} == {7}

    primary.return_value = ["2", 0]
    assert (await mgr.get_zone_statistics(primary_only=True))["total_devices"] == 2
    primary.return_value = [-1, "invalid"]
    assert (await mgr.get_zone_statistics(primary_only=True))["total_devices"] is None
    primary.side_effect = OSError("Redis unavailable")
    stats = await mgr.get_zone_statistics(primary_only=True)
    assert stats["total_devices"] is None and stats["total_zones"] == 2
