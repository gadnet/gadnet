#!/usr/bin/env python3

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio

from api.network.zones.services.device_service import (
    DeviceService,
    zone_count_key,
)


@pytest_asyncio.fixture
async def device_service():
    zones = {
        "trusted": MagicMock(
            zone_id="trusted",
            zone_name="Trusted",
            device_count=0,
            model_dump=lambda: {"zone_id": "trusted", "device_count": 0},
        ),
        "isolation": MagicMock(
            zone_id="isolation",
            zone_name="Isolation",
            device_count=0,
            model_dump=lambda: {"zone_id": "isolation", "device_count": 0},
        ),
    }
    return DeviceService(zones)


def _patch_module_db(monkeypatch, module_path: str, fake_db) -> None:
    import importlib

    mod = importlib.import_module(module_path)
    monkeypatch.setattr(mod, "db", fake_db)


@pytest.mark.asyncio
async def test_adjust_zone_count_increments_via_db_incr(device_service, monkeypatch):
    fake_db = SimpleNamespace(incr=AsyncMock(return_value=1))
    _patch_module_db(monkeypatch, "api.network.zones.services.device_service", fake_db)

    await device_service._adjust_zone_count("trusted", +1)

    fake_db.incr.assert_awaited_once_with(zone_count_key("trusted"), amount=1)


@pytest.mark.asyncio
async def test_adjust_zone_count_decrements_with_negative_delta(
    device_service, monkeypatch
):
    fake_db = SimpleNamespace(incr=AsyncMock(return_value=0))
    _patch_module_db(monkeypatch, "api.network.zones.services.device_service", fake_db)

    await device_service._adjust_zone_count("trusted", -1)

    fake_db.incr.assert_awaited_once_with(zone_count_key("trusted"), amount=-1)


@pytest.mark.asyncio
async def test_adjust_zone_count_skips_when_zone_id_missing(
    device_service, monkeypatch
):
    fake_db = SimpleNamespace(incr=AsyncMock())
    _patch_module_db(monkeypatch, "api.network.zones.services.device_service", fake_db)

    await device_service._adjust_zone_count(None, +1)
    await device_service._adjust_zone_count("", +1)
    await device_service._adjust_zone_count("trusted", 0)

    fake_db.incr.assert_not_awaited()


@pytest.mark.asyncio
async def test_adjust_zone_count_swallows_db_failure(device_service, monkeypatch):
    fake_db = SimpleNamespace(incr=AsyncMock(side_effect=RuntimeError("redis down")))
    _patch_module_db(monkeypatch, "api.network.zones.services.device_service", fake_db)

    await device_service._adjust_zone_count("trusted", +1)


def test_zone_count_key_format():
    assert zone_count_key("admin") == "zone:assignment_count:admin"
    assert zone_count_key("isolation") == "zone:assignment_count:isolation"


@pytest.mark.asyncio
async def test_reconciler_rebuilds_counters_from_assignments(monkeypatch):
    store: dict[str, object] = {
        "zone_assignment:aa11_trusted": {
            "assignment_id": "aa11_trusted",
            "zone_id": "trusted",
            "is_active": True,
        },
        "zone_assignment:bb22_trusted": {
            "assignment_id": "bb22_trusted",
            "zone_id": "trusted",
            "is_active": True,
        },
        "zone_assignment:cc33_isolation": {
            "assignment_id": "cc33_isolation",
            "zone_id": "isolation",
            "is_active": True,
        },
        "zone_assignment:dd44_trusted_inactive": {
            "assignment_id": "dd44_trusted_inactive",
            "zone_id": "trusted",
            "is_active": False,
        },
        "zone_assignment:cert:abc123": {
            "assignment_id": "cert_abc123_trusted",
            "zone_id": "trusted",
            "is_active": True,
            "assignment_type": "certificate",
        },
    }

    written: dict[str, int] = {}

    async def fake_scan(cursor, match=None, count=100):
        import fnmatch

        keys = [k for k in store if fnmatch.fnmatch(k, match or "*")]
        return (0, keys)

    async def fake_get(key):
        return store.get(key)

    async def fake_set(key, value):
        written[key] = value
        return True

    fake_db = SimpleNamespace(scan=fake_scan, get=fake_get, set=fake_set)
    _patch_module_db(monkeypatch, "api.core.database", fake_db)

    from api.startup.startup_helpers import reconcile_zone_assignment_counters

    result = await reconcile_zone_assignment_counters()

    assert result == 2, "expected 2 zones reconciled (trusted, isolation)"
    assert written[zone_count_key("trusted")] == 3, "two MAC + one cert assignments"
    assert written[zone_count_key("isolation")] == 1


@pytest.mark.asyncio
async def test_reconciler_returns_zero_on_db_failure(monkeypatch):
    async def failing_scan(*args, **kwargs):
        raise RuntimeError("redis unavailable")

    fake_db = SimpleNamespace(scan=failing_scan)
    _patch_module_db(monkeypatch, "api.core.database", fake_db)

    from api.startup.startup_helpers import reconcile_zone_assignment_counters

    result = await reconcile_zone_assignment_counters()

    assert result == 0
