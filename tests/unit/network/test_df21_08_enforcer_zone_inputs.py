from __future__ import annotations

import inspect
from unittest.mock import AsyncMock, patch

import pytest

import api.enforcer as enforcer_module
from api.network.dns_filter.category_manager import (
    CategoryManager,
    ZoneInputsUnavailableError,
)
from api.network.zones.manager import ZoneManager

CM_MOD = "api.network.dns_filter.category_manager"


@pytest.mark.asyncio
async def test_zone_inputs_refuse_when_zones_unreadable_and_policies_exist():
    mgr = CategoryManager()
    with (
        patch(
            "api.network.zones.manager.zone_manager.list_zones",
            new=AsyncMock(side_effect=RuntimeError("ZoneManager not initialized")),
        ),
        patch.object(
            CategoryManager, "list_policies", new=AsyncMock(return_value=[object()])
        ),
    ):
        with pytest.raises(ZoneInputsUnavailableError):
            await mgr._build_zone_inputs()


@pytest.mark.asyncio
async def test_zone_inputs_stay_empty_when_nothing_to_tag():
    mgr = CategoryManager()
    with (
        patch(
            "api.network.zones.manager.zone_manager.list_zones",
            new=AsyncMock(side_effect=RuntimeError("ZoneManager not initialized")),
        ),
        patch.object(CategoryManager, "list_policies", new=AsyncMock(return_value=[])),
    ):
        zone_subnets, device_ips, user_ips = await mgr._build_zone_inputs()
    assert zone_subnets == {} and device_ips == {} and user_ips == {}


@pytest.mark.asyncio
async def test_trigger_reapply_never_reaches_the_generator_without_zone_inputs():
    mgr = CategoryManager()
    apply_mock = AsyncMock(return_value=(True, "applied"))
    with (
        patch.object(
            CategoryManager,
            "_build_zone_inputs",
            new=AsyncMock(side_effect=ZoneInputsUnavailableError("zones gone")),
        ),
        patch.object(CategoryManager, "apply_category_config", new=apply_mock),
    ):
        ok, msg = await mgr._trigger_reapply()
    assert ok is False
    assert "zones gone" in msg
    apply_mock.assert_not_awaited()


def test_enforcer_mirrors_the_zone_set_read_only():
    src = inspect.getsource(enforcer_module._run)
    assert "zone_manager.soft_initialize(read_only=True)" in src
    assert src.index("soft_initialize") < src.index("setup_dns_filter_scheduler()")


@pytest.mark.asyncio
async def test_read_only_zone_manager_rereads_redis_on_every_list():
    zm = ZoneManager()
    loads: list[int] = []

    async def fake_load():
        loads.append(1)

    with (
        patch.object(zm, "_init_services_with_zones"),
        patch.object(zm, "_load_zones", new=fake_load),
    ):
        await zm.soft_initialize(read_only=True)
        assert zm.is_initialized is True
        assert len(loads) == 1
        await zm.list_zones()
        await zm.list_zones()
    assert len(loads) == 3


@pytest.mark.asyncio
async def test_soft_initialize_default_is_not_read_only():
    zm = ZoneManager()
    loads: list[int] = []

    async def fake_load():
        loads.append(1)

    with (
        patch.object(zm, "_init_services_with_zones"),
        patch.object(zm, "_load_zones", new=fake_load),
    ):
        await zm.dev_soft_initialize()
        await zm.list_zones()
    assert len(loads) == 1
