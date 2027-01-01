from __future__ import annotations

import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.startup.lifespan import _bootstrap_smart_home


@pytest.fixture
def stub_ctx():
    return SimpleNamespace()


def _zone_manager_mock(device_service=None, firewall_service=None, zones=None):
    zm = MagicMock()
    zm.device_service = device_service
    zm.firewall_service = firewall_service
    zm.zones = zones if zones is not None else {}
    return zm


@pytest.mark.asyncio
async def test_bootstrap_calls_reapply_with_zone_manager_services(stub_ctx, caplog):
    fake_zm = _zone_manager_mock(
        device_service=MagicMock(),
        firewall_service=MagicMock(),
        zones={"trusted": MagicMock(bridge_name="br-trusted")},
    )

    reapply_mock = AsyncMock(return_value=(True, "reapplied"))
    with (
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=reapply_mock,
        ),
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        caplog.at_level(logging.INFO),
    ):
        await _bootstrap_smart_home(stub_ctx)

    reapply_mock.assert_awaited_once()
    kwargs = reapply_mock.await_args.kwargs
    assert kwargs["device_service"] is fake_zm.device_service
    assert kwargs["firewall_service"] is fake_zm.firewall_service
    assert kwargs["zones_dict"] is fake_zm.zones
    assert kwargs["reason"] == "lifespan_bootstrap"


@pytest.mark.asyncio
async def test_bootstrap_logs_warning_on_not_ok_but_does_not_raise(stub_ctx, caplog):
    fake_zm = _zone_manager_mock(
        device_service=MagicMock(), firewall_service=MagicMock(), zones={}
    )

    with (
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=AsyncMock(return_value=(False, "iptables busy")),
        ),
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        caplog.at_level(logging.WARNING),
    ):
        await _bootstrap_smart_home(stub_ctx)

    warning_messages = [r.message for r in caplog.records if r.levelname == "WARNING"]
    assert any("smart_home bootstrap returned not-ok" in m for m in warning_messages)
    error_messages = [r.message for r in caplog.records if r.levelname == "ERROR"]
    assert not any("smart_home" in m for m in error_messages)


@pytest.mark.asyncio
async def test_bootstrap_absorbs_orchestrator_exception(stub_ctx, caplog):
    fake_zm = _zone_manager_mock(
        device_service=MagicMock(), firewall_service=MagicMock(), zones={}
    )

    with (
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=AsyncMock(side_effect=RuntimeError("zone_manager not ready")),
        ),
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        caplog.at_level(logging.WARNING),
    ):
        await _bootstrap_smart_home(stub_ctx)

    warning_messages = [r.message for r in caplog.records if r.levelname == "WARNING"]
    assert any("smart_home bootstrap failed" in m for m in warning_messages)


@pytest.mark.asyncio
async def test_bootstrap_skips_when_services_not_initialized(stub_ctx, caplog):
    fake_zm = _zone_manager_mock(device_service=None, firewall_service=None, zones={})

    reapply_mock = AsyncMock(return_value=(True, "reapplied"))
    with (
        patch(
            "api.network.smart_home.capabilities.reapply_smart_home_artefacts",
            new=reapply_mock,
        ),
        patch("api.network.zones.manager.zone_manager", new=fake_zm),
        caplog.at_level(logging.INFO),
    ):
        await _bootstrap_smart_home(stub_ctx)

    reapply_mock.assert_not_awaited()
    info_messages = [r.message for r in caplog.records if r.levelname == "INFO"]
    assert any("smart_home bootstrap skipped" in m for m in info_messages)
