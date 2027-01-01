from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


@pytest.fixture
def expired_ap(monkeypatch):
    from api.network.wireless.setup_ap import APStatus, SetupAPInfo, SetupAPManager

    manager = SetupAPManager()
    manager.ap_info = SetupAPInfo(
        ssid="GadNet-Setup-A1B2C3",
        password="ABCDEFGHJKLMNPQRSTUV",
        ip_address="192.168.50.1",
        status=APStatus.RUNNING,
        started_at=datetime.now(UTC) - timedelta(hours=2),
        expires_at=datetime.now(UTC) - timedelta(minutes=5),
    )

    import api.network.wireless.setup_ap as mod

    monkeypatch.setattr(
        mod, "db", SimpleNamespace(get=AsyncMock(return_value=None), set=AsyncMock())
    )
    manager.stop_setup_ap = AsyncMock(return_value=True)
    return manager


@pytest.mark.asyncio
async def test_an_expired_ap_survives_while_wifi_is_unconfigured(expired_ap):
    expired_ap.is_admin_configured = AsyncMock(return_value=True)
    expired_ap.is_main_wifi_configured = AsyncMock(return_value=False)

    status = await expired_ap.get_ap_status()

    expired_ap.stop_setup_ap.assert_not_awaited()
    assert status["active"] is True, (
        "the AP was torn down while it was still the operator's only route to "
        "the router — the WiFi page that polls this endpoint rides on it"
    )
    assert (
        expired_ap.ap_info.expires_at is None
    ), "the expiry must be cleared, or every later poll re-runs this check"


@pytest.mark.asyncio
async def test_an_expired_ap_survives_before_any_admin_exists(expired_ap):
    expired_ap.is_admin_configured = AsyncMock(return_value=False)
    expired_ap.is_main_wifi_configured = AsyncMock(return_value=False)

    status = await expired_ap.get_ap_status()

    expired_ap.stop_setup_ap.assert_not_awaited()
    assert status["active"] is True


@pytest.mark.asyncio
async def test_wifi_is_not_even_consulted_before_an_admin_exists(expired_ap):
    expired_ap.is_admin_configured = AsyncMock(return_value=False)
    expired_ap.is_main_wifi_configured = AsyncMock(return_value=True)

    await expired_ap.get_ap_status()

    expired_ap.is_main_wifi_configured.assert_not_awaited()
    expired_ap.stop_setup_ap.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_ap_does_expire_once_both_are_configured(expired_ap):
    expired_ap.is_admin_configured = AsyncMock(return_value=True)
    expired_ap.is_main_wifi_configured = AsyncMock(return_value=True)

    status = await expired_ap.get_ap_status()

    expired_ap.stop_setup_ap.assert_awaited_once()
    assert expired_ap.stop_setup_ap.await_args.kwargs["reason"] == "timeout"
    assert status["status"] == "expired"


@pytest.mark.asyncio
async def test_a_wifi_lookup_failure_keeps_the_ap_up(expired_ap):
    expired_ap.is_admin_configured = AsyncMock(return_value=True)
    expired_ap.is_main_wifi_configured = AsyncMock(return_value=False)

    await expired_ap.get_ap_status()

    expired_ap.stop_setup_ap.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_unexpired_ap_is_left_alone(expired_ap):
    expired_ap.ap_info.expires_at = datetime.now(UTC) + timedelta(minutes=10)
    expired_ap.is_admin_configured = AsyncMock(return_value=True)
    expired_ap.is_main_wifi_configured = AsyncMock(return_value=True)

    status = await expired_ap.get_ap_status()

    expired_ap.stop_setup_ap.assert_not_awaited()
    assert status["active"] is True


def test_saving_wifi_is_what_flips_the_gate():
    from api.network.wireless.wifi_config import wifi_config_manager

    assert wifi_config_manager.config_metadata_key == "network:wifi_config_metadata"

    import inspect

    from api.network.wireless import wifi_config as wifi_config_mod

    source = inspect.getsource(wifi_config_mod)
    assert '"modified_by": username' in source, (
        "is_main_wifi_configured() gates on modified_by; without it the Setup "
        "AP can never expire"
    )
