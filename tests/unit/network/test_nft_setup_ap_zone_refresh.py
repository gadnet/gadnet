from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core import config as cfg
from api.network.netfilter import nft

from .test_nft_setup_ap import _manager, _no_subprocess, _sysconf


@pytest.fixture(autouse=True)
def _nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")
    from api.network.captive_portal import setup_https_grant

    monkeypatch.setattr(setup_https_grant, "IS_WINDOWS", False)


def _zone_manager(svc):
    zm = MagicMock()
    zm._firewall_svc = svc
    return patch("api.network.zones.zone_manager", zm)


async def _run(method: str, *, admin: bool, svc) -> bool:
    m = _manager("bridged")
    with (
        _sysconf("bridged"),
        _no_subprocess(),
        nft.capture(),
        patch.object(m, "is_admin_configured", new=AsyncMock(return_value=admin)),
        _zone_manager(svc),
    ):
        await getattr(m, method)()
    return True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method", ["_nft_finalize_sweep", "_nft_stop_setup_ap_firewall"]
)
async def test_refresh_called_after_admin_flag(method):
    svc = MagicMock()
    svc.nft_refresh_shared_chains = AsyncMock()
    await _run(method, admin=True, svc=svc)
    svc.nft_refresh_shared_chains.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method", ["_nft_finalize_sweep", "_nft_stop_setup_ap_firewall"]
)
async def test_refresh_skipped_before_admin_flag(method):
    svc = MagicMock()
    svc.nft_refresh_shared_chains = AsyncMock()
    await _run(method, admin=False, svc=svc)
    svc.nft_refresh_shared_chains.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method", ["_nft_finalize_sweep", "_nft_stop_setup_ap_firewall"]
)
async def test_refresh_failure_is_swallowed(method):
    svc = MagicMock()
    svc.nft_refresh_shared_chains = AsyncMock(side_effect=RuntimeError("nft refused"))
    assert await _run(method, admin=True, svc=svc)
    svc.nft_refresh_shared_chains.assert_awaited_once()


@pytest.mark.asyncio
async def test_refresh_without_firewall_service_is_a_noop():
    m = _manager("bridged")
    with (
        patch.object(m, "is_admin_configured", new=AsyncMock(return_value=True)),
        _zone_manager(None),
    ):
        assert await m._nft_refresh_zone_dispatch() is False


@pytest.mark.asyncio
async def test_admin_check_error_is_swallowed():
    m = _manager("bridged")
    with patch.object(
        m, "is_admin_configured", new=AsyncMock(side_effect=RuntimeError("redis"))
    ):
        assert await m._nft_refresh_zone_dispatch() is False
