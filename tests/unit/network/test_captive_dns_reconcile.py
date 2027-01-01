#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _manager():
    from api.core.database import get_db, set_db
    from api.network.wireless import setup_ap as mod

    try:
        set_db(get_db())
    except Exception:
        pass
    mgr = mod.SetupAPManager()
    mgr._skip_system_ops = False
    mgr._pre_admin_dnsmasq_handoff_needed = AsyncMock(return_value=False)
    mgr._cleanup_system_dnsmasq_captive_entries = AsyncMock(return_value=True)
    return mod, mgr


@pytest.mark.asyncio
async def test_reconcile_skips_in_stage1():
    _mod, mgr = _manager()
    with patch(
        "api.core.admin_state.is_admin_configured",
        new=AsyncMock(return_value=False),
    ):
        result = await mgr.reconcile_captive_dns_state()
    assert result is True
    mgr._cleanup_system_dnsmasq_captive_entries.assert_not_called()


@pytest.mark.asyncio
async def test_reconcile_delegates_to_cleanup_when_admin_exists():
    _mod, mgr = _manager()
    with patch(
        "api.core.admin_state.is_admin_configured",
        new=AsyncMock(return_value=True),
    ):
        result = await mgr.reconcile_captive_dns_state()
    assert result is True
    mgr._cleanup_system_dnsmasq_captive_entries.assert_awaited_once()


@pytest.mark.asyncio
async def test_reconcile_noop_when_clean(tmp_path):
    mod, mgr = _manager()
    mgr._dnsmasq_state_dir = tmp_path
    del mgr._cleanup_system_dnsmasq_captive_entries
    fake_path = MagicMock()
    fake_path.exists.return_value = True
    fake_path.read_text.return_value = "interface=br-lan\nno-resolv\n"
    with (
        patch(
            "api.core.admin_state.is_admin_configured",
            new=AsyncMock(return_value=True),
        ),
        patch.object(mod, "Path", return_value=fake_path),
        patch.object(
            mgr, "_restart_dnsmasq_after_captive_cleanup", AsyncMock()
        ) as restart,
    ):
        result = await mgr.reconcile_captive_dns_state()
    assert result is True
    restart.assert_not_called()
