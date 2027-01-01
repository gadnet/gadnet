from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.admin.setup import SetupManager


def _mock_db(*, user_record, set_side=None, set_return=True):
    db = MagicMock()
    db.get_user_safe = AsyncMock(return_value=user_record)
    db.set = AsyncMock(side_effect=set_side, return_value=set_return)
    return db


@pytest.mark.asyncio
async def test_mac_binding_returns_true_when_no_client_ip():
    mgr = SetupManager()
    assert await mgr._write_admin_mac_cert_binding("admin", None) is True
    assert await mgr._write_admin_mac_cert_binding("admin", "127.0.0.1") is True


@pytest.mark.asyncio
async def test_mac_binding_returns_true_on_successful_write():
    mgr = SetupManager()
    mock_db = _mock_db(user_record={"certificate_serial": "SER123", "uuid": "uuid-1"})
    with (
        patch(
            "api.network.infrastructure.lease_lookup.resolve_mac_from_ip",
            return_value="aa:bb:cc:dd:ee:ff",
        ),
        patch("api.admin.setup.db", new=mock_db),
    ):
        ok = await mgr._write_admin_mac_cert_binding("admin", "192.168.1.50")
    assert ok is True
    mock_db.set.assert_awaited_once()


@pytest.mark.asyncio
async def test_mac_binding_returns_false_when_write_raises():
    mgr = SetupManager()
    mock_db = _mock_db(
        user_record={"certificate_serial": "SER123", "uuid": "uuid-1"},
        set_side=Exception("redis down"),
    )
    with (
        patch(
            "api.network.infrastructure.lease_lookup.resolve_mac_from_ip",
            return_value="aa:bb:cc:dd:ee:ff",
        ),
        patch("api.admin.setup.db", new=mock_db),
    ):
        ok = await mgr._write_admin_mac_cert_binding("admin", "192.168.1.50")
    assert ok is False
