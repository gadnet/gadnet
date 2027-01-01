#!/usr/bin/env python3

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.utilities import get_mac_from_ip


@pytest.fixture(autouse=True)
def _init_db_proxy():
    from api.core.database import get_db, set_db

    try:
        set_db(get_db())
    except Exception:
        pass


@pytest.mark.asyncio
class TestGetMacFromIpSubprocessGuard:

    async def test_snapshot_only_returns_snapshot_mac_without_subprocess(self):
        snapshot = {"entries": {"192.168.1.50": {"mac": "aa:bb:cc:dd:ee:ff"}}}
        with (
            patch("api.core.database.db") as mock_db,
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
            ) as mock_subproc,
        ):
            mock_db.get = AsyncMock(return_value=snapshot)

            mac = await get_mac_from_ip("192.168.1.50", allow_subprocess=False)

            assert mac == "aa:bb:cc:dd:ee:ff"
            mock_subproc.assert_not_called()

    async def test_snapshot_miss_returns_none_without_subprocess(self):
        with (
            patch("api.core.database.db") as mock_db,
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
            ) as mock_subproc,
        ):
            mock_db.get = AsyncMock(return_value=None)

            mac = await get_mac_from_ip("192.168.1.50", allow_subprocess=False)

            assert mac is None
            mock_subproc.assert_not_called()

    async def test_default_still_uses_subprocess_on_snapshot_miss(self):
        arp_stdout = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.50     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n"
        )
        with (
            patch("api.core.database.db") as mock_db,
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
            ) as mock_subproc,
        ):
            mock_db.get = AsyncMock(return_value=None)
            mock_subproc.return_value = (0, arp_stdout.encode(), b"")

            mac = await get_mac_from_ip("192.168.1.50")

            assert mac == "aa:bb:cc:dd:ee:ff"
            mock_subproc.assert_called_once()


@pytest.mark.asyncio
async def test_get_all_devices_resolves_bindings_without_subprocess():
    from api.certificates.network.ip_binding import cert_ip_binding_manager
    from api.devices.manager import DeviceManager

    binding = SimpleNamespace(
        expires_at=None,
        mac_address=None,
        ip_address="192.168.1.50",
    )

    manager = DeviceManager()

    with (
        patch("api.devices.manager.db") as mock_db,
        patch(
            "api.network.utilities.get_mac_from_ip",
            new=AsyncMock(return_value=None),
        ) as mock_get_mac,
        patch.object(
            cert_ip_binding_manager,
            "get_all_bindings",
            new=AsyncMock(side_effect=[([binding], 0)]),
        ) as mock_bindings,
    ):
        mock_db.get = AsyncMock(return_value=None)
        mock_db.smembers = AsyncMock(return_value=[])
        mock_db.keys = AsyncMock(return_value=[])
        mock_db.sadd = AsyncMock(return_value=1)

        devices = await manager.get_all_devices()

    mock_get_mac.assert_awaited_once()
    mock_bindings.assert_awaited_once_with(limit=100, cursor=0)
    _, kwargs = mock_get_mac.call_args
    assert kwargs.get("allow_subprocess") is False

    ip_entries = [d for d in devices if d.get("ip_address") == "192.168.1.50"]
    assert len(ip_entries) == 1
    assert ip_entries[0]["mac_address"] is None
    assert ip_entries[0]["zone"] == "admin"
