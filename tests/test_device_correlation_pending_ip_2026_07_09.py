from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio

from api.devices.manager import DeviceManager
from api.network.ui.network_map import NetworkMapService


class TestDeterministicLayout:

    def _svc(self) -> NetworkMapService:
        return NetworkMapService()

    @staticmethod
    def _devices(*macs: str):
        from api.network.ui.network_map import NetworkMapDevice

        return [
            NetworkMapDevice(mac_address=mac, name=mac[-5:], zone="trusted")
            for mac in macs
        ]

    @staticmethod
    def _positions(devices) -> dict[str, tuple[float, float]]:
        return {d.mac_address: (d.position.x, d.position.y) for d in devices}

    def test_same_mac_gets_same_slot_across_builds(self):
        svc = self._svc()
        macs = ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:01")
        pos_a = self._positions(svc._apply_auto_layout(self._devices(*macs), set()))
        pos_b = self._positions(svc._apply_auto_layout(self._devices(*macs), set()))

        assert pos_a == pos_b
        assert pos_a["aa:bb:cc:dd:ee:ff"] != (0, 0)

    def test_slot_independent_of_iteration_order(self):
        svc = self._svc()
        d1, d2 = "11:11:11:11:11:11", "22:22:22:22:22:22"

        first = self._positions(svc._apply_auto_layout(self._devices(d1, d2), set()))
        second = self._positions(svc._apply_auto_layout(self._devices(d2, d1), set()))

        assert first == second
        assert first[d1] != first[d2]

    def test_auto_positioned_flag_and_preserves_saved_position(self):
        svc = self._svc()
        laid_out = svc._transform_device_info_to_network_map(
            {"mac_address": "aa:bb:cc:dd:ee:01", "zone": "guest"}, {}
        )
        assert laid_out["position"] == {"x": 0, "y": 0}

        saved = svc._transform_device_info_to_network_map(
            {
                "mac_address": "aa:bb:cc:dd:ee:02",
                "zone": "guest",
                "position": {"x": 123, "y": 456},
                "position_locked": True,
            },
            {},
        )
        assert saved["position"] == {"x": 123, "y": 456}
        assert "auto_positioned" not in saved


class TestMapCorrelation:
    def test_twin_at_target_ip_is_folded_and_pending_flagged(self):
        current = {
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "ip_address": "192.168.1.50",
            "target_ip": "192.168.10.5",
            "online": False,
        }
        twin = {
            "mac_address": "aa:bb:cc:dd:ee:aa",
            "ip_address": "192.168.10.5",
            "online": True,
        }

        folded = NetworkMapService._correlate_pending_ip_change([current, twin])

        assert id(twin) in folded
        assert id(current) not in folded
        assert current["pending_ip_change"] is True
        assert current["online"] is True

    def test_no_fold_when_no_target_ip(self):
        a = {"mac_address": "aa:bb:cc:dd:ee:01", "ip_address": "192.168.1.10"}
        b = {"mac_address": "aa:bb:cc:dd:ee:02", "ip_address": "192.168.1.11"}
        folded = NetworkMapService._correlate_pending_ip_change([a, b])
        assert folded == set()
        assert not a.get("pending_ip_change")

    def test_pending_flag_without_twin_still_set(self):
        only = {
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "ip_address": "192.168.1.50",
            "target_ip": "192.168.10.5",
        }
        folded = NetworkMapService._correlate_pending_ip_change([only])
        assert folded == set()
        assert only["pending_ip_change"] is True


@pytest.mark.asyncio
class TestDeviceListCorrelation:
    @pytest_asyncio.fixture
    def mock_db(self):
        from api.core.database import get_db, set_db

        try:
            set_db(get_db())
        except Exception:
            pass
        with patch("api.devices.manager.db") as mock:
            mock.get = AsyncMock(return_value=None)
            mock.set = AsyncMock(return_value=True)
            mock.keys = AsyncMock(return_value=[])
            mock.sadd = AsyncMock(return_value=1)
            mock.zadd = AsyncMock(return_value=1)
            mock.zrevrangebyscore = AsyncMock(return_value=[])
            mock.pipeline = lambda: mock
            yield mock

    async def test_phantom_at_target_ip_folds_into_mac_record(self, mock_db):
        mac_record = {
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "ip_address": "192.168.1.50",
            "target_ip": "192.168.10.5",
            "zone": "trusted",
            "is_online": True,
        }
        phantom = {
            "ip_address": "192.168.10.5",
            "hostname": "admin-device",
            "zone": "trusted",
            "is_online": True,
        }

        mock_db.smembers = AsyncMock(
            side_effect=lambda key: (
                {"device_info:aa:bb:cc:dd:ee:ff", "device_info:ip:192.168.10.5"}
                if key == "index:device_info"
                else set()
            )
        )
        calls = {"n": 0}

        async def fake_execute():
            calls["n"] += 1
            return [mac_record, phantom] if calls["n"] == 1 else []

        mock_db.execute = fake_execute

        manager = DeviceManager()
        devices = await manager.get_all_devices(force_refresh=True)

        macs = [d.get("mac_address") for d in devices]
        assert macs.count("aa:bb:cc:dd:ee:ff") == 1
        assert len(devices) == 1
        assert devices[0]["target_ip"] == "192.168.10.5"
