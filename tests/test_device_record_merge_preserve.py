from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from tests.database_pipeline_mock import configure_pipeline_mock

from api.devices.manager import DeviceInfo, DeviceManager

MAC = "aa:bb:cc:dd:ee:01"
IP = "192.0.2.10"


@pytest.mark.asyncio
class TestStoreDeviceInfoMergePreserve:
    @pytest.fixture
    def stored(self):
        return {
            "mac_address": MAC,
            "ip_address": IP,
            "hostname": "Michals-iPhone",
            "vendor": "Apple",
            "nic_vendor": "Apple",
            "device_type": "mobile",
            "connection_type": "wifi",
            "connection_interface": "wlan0",
            "first_seen": "2026-01-01T00:00:00+00:00",
            "last_seen": "2026-09-01T00:00:00+00:00",
            "is_online": True,
            "zone": "trusted",
            "target_ip": "192.0.2.99",
            "position": {"x": 10, "y": 20},
            "name": "Kitchen phone",
            "dhcp_fp": "abc123",
            "fingerprint": {
                "dhcp_vendor_class": "android-dhcp-14",
                "dhcp_fp": "abc123",
            },
            "os": "Android",
            "identity_source": "dhcp_vendor_class",
            "discovery_method": "dhcp",
            "previous_nic_vendors": ["Intel"],
        }

    async def _store(self, stored, device):
        writes: list[dict] = []
        with patch("api.devices.manager.db") as mock_db:
            mock_db.get = AsyncMock(
                side_effect=lambda key: (
                    dict(stored) if key == f"device_info:{MAC}" else None
                )
            )
            mock_db.set = AsyncMock(side_effect=lambda key, value: writes.append(value))
            mock_db.sadd = AsyncMock(return_value=1)
            mock_db.zadd = AsyncMock(return_value=1)
            configure_pipeline_mock(mock_db)
            await DeviceManager()._store_device_info(device)
        assert len(writes) == 1
        return writes[0]

    async def test_foreign_keys_survive_a_discovery_tick(self, stored):
        device = DeviceInfo(
            mac_address=MAC,
            ip_address=IP,
            hostname="unknown",
            vendor=None,
            nic_vendor="Apple",
            device_type="unknown",
            connection_type="unknown",
        )
        written = await self._store(stored, device)

        for key in (
            "zone",
            "target_ip",
            "position",
            "name",
            "dhcp_fp",
            "fingerprint",
            "os",
            "identity_source",
            "discovery_method",
        ):
            assert written[key] == stored[key], key
        assert written["previous_nic_vendors"] == ["Intel"]
        assert written["hostname"] == "Michals-iPhone"
        assert written["vendor"] == "Apple"
        assert written["device_type"] == "mobile"
        assert written["connection_type"] == "wifi"

    async def test_first_seen_is_not_reset_every_tick(self, stored):
        device = DeviceInfo(mac_address=MAC, ip_address=IP, hostname="Michals-iPhone")
        written = await self._store(stored, device)
        assert written["first_seen"] == "2026-01-01T00:00:00+00:00"
        assert written["last_seen"] != stored["last_seen"]

    async def test_observed_fields_still_overlay(self, stored):
        device = DeviceInfo(
            mac_address=MAC,
            ip_address="192.0.2.11",
            hostname="Michals-iPhone",
            vendor="Apple",
            nic_vendor="Apple",
            device_type="mobile",
            connection_type="ethernet",
            connection_interface="eth0",
            is_online=False,
        )
        written = await self._store(stored, device)
        assert written["ip_address"] == "192.0.2.11"
        assert written["connection_type"] == "ethernet"
        assert written["is_online"] is False

    async def test_nic_vendor_history_still_tracked(self, stored):
        device = DeviceInfo(mac_address=MAC, ip_address=IP, nic_vendor="Samsung")
        written = await self._store(stored, device)
        assert written["nic_vendor"] == "Samsung"
        assert written["previous_nic_vendors"] == ["Intel", "Apple"]

    async def test_new_record_has_no_ghost_keys(self):
        device = DeviceInfo(mac_address=MAC, ip_address=IP, hostname="new-host")
        writes: list[dict] = []
        with patch("api.devices.manager.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.set = AsyncMock(side_effect=lambda key, value: writes.append(value))
            mock_db.sadd = AsyncMock(return_value=1)
            mock_db.zadd = AsyncMock(return_value=1)
            await DeviceManager()._store_device_info(device)
        assert writes[0]["hostname"] == "new-host"
        assert "fingerprint" not in writes[0]


@pytest.mark.asyncio
class TestNetworkMapUpdateDevice:
    async def test_rename_lands_in_custom_record_and_preserves_fingerprint(self):
        from api.network.ui.network_map import DeviceUpdateRequest, NetworkMapService

        stored = {
            "mac_address": MAC,
            "ip_address": IP,
            "hostname": "unknown",
            "zone": "trusted",
            "fingerprint": {"dhcp_fp": "abc123"},
            "dhcp_fp": "abc123",
            "previous_nic_vendors": ["Intel"],
            "name": "legacy-map-name",
        }
        custom_writes: list[tuple[str, dict]] = []
        info_writes: list[dict] = []

        async def fake_get(key):
            if key == f"device_info:{MAC}":
                return dict(stored)
            if key == f"device:{MAC}":
                return {"name": custom_writes[-1][1]["name"]} if custom_writes else None
            return None

        async def fake_update_fields_atomic(key, updates, default_data=None):
            custom_writes.append((key, updates))
            return True

        service = NetworkMapService()
        log_update = AsyncMock()
        with (
            patch("api.network.ui.network_map.db") as mock_db,
            patch.object(service, "_log_device_update", new=log_update),
            patch.object(service, "_invalidate_network_map_cache", new=AsyncMock()),
            patch(
                "api.devices.device_manager",
                new=SimpleNamespace(invalidate_devices_cache=MagicMock()),
            ),
        ):
            mock_db.get = AsyncMock(side_effect=fake_get)
            mock_db.set = AsyncMock(
                side_effect=lambda key, value: info_writes.append(value)
            )
            mock_db.update_fields_atomic = AsyncMock(
                side_effect=fake_update_fields_atomic
            )
            result = await service.update_device(
                MAC, DeviceUpdateRequest(name="Kitchen phone"), "admin"
            )

        assert custom_writes and custom_writes[0][0] == f"device:{MAC}"
        assert custom_writes[0][1]["name"] == "Kitchen phone"
        assert len(info_writes) == 1
        written = info_writes[0]
        assert written["fingerprint"] == {"dhcp_fp": "abc123"}
        assert written["dhcp_fp"] == "abc123"
        assert written["previous_nic_vendors"] == ["Intel"]
        assert written["zone"] == "trusted"
        assert "name" not in written
        assert result.name == "Kitchen phone"
        assert result.name_source == "custom"
        log_update.assert_awaited_once()
        assert log_update.await_args.args[1] == {"name": "Kitchen phone"}
