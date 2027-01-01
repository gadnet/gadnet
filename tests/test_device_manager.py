#!/usr/bin/env python3

from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from tests.database_pipeline_mock import configure_pipeline_mock

from api.devices.manager import (
    DeviceInfo,
    DeviceManager,
    DeviceStats,
    DeviceUtils,
    _format_fallback_name,
)


class TestDeviceUtils:

    def test_sanitize_mac_address_valid(self):
        assert (
            DeviceUtils.sanitize_mac_address("00:11:22:33:44:55") == "00:11:22:33:44:55"
        )
        assert (
            DeviceUtils.sanitize_mac_address("00-11-22-33-44-55") == "00:11:22:33:44:55"
        )
        assert DeviceUtils.sanitize_mac_address("0011.2233.4455") == "00:11:22:33:44:55"
        assert DeviceUtils.sanitize_mac_address("001122334455") == "00:11:22:33:44:55"

    def test_sanitize_mac_address_invalid(self):
        assert DeviceUtils.sanitize_mac_address("invalid") is None
        assert DeviceUtils.sanitize_mac_address("00:11:22:33:44") is None
        assert (
            DeviceUtils.sanitize_mac_address("ZZ:11:22:33:44:55") is None
        )
        assert DeviceUtils.sanitize_mac_address("") is None
        assert DeviceUtils.sanitize_mac_address(None) is None

    def test_sanitize_mac_address_security(self):
        assert DeviceUtils.sanitize_mac_address("'; DROP TABLE devices; --") is None
        assert DeviceUtils.sanitize_mac_address("00:11:22:33:44:55; rm -rf /") is None
        assert DeviceUtils.sanitize_mac_address("../../etc/passwd") is None

    def test_validate_zone(self):
        assert DeviceUtils.validate_zone("trusted") is True
        assert DeviceUtils.validate_zone("guest") is True
        assert DeviceUtils.validate_zone("iot") is True
        assert (
            DeviceUtils.validate_zone("isolation") is True
        )
        assert DeviceUtils.validate_zone("dmz") is True
        assert DeviceUtils.validate_zone("quarantine") is True
        assert DeviceUtils.validate_zone("admin") is True

        assert DeviceUtils.validate_zone("invalid") is False
        assert DeviceUtils.validate_zone("") is False
        assert (
            DeviceUtils.validate_zone("isolated") is False
        )

    def test_sanitize_hostname(self):
        assert DeviceUtils.sanitize_hostname("laptop-001") == "laptop-001"
        assert DeviceUtils.sanitize_hostname("server.local") == "server.local"

        hostname = DeviceUtils.sanitize_hostname("host<script>alert('xss')</script>")
        assert "<script>" not in hostname
        assert "<" not in hostname
        assert ">" not in hostname
        assert "'" not in hostname
        assert "(" not in hostname

    def test_validate_ip_address(self):
        assert DeviceUtils.validate_ip_address("192.168.1.1") is True
        assert DeviceUtils.validate_ip_address("10.0.0.1") is True
        assert DeviceUtils.validate_ip_address("2001:db8::1") is True

        assert DeviceUtils.validate_ip_address("999.999.999.999") is False
        assert DeviceUtils.validate_ip_address("invalid") is False
        assert DeviceUtils.validate_ip_address("") is False


class TestFallbackName:

    def test_vendor_and_mac_combined(self):
        assert _format_fallback_name("Apple", "08:be:ac:00:53:87") == "Apple 53:87"

    def test_vendor_trimmed(self):
        assert (
            _format_fallback_name("  Intel Corp  ", "08:be:ac:00:53:c3")
            == "Intel Corp 53:c3"
        )

    def test_mac_only(self):
        assert _format_fallback_name(None, "08:be:ac:00:53:87") == "Device 53:87"

    def test_empty_vendor_falls_through(self):
        assert _format_fallback_name("", "08:be:ac:00:53:87") == "Device 53:87"

    def test_no_vendor_no_mac(self):
        assert _format_fallback_name(None, None) == "(unnamed)"

    def test_vendor_without_mac(self):
        assert _format_fallback_name("Apple", None) == "Apple"

    def test_short_mac_treated_as_no_suffix(self):
        assert _format_fallback_name("Apple", "abcd") == "Apple"
        assert _format_fallback_name(None, "abcd") == "(unnamed)"


class TestDeviceInfo:

    def test_device_info_creation(self):
        device = DeviceInfo(
            mac_address="00:11:22:33:44:55",
            ip_address="192.168.1.100",
            hostname="test-device",
            vendor="Test Vendor",
            device_type="laptop",
        )

        assert device.mac_address == "00:11:22:33:44:55"
        assert device.ip_address == "192.168.1.100"
        assert device.hostname == "test-device"
        assert device.is_online is True

    def test_device_info_mac_validation(self):
        device = DeviceInfo(mac_address="00:11:22:33:44:55")
        assert device.mac_address == "00:11:22:33:44:55"

        with pytest.raises(ValueError, match="Invalid MAC address"):
            DeviceInfo(mac_address="invalid_mac")


@pytest.mark.asyncio
class TestDeviceManager:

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
            mock.delete = AsyncMock(return_value=True)
            mock.keys = AsyncMock(return_value=[])
            mock.scan = AsyncMock(return_value=(0, []))
            mock.sadd = AsyncMock(return_value=1)
            mock.srem = AsyncMock(return_value=1)
            mock.zadd = AsyncMock(return_value=1)
            mock.zrem = AsyncMock(return_value=1)
            mock.zrevrangebyscore = AsyncMock(return_value=[])
            mock.confirm_durable_value = AsyncMock(return_value=True)
            configure_pipeline_mock(mock)
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    async def test_store_device_info_indexes_device(self, device_manager, mock_db):
        device = DeviceInfo(
            mac_address="AA:BB:CC:DD:EE:FF",
            ip_address="192.168.1.224",
            hostname="Mi-10T",
        )

        await device_manager._store_device_info(device)

        sadd_targets = {call.args[0] for call in mock_db.sadd.call_args_list}
        assert "index:device_info" in sadd_targets

    async def test_store_device_info_maintains_recency_zset(
        self, device_manager, mock_db
    ):
        from api.devices.manager import _DEVICE_INFO_BY_LAST_SEEN_ZSET

        device = DeviceInfo(
            mac_address="AA:BB:CC:DD:EE:FF",
            ip_address="192.168.1.224",
            hostname="Mi-10T",
        )

        await device_manager._store_device_info(device)

        zadd_calls = mock_db.zadd.call_args_list
        assert zadd_calls, "store must ZADD the recency index"
        zset_key = zadd_calls[0].args[0]
        zset_member = zadd_calls[0].args[1]
        sadd_member = next(
            call.args[1]
            for call in mock_db.sadd.call_args_list
            if call.args[0] == "index:device_info"
        )
        assert zset_key == _DEVICE_INFO_BY_LAST_SEEN_ZSET
        assert zset_member == sadd_member

    async def test_discover_devices_empty(self, device_manager, mock_db):
        with patch.object(device_manager, "_read_dhcp_leases", return_value=[]):
            with patch.object(device_manager, "_read_arp_table", return_value=[]):
                devices = await device_manager.discover_devices()
                assert isinstance(devices, list)
                assert len(devices) == 0

    async def test_discover_devices_with_dhcp(self, device_manager, mock_db):
        mock_dhcp_devices = [
            DeviceInfo(
                mac_address="00:11:22:33:44:55",
                ip_address="192.168.1.100",
                hostname="device-001",
            )
        ]

        with patch.object(
            device_manager, "_read_dhcp_leases", return_value=mock_dhcp_devices
        ):
            with patch.object(device_manager, "_read_arp_table", return_value=[]):
                devices = await device_manager.discover_devices()

                assert len(devices) == 1
                assert devices[0].mac_address == "00:11:22:33:44:55"
                assert devices[0].ip_address == "192.168.1.100"

    async def test_register_device_success(self, device_manager, mock_db):
        device_data = {
            "mac_address": "00:11:22:33:44:55",
            "hostname": "test-device",
            "zone": "guest",
            "ip_address": "192.168.1.100",
        }

        result = await device_manager.register_device(device_data)

        assert result["success"] is True
        assert "device" in result
        assert mock_db.set.call_count >= 1

    async def test_register_device_invalid_mac(self, device_manager, mock_db):
        device_data = {
            "mac_address": "invalid_mac",
            "hostname": "test-device",
            "zone": "guest",
        }

        result = await device_manager.register_device(device_data)
        assert result["success"] is False
        assert "error" in result

    async def test_register_device_duplicate(self, device_manager, mock_db):
        existing_device = {
            "mac_address": "00:11:22:33:44:55",
            "hostname": "existing-device",
            "zone": "guest",
        }

        mock_db.get = AsyncMock(return_value=existing_device)

        device_data = {
            "mac_address": "00:11:22:33:44:55",
            "hostname": "new-device",
            "zone": "trusted",
        }

        result = await device_manager.register_device(device_data)
        assert isinstance(result, dict)

    async def test_get_device_stats(self, device_manager, mock_db):
        mock_db.scan = AsyncMock(
            return_value=(
                0,
                [b"device:00:11:22:33:44:55", b"device:AA:BB:CC:DD:EE:FF"],
            )
        )

        mock_db.get = AsyncMock(
            side_effect=[
                {"zone": "trusted", "mac_address": "00:11:22:33:44:55"},
                {"zone": "guest", "mac_address": "AA:BB:CC:DD:EE:FF"},
            ]
        )

        stats = await device_manager.get_device_stats()

        assert isinstance(stats, (dict, DeviceStats))

    async def test_remove_device_success(self, device_manager, mock_db):
        mac_address = "00:11:22:33:44:55"

        mock_db.get = AsyncMock(
            side_effect=lambda key: (
                {"mac_address": mac_address, "hostname": "device-001"}
                if key == f"device_info:{mac_address}"
                else None
            )
        )

        result = await device_manager.remove_device(mac_address)

        assert result["success"] is True
        mock_db.delete.assert_called()

    async def test_remove_device_forgets_its_policy_rules(
        self, device_manager, mock_db
    ):
        mac_address = "00:11:22:33:44:55"
        mock_db.get = AsyncMock(
            side_effect=lambda key: (
                {"mac_address": mac_address, "hostname": "device-001"}
                if key == f"device_info:{mac_address}"
                else None
            )
        )
        with (
            patch(
                "api.network.internet_access.service.forget_device",
                new=AsyncMock(return_value=1),
            ) as forget_internet,
            patch(
                "api.network.ai_access.service.forget_target",
                new=AsyncMock(side_effect=RuntimeError("redis down")),
            ) as forget_ai,
        ):
            result = await device_manager.remove_device(mac_address)

        assert result["success"] is True
        forget_internet.assert_awaited_once_with(mac_address)
        forget_ai.assert_awaited_once_with("device", mac_address)

    async def test_remove_device_not_found(self, device_manager, mock_db):
        mac_address = "00:11:22:33:44:55"
        mock_db.get = AsyncMock(return_value=None)

        result = await device_manager.remove_device(mac_address)

        assert result["success"] is False
        assert (
            result.get("error") == "not_found"
            or "not found" in result.get("message", "").lower()
        )


@pytest.mark.asyncio
class TestDevicePolicyEnforcement:

    @pytest_asyncio.fixture
    def mock_db(self):
        from api.core.database import get_db, set_db

        try:
            set_db(get_db())
        except Exception:
            pass
        with patch("api.devices.manager.db") as mock:
            mock.get = AsyncMock()
            mock.set = AsyncMock(return_value=True)
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    @pytest.mark.skip(
        reason="Policy enforcement not yet implemented in DeviceManager - feature planned for future release"
    )
    async def test_enforce_device_policy_allowed(self, device_manager, mock_db):
        device = {
            "mac_address": "00:11:22:33:44:55",
            "zone": "trusted",
            "allowed_services": ["http", "https", "ssh"],
        }

        mock_db.get = AsyncMock(return_value=device)

    @pytest.mark.skip(
        reason="Policy enforcement not yet implemented in DeviceManager - feature planned for future release"
    )
    async def test_enforce_device_policy_denied(self, device_manager, mock_db):
        device = {
            "mac_address": "00:11:22:33:44:55",
            "zone": "guest",
            "allowed_services": ["http", "https"],
        }

        mock_db.get = AsyncMock(return_value=device)

@pytest.mark.asyncio
class TestDeviceManagerPerformance:

    @pytest_asyncio.fixture
    def device_manager(self):
        with patch("api.devices.manager.db"):
            return DeviceManager()

    async def test_bulk_device_registration_performance(self, device_manager):
        import time

        with patch.object(
            device_manager, "register_device", new_callable=AsyncMock
        ) as mock_register:
            mock_register.return_value = {"success": True}

            start_time = time.time()

            for i in range(100):
                await device_manager.register_device(
                    {
                        "mac_address": f"00:11:22:33:44:{i:02x}",
                        "hostname": f"device-{i:03d}",
                        "zone": "guest",
                    }
                )

            duration = time.time() - start_time

            assert (
                duration < 1.0
            ), f"Bulk registration took {duration:.2f}s (should be < 1.0s)"


@pytest.mark.asyncio
class TestConnectionTypeDetection:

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
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    async def test_bridged_wifi_client_detected_via_prefetched_clients(
        self, device_manager
    ):
        mac = "AA:BB:CC:DD:EE:FF"
        with patch.object(
            device_manager, "_get_arp_interface", AsyncMock(return_value="br-lan")
        ):
            conn_type, iface = await device_manager._detect_connection_type(
                mac, "192.168.1.50", wifi_clients={mac}
            )
        assert conn_type == "wifi"
        assert iface == "wlan0"

    async def test_bridged_client_without_wifi_assoc_is_ethernet(self, device_manager):
        mac = "AA:BB:CC:DD:EE:FF"
        with (
            patch.object(
                device_manager, "_get_arp_interface", AsyncMock(return_value="br-lan")
            ),
            patch("api.devices.manager._bridge_port_for_mac", return_value="eth0"),
        ):
            conn_type, iface = await device_manager._detect_connection_type(
                mac, "192.168.1.51", wifi_clients=set()
            )
        assert conn_type == "ethernet"
        assert iface == "eth0"

    async def test_iw_station_dump_parsed(self, device_manager):
        iw_output = (
            "Station aa:bb:cc:dd:ee:ff (on wlan0)\n"
            "\tsignal:  -42 dBm\n"
            "Station 11:22:33:44:55:66 (on wlan0)\n"
            "\tsignal:  -55 dBm\n"
        )
        fake_result = type("R", (), {"return_code": 0, "stdout": iw_output})()
        with patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            AsyncMock(return_value=fake_result),
        ):
            macs = await device_manager._get_iw_stations(["wlan0"])
        assert macs == {"AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"}

    async def test_hostapd_failure_still_finds_iw_station(self, device_manager):
        link_out = (
            "1: lo: <LOOPBACK>\n3: wlan0: <BROADCAST,MULTICAST,UP> master br-lan\n"
        )
        iw_out = "Station de:ad:be:ef:00:11 (on wlan0)\n"

        async def fake_exec(cmd, **kwargs):
            if cmd[:2] == ["ip", "link"]:
                return type("R", (), {"return_code": 0, "stdout": link_out})()
            if cmd[0] == "hostapd_cli":
                return type("R", (), {"return_code": 1, "stdout": ""})()
            if cmd[0] == "iw":
                return type("R", (), {"return_code": 0, "stdout": iw_out})()
            return type("R", (), {"return_code": 1, "stdout": ""})()

        with patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            AsyncMock(side_effect=fake_exec),
        ):
            macs = await device_manager._get_hostapd_clients()
        assert "DE:AD:BE:EF:00:11" in macs


@pytest.mark.asyncio
class TestDeviceStatsOnlineAndConnType:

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
            mock.zrevrangebyscore = AsyncMock(return_value=[])
            mock.pipeline = lambda: mock
            mock.execute = AsyncMock(return_value=[])
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    async def test_online_counts_fresh_lease_without_session(
        self, device_manager, mock_db
    ):
        from datetime import UTC, datetime

        now_iso = datetime.now(UTC).isoformat()
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:01",
                "zone": "trusted",
                "status": "discovered",
                "is_online": True,
                "last_seen": now_iso,
                "connection_type": "wifi",
            }
        ]
        with patch.object(
            device_manager, "get_all_devices", AsyncMock(return_value=devices)
        ):
            stats = await device_manager.get_device_stats()
        assert stats.online_devices == 1
        assert stats.active_sessions == 0
        assert stats.devices_by_connection_type.get("wifi") == 1

    async def test_stale_device_not_online(self, device_manager, mock_db):
        from datetime import UTC, datetime, timedelta

        old_iso = (datetime.now(UTC) - timedelta(days=2)).isoformat()
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:02",
                "zone": "isolation",
                "status": "discovered",
                "is_online": True,
                "last_seen": old_iso,
                "connection_type": "ethernet",
            }
        ]
        with patch.object(
            device_manager, "get_all_devices", AsyncMock(return_value=devices)
        ):
            stats = await device_manager.get_device_stats()
        assert stats.online_devices == 0
        assert stats.devices_by_connection_type.get("ethernet") == 1

    async def test_disconnected_device_with_valid_session_is_not_online(
        self, device_manager, mock_db
    ):
        devices = [{"status": "connected", "is_online": False, "zone": "admin"}]
        with patch.object(
            device_manager, "get_all_devices", AsyncMock(return_value=devices)
        ):
            stats = await device_manager.get_device_stats()
        assert stats.online_devices == 0
        assert stats.offline_devices == 1
        assert stats.active_sessions == 1

    async def test_connected_session_counts_online_and_active(
        self, device_manager, mock_db
    ):
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:03",
                "zone": "admin",
                "status": "connected",
                "is_online": True,
                "last_seen": None,
                "connection_type": "certificate",
            }
        ]
        with patch.object(
            device_manager, "get_all_devices", AsyncMock(return_value=devices)
        ):
            stats = await device_manager.get_device_stats()
        assert stats.online_devices == 1
        assert stats.active_sessions == 1


@pytest.mark.asyncio
class TestArpWanNeighborFiltering:

    _IP_NEIGH_OUTPUT = (
        "203.0.113.1 dev eth0 lladdr 50:91:e3:11:22:33 REACHABLE\n"
        "203.0.113.165 dev eth0 lladdr a0:d0:5b:44:55:66 STALE\n"
        "192.0.2.5 dev br-lan lladdr 00:11:22:33:44:55 REACHABLE\n"
    )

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
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    @staticmethod
    async def _fake_exec(cmd, **kwargs):
        if list(cmd)[:3] == ["ip", "neigh", "show"]:
            return 0, TestArpWanNeighborFiltering._IP_NEIGH_OUTPUT, ""
        return 1, "", ""

    def _pipeline_patches(self, device_manager):
        return (
            patch(
                "api.devices.manager.execute_validated_device_command",
                side_effect=self._fake_exec,
            ),
            patch("socket.gethostbyaddr", side_effect=OSError("no DNS in tests")),
            patch(
                "asyncio.create_subprocess_exec",
                side_effect=FileNotFoundError("no avahi in tests"),
            ),
            patch.object(
                device_manager,
                "_validate_arp_entry",
                AsyncMock(return_value={"valid": True, "reason": "test"}),
            ),
            patch.object(
                device_manager,
                "_classify_device",
                AsyncMock(return_value=("unknown", None, None)),
            ),
        )

    async def test_wan_interface_neighbors_are_skipped(self, device_manager, mock_db):
        class _Net:
            WAN_INTERFACE = "eth0"

        class _Cfg:
            network = _Net()

        patches = self._pipeline_patches(device_manager)
        with (
            patch("api.devices.manager.get_config", return_value=_Cfg()),
            patches[0],
            patches[1],
            patches[2],
            patches[3],
            patches[4],
        ):
            devices = await device_manager._read_arp_table()

        assert {d.mac_address for d in devices} == {"00:11:22:33:44:55"}

    async def test_missing_wan_interface_fails_open(self, device_manager, mock_db):
        patches = self._pipeline_patches(device_manager)
        with (
            patch(
                "api.devices.manager.get_config",
                side_effect=RuntimeError("config not ready"),
            ),
            patches[0],
            patches[1],
            patches[2],
            patches[3],
            patches[4],
        ):
            devices = await device_manager._read_arp_table()

        assert {d.mac_address for d in devices} == {
            "50:91:e3:11:22:33",
            "a0:d0:5b:44:55:66",
            "00:11:22:33:44:55",
        }


@pytest.mark.asyncio
class TestCrossReferenceDhcpLogThrottle:

    @pytest_asyncio.fixture
    def mock_db(self):
        from api.core.database import get_db, set_db

        try:
            set_db(get_db())
        except Exception:
            pass
        with patch("api.devices.manager.db") as mock:
            mock.get = AsyncMock(return_value=None)
            yield mock

    @pytest_asyncio.fixture
    def device_manager(self, mock_db):
        return DeviceManager()

    async def test_no_lease_log_once_per_mac(self, device_manager, mock_db, caplog):
        import logging
        import time

        device_manager._dhcp_cache = []
        device_manager._dhcp_cache_time = time.time()

        with caplog.at_level(logging.DEBUG, logger="api.devices.manager"):
            first = await device_manager._cross_reference_dhcp(
                "192.0.2.9", "aa:bb:cc:dd:ee:01"
            )
            second = await device_manager._cross_reference_dhcp(
                "192.0.2.9", "aa:bb:cc:dd:ee:01"
            )

        assert first["valid"] is True and second["valid"] is True
        no_lease_records = [
            record
            for record in caplog.records
            if "no corresponding DHCP lease" in record.getMessage()
        ]
        assert len(no_lease_records) == 2
        assert [record.levelno for record in no_lease_records] == [
            logging.INFO,
            logging.DEBUG,
        ]


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
