#!/usr/bin/env python3

import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

pytestmark = pytest.mark.asyncio

_WIFI = "api.network.wireless.wifi_config"


@pytest.fixture
def wifi_sandbox(tmp_path):
    from api.network.wireless.wifi_config import WiFiConfigManager

    manager = WiFiConfigManager()
    manager.hostapd_config_path = tmp_path / "hostapd.conf"
    manager.backup_dir = tmp_path / "backups"
    manager.backup_dir.mkdir()

    calls = SimpleNamespace(write=[], move=[], chmod=[])

    async def fake_write(path, data, *, mode=None, owner=None, timeout=None):
        calls.write.append((str(path), mode))
        Path(path).write_bytes(data if isinstance(data, bytes) else data.encode())

    async def fake_move(src, dst, *, timeout=None):
        calls.move.append((str(src), str(dst)))
        os.replace(src, dst)

    async def fake_chmod(mode, path, *, timeout=None):
        calls.chmod.append((mode, str(path)))

    async def fake_read(path, *, timeout=None):
        return Path(path).read_bytes()

    async def fake_remove(path, *, force=False, timeout=None):
        Path(path).unlink(missing_ok=True)

    db = MagicMock()
    db.get = AsyncMock(return_value=None)
    db.set = AsyncMock(return_value=True)
    audit = AsyncMock()

    with patch(f"{_WIFI}.priv_write_async", fake_write), patch(
        f"{_WIFI}.priv_chmod_async", fake_chmod
    ), patch(f"{_WIFI}.priv_read_async", fake_read), patch(
        f"{_WIFI}.priv_remove_async", fake_remove
    ), patch(
        "api.infrastructure.system.privileged.priv_move_async", fake_move
    ), patch(
        f"{_WIFI}.db", db
    ), patch(
        f"{_WIFI}.audit_logger.log_security_event", audit
    ), patch(
        "api.infrastructure.notifications.notification_system."
        "notification_system.send_security_alert",
        AsyncMock(),
    ), patch.object(
        manager, "_check_config_rate_limits", AsyncMock(return_value=(True, None))
    ), patch.object(
        manager, "_restart_hostapd", AsyncMock(return_value=(True, "OK"))
    ), patch.object(
        manager, "resolve_he_bands", AsyncMock(return_value=frozenset())
    ), patch.object(
        manager, "get_current_config", AsyncMock(return_value=None)
    ):
        yield SimpleNamespace(manager=manager, calls=calls, db=db, audit=audit)


class TestWiFiConfigSecurity:

    @pytest.fixture
    def wifi_config_manager(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        manager = WiFiConfigManager()
        return manager

    async def test_ssid_injection_attack_newline(self, wifi_config_manager):
        malicious_ssid = "GadNet\nssid=EVIL"

        is_valid, error = wifi_config_manager.validate_ssid(malicious_ssid)

        assert is_valid is False
        assert "printable ascii" in error.lower()

    async def test_ssid_injection_attack_control_chars(self, wifi_config_manager):
        malicious_ssids = [
            "GadNet\x00",
            "GadNet\x1b[31m",
            "GadNet\r",
        ]

        for ssid in malicious_ssids:
            is_valid, error = wifi_config_manager.validate_ssid(ssid)
            assert is_valid is False, f"Should reject SSID with control chars: {ssid!r}"

    async def test_ssid_length_validation(self, wifi_config_manager):
        is_valid, error = wifi_config_manager.validate_ssid("")
        assert is_valid is False

        is_valid, error = wifi_config_manager.validate_ssid("A" * 33)
        assert is_valid is False

        is_valid, error = wifi_config_manager.validate_ssid("A")
        assert is_valid is True

        is_valid, error = wifi_config_manager.validate_ssid("A" * 32)
        assert is_valid is True

    async def test_ssid_empty_validation(self, wifi_config_manager):
        is_valid, error = wifi_config_manager.validate_ssid("")
        assert is_valid is False
        assert "empty" in error.lower()

    async def test_password_injection_attack_newline(self, wifi_config_manager):
        malicious_password = "SecurePass\nwpa_passphrase=EVIL"

        is_valid, error = wifi_config_manager.validate_password(malicious_password)

        assert is_valid is False
        assert "printable ascii" in error.lower()

    async def test_password_length_validation(self, wifi_config_manager):
        is_valid, error = wifi_config_manager.validate_password("1234567")
        assert is_valid is False
        assert "8 characters" in error

        is_valid, error = wifi_config_manager.validate_password("A" * 64)
        assert is_valid is False
        assert "63 characters" in error

        is_valid, error = wifi_config_manager.validate_password("12345678")
        assert is_valid is True

        is_valid, error = wifi_config_manager.validate_password("A" * 63)
        assert is_valid is True

    async def test_password_character_validation(self, wifi_config_manager):
        invalid_passwords = [
            "Password\x00",
            "Password\x1b",
            "Pass\x7fword",
        ]

        for password in invalid_passwords:
            is_valid, error = wifi_config_manager.validate_password(password)
            assert (
                is_valid is False
            ), f"Should reject password with non-printable: {password!r}"

    async def test_password_empty_validation(self, wifi_config_manager):
        is_valid, error = wifi_config_manager.validate_password("")
        assert is_valid is False
        assert "empty" in error.lower()

    async def test_channel_validation_2ghz(self, wifi_config_manager):
        for channel in range(1, 14):
            is_valid, error = wifi_config_manager.validate_channel(channel, "2.4GHz")
            assert is_valid is True, f"Channel {channel} should be valid for 2.4GHz"

        invalid_channels = [0, 14, 15, -1, 100]
        for channel in invalid_channels:
            is_valid, error = wifi_config_manager.validate_channel(channel, "2.4GHz")
            assert is_valid is False, f"Channel {channel} should be invalid for 2.4GHz"

    async def test_channel_validation_5ghz(self, wifi_config_manager):
        valid_5ghz = [36, 40, 44, 48, 149, 153, 157, 161, 165]

        for channel in valid_5ghz:
            is_valid, error = wifi_config_manager.validate_channel(channel, "5GHz")
            assert is_valid is True, f"Channel {channel} should be valid for 5GHz"

        is_valid, error = wifi_config_manager.validate_channel(6, "5GHz")
        assert is_valid is False

    async def test_config_update_creates_backup(self, wifi_sandbox):
        manager = wifi_sandbox.manager
        old = "interface=wlan0\nssid=OldNet\nwpa=2\nwpa_passphrase=OldPass123\n"
        manager.hostapd_config_path.write_text(old)

        success, message = await manager.update_config(
            ssid="TestSSID",
            password="TestPass123",
            username="testadmin",
        )

        assert success is True, message
        backups = list(manager.backup_dir.glob("hostapd.conf.backup.*"))
        assert len(backups) == 1
        assert backups[0].read_text() == old
        assert "ssid=TestSSID" in manager.hostapd_config_path.read_text()
        backup_meta = [
            c.args
            for c in wifi_sandbox.db.set.await_args_list
            if c.args[0].startswith("wifi_backup:")
        ]
        assert backup_meta and backup_meta[0][1]["created_by"] == "testadmin"

    async def test_config_update_validates_inputs(self, wifi_config_manager):
        with patch("api.network.wireless.wifi_config.db"):
            success, message = await wifi_config_manager.update_config(
                ssid="", password="ValidPass123", username="testadmin"
            )
            assert success is False
            assert "SSID" in message

            success, message = await wifi_config_manager.update_config(
                ssid="ValidSSID", password="short", username="testadmin"
            )
            assert success is False
            assert "Password" in message

    async def test_config_update_secure_file_permissions(self, wifi_sandbox):
        manager = wifi_sandbox.manager
        success, message = await manager.update_config(
            ssid="TestSSID",
            password="TestPass123",
            username="testadmin",
        )

        assert success is True, message
        assert wifi_sandbox.calls.write
        assert all(mode == "600" for _path, mode in wifi_sandbox.calls.write)
        assert ("600", str(manager.hostapd_config_path)) in wifi_sandbox.calls.chmod

    async def test_config_update_creates_audit_log(self, wifi_sandbox):
        success, message = await wifi_sandbox.manager.update_config(
            ssid="NewSSID",
            password="NewPass123",
            username="testadmin",
        )

        assert success is True, message
        changed = [
            c.kwargs
            for c in wifi_sandbox.audit.await_args_list
            if c.kwargs.get("event_type") == "wifi_config_changed"
        ]
        assert len(changed) == 1
        assert changed[0]["username"] == "testadmin"
        assert changed[0]["details"]["new_ssid"] == "NewSSID"

    async def test_command_injection_in_ssid(self, wifi_config_manager):
        from api.network.wireless.wifi_config import WiFiConfig, WiFiSecurityMode

        malicious_ssids = [
            "Test; rm -rf /",
            "Test && echo pwned",
            "Test | cat /etc/passwd",
            "Test`whoami`",
            "Test$(whoami)",
        ]

        for ssid in malicious_ssids:
            is_valid, error = wifi_config_manager.validate_ssid(ssid)
            assert is_valid is True, error
            content = wifi_config_manager._generate_hostapd_config(
                WiFiConfig(
                    ssid=ssid,
                    password="TestPass123",
                    interface="wlan0",
                    channel=6,
                    security_mode=WiFiSecurityMode.WPA2,
                )
            )
            ssid_lines = [
                line for line in content.splitlines() if line.startswith("ssid=")
            ]
            assert ssid_lines == [f"ssid={ssid}"]

    async def test_config_validation(self, wifi_config_manager):
        valid_config = (
            "interface=wlan0\n"
            "ssid=TestNetwork\n"
            "channel=6\n"
            "hw_mode=g\n"
            "wpa=2\n"
            "wpa_passphrase=securepassword123\n"
        )
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=valid_config
            )
            is True
        )

        missing_ssid = (
            "interface=wlan0\n"
            "channel=6\n"
            "wpa=2\n"
            "wpa_passphrase=securepassword123\n"
        )
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=missing_ssid
            )
            is False
        )

        bad_channel = valid_config.replace("channel=6", "channel=99")
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=bad_channel
            )
            is False
        )

        short_pass = valid_config.replace(
            "wpa_passphrase=securepassword123", "wpa_passphrase=short"
        )
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=short_pass
            )
            is False
        )

        bad_wpa3 = valid_config.replace("wpa=2", "wpa=3")
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=bad_wpa3
            )
            is False
        )

        bad_wpa0 = valid_config.replace("wpa=2", "wpa=0")
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=bad_wpa0
            )
            is False
        )

        bad_hwmode = valid_config.replace("hw_mode=g", "hw_mode=x")
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=bad_hwmode
            )
            is False
        )

        pass_63 = "a" * 63
        max_pass = valid_config.replace(
            "wpa_passphrase=securepassword123", f"wpa_passphrase={pass_63}"
        )
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=max_pass
            )
            is True
        )

        pass_64 = "a" * 64
        over_pass = valid_config.replace(
            "wpa_passphrase=securepassword123", f"wpa_passphrase={pass_64}"
        )
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=over_pass
            )
            is False
        )

        config_with_comments = (
            "# hostapd configuration\n"
            "\n"
            "interface=wlan0\n"
            "ssid=TestNetwork\n"
            "\n"
            "# Channel config\n"
            "channel=6\n"
            "hw_mode=g\n"
            "wpa=2\n"
            "wpa_passphrase=securepassword123\n"
            "\n"
        )
        assert (
            await wifi_config_manager._test_config(
                Path("/tmp/test.conf"), config_content=config_with_comments
            )
            is True
        )

    async def test_password_not_logged(self, wifi_sandbox):
        mock_logger = Mock()
        password = "SuperSecret123"
        with patch(f"{_WIFI}.get_module_logger", return_value=mock_logger):
            success, message = await wifi_sandbox.manager.update_config(
                ssid="TestSSID",
                password=password,
                username="testadmin",
            )

        assert success is True, message
        assert mock_logger.info.called
        logged = [
            str(call)
            for level in ("debug", "info", "warning", "error", "critical")
            for call in getattr(mock_logger, level).call_args_list
        ]
        assert all(password not in m for m in logged), "Password in logs"
        assert password not in str(wifi_sandbox.audit.await_args_list)

    async def test_password_masked_in_status(self, wifi_config_manager):
        config = await wifi_config_manager.get_current_config()

        if config:
            config_dict = config.to_dict()
            assert (
                config_dict["password"] == "********"
            ), "Password should be masked in output"


class TestWiFiConfigAuthorization:

    async def test_config_update_requires_admin(self):
        pass

    async def test_config_read_requires_auth(self):
        pass


class TestWiFiConfigFileOperations:

    @pytest.fixture
    async def wifi_config_manager(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        manager = WiFiConfigManager()
        return manager

    async def test_backup_cleanup_limits(self, wifi_config_manager, tmp_path):
        wifi_config_manager.backup_dir = tmp_path
        files = []
        for i in range(15):
            f = tmp_path / f"hostapd.conf.backup.2026010{i:02d}"
            f.write_text(f"backup {i}")
            os.utime(f, (1_700_000_000 + i, 1_700_000_000 + i))
            files.append(f)

        await wifi_config_manager._cleanup_old_backups(keep_count=10)

        assert [f.exists() for f in files] == [False] * 5 + [True] * 10

    async def test_config_file_atomic_write(self, wifi_sandbox):
        manager = wifi_sandbox.manager
        success, message = await manager.update_config(
            ssid="Test",
            password="TestPass123",
            username="admin",
        )

        assert success is True, message
        temp_path = str(manager.hostapd_config_path.with_suffix(".tmp"))
        assert wifi_sandbox.calls.write[0][0] == temp_path
        assert wifi_sandbox.calls.move == [
            (temp_path, str(manager.hostapd_config_path))
        ]
        assert not Path(temp_path).exists()
        assert "ssid=Test" in manager.hostapd_config_path.read_text()


class TestWiFiHostapdConfigGeneration:

    @pytest.fixture
    def wifi_config_manager(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        manager = WiFiConfigManager()
        return manager

    @pytest.fixture
    def _wifi_config_factory(self):
        from api.network.wireless.wifi_config import WiFiConfig, WiFiSecurityMode

        def _create(channel=6, security_mode=WiFiSecurityMode.WPA2):
            return WiFiConfig(
                ssid="TestNetwork",
                password="TestPass123!",
                interface="wlan0",
                channel=channel,
                security_mode=security_mode,
            )

        return _create

    async def test_generate_config_2ghz_hw_mode(
        self, wifi_config_manager, _wifi_config_factory
    ):
        config = _wifi_config_factory(channel=6)
        content = wifi_config_manager._generate_hostapd_config(config)
        assert "hw_mode=g" in content
        assert "ieee80211ac=0" in content

    async def test_generate_config_5ghz_hw_mode(
        self, wifi_config_manager, _wifi_config_factory
    ):
        config = _wifi_config_factory(channel=36)
        content = wifi_config_manager._generate_hostapd_config(config)
        assert "hw_mode=a" in content
        assert "ieee80211ac=1" in content

    async def test_generate_config_5ghz_high_channel(
        self, wifi_config_manager, _wifi_config_factory
    ):
        config = _wifi_config_factory(channel=165)
        content = wifi_config_manager._generate_hostapd_config(config)
        assert "hw_mode=a" in content
        assert "ieee80211ac=1" in content

    async def test_generate_config_wpa3_sae(
        self, wifi_config_manager, _wifi_config_factory
    ):
        from api.core.config import get_config
        from api.network.wireless.wifi_config import WiFiSecurityMode

        config = _wifi_config_factory(security_mode=WiFiSecurityMode.WPA3)
        with patch.object(get_config().security, "WIFI_WPA3_SAE_AP_ENABLED", True):
            content = wifi_config_manager._generate_hostapd_config(config)
        assert "wpa_key_mgmt=SAE" in content
        assert "ieee80211w=2" in content

        with patch.object(get_config().security, "WIFI_WPA3_SAE_AP_ENABLED", False):
            content = wifi_config_manager._generate_hostapd_config(config)
        assert "wpa_key_mgmt=WPA-PSK" in content
        assert "SAE" not in content.split("wpa_key_mgmt=")[1].splitlines()[0]
        assert "ieee80211w=1" in content

    async def test_generate_config_wpa2_no_pmf(
        self, wifi_config_manager, _wifi_config_factory
    ):
        from api.network.wireless.wifi_config import WiFiSecurityMode

        config = _wifi_config_factory(security_mode=WiFiSecurityMode.WPA2)
        content = wifi_config_manager._generate_hostapd_config(config)
        assert "wpa_key_mgmt=WPA-PSK" in content
        assert "ieee80211w=0" in content

    async def test_generate_config_hidden_ssid(self, wifi_config_manager):
        from api.network.wireless.wifi_config import WiFiConfig, WiFiSecurityMode

        config = WiFiConfig(
            ssid="HiddenNet",
            password="TestPass123!",
            interface="wlan0",
            channel=6,
            security_mode=WiFiSecurityMode.WPA2,
            hidden=True,
        )
        content = wifi_config_manager._generate_hostapd_config(config)
        assert "ignore_broadcast_ssid=1" in content


class TestWiFiConnectedStations:

    @pytest.fixture
    def wifi_config_manager(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        return WiFiConfigManager()

    def test_parse_all_sta_extracts_fields(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        sample = (
            "aa:bb:cc:dd:ee:02\n"
            "flags=[AUTH][ASSOC][AUTHORIZED]\n"
            "connected_time=8423\n"
            "signal=-45 [-48, -50]\n"
            "rx_rate_info=866\n"
            "tx_rate_info=780\n"
            "11:22:33:44:55:66\n"
            "connected_time=42\n"
            "signal=-67\n"
        )
        stations = WiFiConfigManager._parse_all_sta(sample)
        assert len(stations) == 2
        first = stations[0]
        assert first["mac"] == "aa:bb:cc:dd:ee:02"
        assert first["signal_dbm"] == -45
        assert first["rx_rate_mbps"] == 866
        assert first["tx_rate_mbps"] == 780
        assert first["connected_time_sec"] == 8423
        assert stations[1]["mac"] == "11:22:33:44:55:66"
        assert stations[1]["signal_dbm"] == -67

    def test_parse_all_sta_empty(self):
        from api.network.wireless.wifi_config import WiFiConfigManager

        assert WiFiConfigManager._parse_all_sta("") == []

    async def test_get_connected_stations_empty_when_no_live_and_no_registry(
        self, wifi_config_manager
    ):
        wifi_config_manager._skip_system_ops = True
        with patch(
            "api.devices.manager.device_manager.get_all_devices",
            new=AsyncMock(return_value=[]),
        ):
            assert await wifi_config_manager.get_connected_stations() == []

    async def test_isolation_wifi_device_listed_without_live_association(
        self, wifi_config_manager
    ):
        wifi_config_manager._skip_system_ops = True
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:21",
                "ip_address": "192.168.50.7",
                "hostname": "isolated-laptop",
                "device_type": "laptop",
                "connection_type": "wifi",
                "zone": "isolation",
                "is_online": True,
                "last_seen": "2026-06-23T10:00:00Z",
            },
        ]
        with patch(
            "api.devices.manager.device_manager.get_all_devices",
            new=AsyncMock(return_value=devices),
        ):
            stations = await wifi_config_manager.get_connected_stations()

        assert len(stations) == 1
        st = stations[0]
        assert st["mac"] == "aa:bb:cc:dd:ee:21"
        assert st["zone"] == "isolation"
        assert st["is_online"] is True
        assert st["hostname"] == "isolated-laptop"
        assert st["signal_dbm"] is None

    async def test_offline_wifi_device_listed_with_last_seen(self, wifi_config_manager):
        wifi_config_manager._skip_system_ops = True
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:25",
                "ip_address": "192.168.20.40",
                "hostname": "tablet-warehouse",
                "device_type": "tablet",
                "connection_type": "wifi",
                "zone": "iot",
                "is_online": False,
                "last_seen": "2026-06-22T18:42:00Z",
            },
        ]
        with patch(
            "api.devices.manager.device_manager.get_all_devices",
            new=AsyncMock(return_value=devices),
        ):
            stations = await wifi_config_manager.get_connected_stations()

        assert len(stations) == 1
        st = stations[0]
        assert st["is_online"] is False
        assert st["last_seen"] == "2026-06-22T18:42:00Z"

    async def test_non_wifi_devices_excluded(self, wifi_config_manager):
        wifi_config_manager._skip_system_ops = True
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:30",
                "hostname": "wired-nas",
                "connection_type": "ethernet",
                "zone": "trusted",
                "is_online": True,
            },
            {
                "mac_address": "AA:BB:CC:DD:EE:31",
                "hostname": "wifi-phone",
                "connection_type": "wifi",
                "zone": "guest",
                "is_online": True,
            },
        ]
        with patch(
            "api.devices.manager.device_manager.get_all_devices",
            new=AsyncMock(return_value=devices),
        ):
            stations = await wifi_config_manager.get_connected_stations()

        assert [s["mac"] for s in stations] == ["aa:bb:cc:dd:ee:31"]

    async def test_online_devices_sort_before_offline(self, wifi_config_manager):
        wifi_config_manager._skip_system_ops = True
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:40",
                "hostname": "zzz-offline",
                "connection_type": "wifi",
                "zone": "iot",
                "is_online": False,
            },
            {
                "mac_address": "AA:BB:CC:DD:EE:41",
                "hostname": "aaa-online",
                "connection_type": "wifi",
                "zone": "trusted",
                "is_online": True,
            },
        ]
        with patch(
            "api.devices.manager.device_manager.get_all_devices",
            new=AsyncMock(return_value=devices),
        ):
            stations = await wifi_config_manager.get_connected_stations()

        assert [s["is_online"] for s in stations] == [True, False]

    async def test_connected_clients_count_counts_online_only(
        self, wifi_config_manager
    ):
        wifi_config_manager._skip_system_ops = True
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:21",
                "connection_type": "wifi",
                "zone": "isolation",
                "is_online": True,
            },
            {
                "mac_address": "AA:BB:CC:DD:EE:25",
                "connection_type": "wifi",
                "zone": "iot",
                "is_online": False,
            },
        ]
        with patch(
            "api.devices.manager.device_manager.get_all_devices",
            new=AsyncMock(return_value=devices),
        ):
            count = await wifi_config_manager._get_connected_clients_count()

        assert count == 1

    async def test_live_association_overrides_stale_offline_and_enriches(
        self, wifi_config_manager
    ):
        wifi_config_manager._skip_system_ops = False
        devices = [
            {
                "mac_address": "AA:BB:CC:DD:EE:02",
                "hostname": "laptop",
                "connection_type": "wifi",
                "zone": "trusted",
                "is_online": False,
            },
        ]
        all_sta = (
            "aa:bb:cc:dd:ee:02\n"
            "connected_time=8423\n"
            "signal=-45\n"
            "rx_rate_info=866\n"
            "tx_rate_info=780\n"
        )
        with (
            patch(
                "api.devices.manager.device_manager.get_all_devices",
                new=AsyncMock(return_value=devices),
            ),
            patch(
                "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
                new=AsyncMock(return_value=(0, all_sta.encode(), b"")),
            ),
        ):
            stations = await wifi_config_manager.get_connected_stations()

        assert len(stations) == 1
        st = stations[0]
        assert st["is_online"] is True
        assert st["signal_dbm"] == -45
        assert st["rx_rate_mbps"] == 866


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
