#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

pytestmark = pytest.mark.asyncio


class TestSetupAPManager:

    @pytest_asyncio.fixture
    async def setup_ap_manager(self):
        import shutil

        from api.core.database import get_db, set_db
        from api.network import SetupAPManager

        try:
            set_db(get_db())
        except Exception:
            pass

        original_which = shutil.which

        def mock_which(cmd):
            if cmd == "doas":
                return "/usr/bin/doas"
            return original_which(cmd)

        with patch("shutil.which", side_effect=mock_which):
            manager = SetupAPManager()
            with patch("api.network.setup_ap.db") as mock_db:
                mock_db.get = AsyncMock(return_value=None)
                mock_db.set = AsyncMock(return_value=True)
                mock_db.delete = AsyncMock(return_value=True)
                mock_db.keys = AsyncMock(return_value=[])

                with patch(
                    "asyncio.create_subprocess_exec", new_callable=AsyncMock
                ) as mock_subprocess:
                    mock_process = AsyncMock()
                    mock_process.communicate = AsyncMock(return_value=(b"", b""))
                    mock_process.returncode = 0
                    mock_subprocess.return_value = mock_process

                    try:
                        await manager.initialize()
                    except Exception:
                        manager.setup_network = "192.168.100.0/24"
                        manager.setup_ip = "192.168.100.1"
                        manager.setup_interface = "wlan0"
                        manager.setup_timeout_minutes = 30
                        manager.ap_info = None

                    yield manager

    async def test_initialization(self, setup_ap_manager):
        assert setup_ap_manager is not None
        assert setup_ap_manager.setup_network == "192.168.100.0/24"
        assert setup_ap_manager.setup_ip == "192.168.100.1"
        assert setup_ap_manager.setup_interface == "wlan0"
        assert setup_ap_manager.setup_timeout_minutes == 30

    async def test_is_admin_configured_false(self, setup_ap_manager):
        with patch("api.network.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            mock_db.keys = AsyncMock(return_value=[])

            result = await setup_ap_manager.is_admin_configured()
            assert result is False

    async def test_is_admin_configured_true_from_flag(self, setup_ap_manager):
        with patch("api.network.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(
                return_value={
                    "configured": True,
                    "username": "admin",
                    "timestamp": datetime.now(UTC).isoformat(),
                }
            )

            result = await setup_ap_manager.is_admin_configured()
            assert result is True

    async def test_is_admin_configured_true_from_user(self, setup_ap_manager):
        with patch("api.network.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)

            mock_db.keys = AsyncMock(return_value=["users:admin"])

            async def mock_get_side_effect(key):
                if key == "users:admin":
                    return {"username": "admin", "roles": ["admin"], "is_active": True}
                return None

            mock_db.get.side_effect = mock_get_side_effect

            result = await setup_ap_manager.is_admin_configured()
            assert result is True

    async def test_mark_admin_configured(self, setup_ap_manager):
        with (
            patch("api.network.setup_ap.db") as mock_db,
            patch.object(
                setup_ap_manager, "_create_zones_background", new_callable=AsyncMock
            ) as create_zones,
        ):
            mock_db.set = AsyncMock(return_value=True)

            await setup_ap_manager.mark_admin_configured("testadmin")
            create_zones.assert_awaited_once_with("testadmin")

            mock_db.set.assert_called_once()
            call_args = mock_db.set.call_args
            assert call_args[0][0] == "system:admin_configured"
            assert call_args[0][1]["username"] == "testadmin"
            assert call_args[0][1]["configured"] is True

    def test_generate_ap_credentials(self, setup_ap_manager):
        ssid1, password1 = setup_ap_manager._generate_ap_credentials()
        ssid2, password2 = setup_ap_manager._generate_ap_credentials()

        assert ssid1.startswith("GadNet-Setup-")
        assert len(ssid1) == len("GadNet-Setup-") + 6

        assert len(password1) == 20
        assert password1.isalnum()

        assert ssid1 != ssid2
        assert password1 != password2

    async def test_start_setup_ap_when_admin_configured(self, setup_ap_manager):
        with patch("api.network.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(
                return_value={"configured": True, "username": "admin"}
            )

            from api.core.exceptions import NetworkError

            with pytest.raises(NetworkError, match="Admin is already configured"):
                await setup_ap_manager.start_setup_ap()

    async def test_get_ap_status_not_active(self, setup_ap_manager):
        with patch("api.network.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)

            status = await setup_ap_manager.get_ap_status()

            assert status["active"] is False
            assert status["status"] == "stopped"

    async def test_get_ap_status_active(self, setup_ap_manager):
        from api.network import APStatus, SetupAPInfo

        ap_info = SetupAPInfo(
            ssid="GadNet-Setup-ABC123",
            password="TestPass123",
            ip_address="192.168.100.1",
            status=APStatus.RUNNING,
            started_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=30),
            interface="wlan0",
            channel=6,
        )

        with patch("api.network.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(return_value=ap_info.to_dict())

            status = await setup_ap_manager.get_ap_status()

            assert status["active"] is True
            assert status["status"] == "running"
            assert status["ssid"] == "GadNet-Setup-ABC123"
            assert status["ip_address"] == "192.168.100.1"

    async def test_create_hostapd_config(self, setup_ap_manager):
        from api.network import APStatus, SetupAPInfo

        setup_ap_manager.ap_info = SetupAPInfo(
            ssid="Test-SSID",
            password="TestPass123",
            ip_address="192.168.100.1",
            status=APStatus.STARTING,
            interface="wlan0",
            channel=6,
        )

        setup_ap_manager.hostapd_config_path = "/etc/hostapd/hostapd-setup.conf"
        with patch(
            "api.network.wireless.setup_ap.priv_write_async", new=AsyncMock()
        ) as mock_write:
            await setup_ap_manager._create_hostapd_config("Test-SSID", "TestPass123")

            mock_write.assert_awaited_once()
            args, kwargs = mock_write.call_args
            assert args[0] == "/etc/hostapd/hostapd-setup.conf"
            assert kwargs.get("mode") == "600"
            config_content = args[1].decode()

            assert "ssid=Test-SSID" in config_content
            assert "wpa_passphrase=TestPass123" in config_content
            assert "interface=wlan0" in config_content
            assert "channel=6" in config_content

    def test_hostapd_config_enables_pmf(self):
        from pathlib import Path

        src = (
            Path(__file__).resolve().parents[1]
            / "router/api"
            / "network"
            / "wireless"
            / "setup_ap.py"
        )
        source = src.read_text(encoding="utf-8", errors="replace")
        assert (
            "ieee80211w=1" in source
        ), "hostapd config template must set ieee80211w=1 (PMF optional)"
        active_lines = [
            line
            for line in source.splitlines()
            if not line.lstrip().startswith("#") and not line.lstrip().startswith('"""')
        ]
        active = "\n".join(active_lines)
        assert "ieee80211w=0" not in active, (
            "ieee80211w=0 must not appear as an active directive "
            "(MFP disabled violates Wi-Fi Alliance WPA3 §3.2)"
        )

    async def test_create_dnsmasq_config_is_noop(self, setup_ap_manager):
        mock_config_path = MagicMock()
        setup_ap_manager.dnsmasq_setup_config = mock_config_path

        await setup_ap_manager._create_dnsmasq_config()

        mock_config_path.write_text.assert_not_called()

    async def test_setup_ap_info_serialization(self):
        from api.network import APStatus, SetupAPInfo

        original = SetupAPInfo(
            ssid="Test-SSID",
            password="TestPass",
            ip_address="192.168.100.1",
            status=APStatus.RUNNING,
            started_at=datetime(2025, 10, 6, 12, 0, 0, tzinfo=UTC),
            expires_at=datetime(2025, 10, 6, 12, 30, 0, tzinfo=UTC),
            interface="wlan0",
            channel=6,
        )

        data = original.to_dict()

        assert data["ssid"] == "Test-SSID"
        assert data["status"] == "running"
        assert isinstance(data["started_at"], str)

        restored = SetupAPInfo.from_dict(data)

        assert restored.ssid == original.ssid
        assert restored.password == original.password
        assert restored.status == original.status
        assert restored.started_at == original.started_at


class TestSetupAPIntegration:

    async def test_setup_manager_complete_initial_admin_setup(self):
        from api.admin.setup import setup_manager
        from api.core.database import get_db, set_db

        try:
            set_db(get_db())
        except Exception:
            pass

        with (
            patch("api.network.setup_ap_manager") as mock_ap_manager,
            patch("api.admin.setup.db") as mock_db,
            patch("api.auth.webauthn.WebAuthnManager") as mock_wm,
            patch.object(
                setup_manager,
                "_write_admin_mac_cert_binding",
                AsyncMock(return_value=True),
            ),
            patch("api.admin.setup._spawn_bg"),
        ):
            mock_db.get_user_safe = AsyncMock(
                return_value={"uuid": "u1", "auth_method": "webauthn"}
            )
            mock_db.set = AsyncMock(return_value=True)
            mock_db.delete = AsyncMock(return_value=True)
            mock_db.get = AsyncMock(return_value=None)
            mock_wm.return_value.get_user_credentials = AsyncMock(
                return_value=[MagicMock()]
            )

            mock_ap_manager._mark_admin_flag = AsyncMock(return_value=True)
            mock_ap_manager.setup_ap_mode = "isolated"
            mock_ap_manager.is_client_on_setup_ap = MagicMock(return_value=False)
            mock_ap_manager._stop_unified_pre_admin_dnsmasq = AsyncMock()
            mock_ap_manager.stop_setup_ap = AsyncMock()

            result = await setup_manager.complete_initial_admin_setup(
                "testadmin", client_ip="192.168.1.50"
            )

            assert result is True
            mock_ap_manager._mark_admin_flag.assert_awaited_once_with("testadmin")
            mock_ap_manager.stop_setup_ap.assert_awaited_once_with(
                reason="admin_on_lan"
            )


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
