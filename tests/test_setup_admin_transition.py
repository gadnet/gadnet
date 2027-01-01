#!/usr/bin/env python3

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio

pytestmark = pytest.mark.asyncio


class TestCookieSameSitePolicy:

    @pytest.fixture
    def mock_config(self):
        config = MagicMock()
        config.debug_mode = False
        config.security.ACCESS_TOKEN_EXPIRE_MINUTES = 30
        config.security.REFRESH_TOKEN_EXPIRE_DAYS = 7
        return config

    def test_registration_cookies_use_lax_samesite(self):
        import inspect

        from api.registration import admin_registration

        source = inspect.getsource(admin_registration)

        assert 'samesite="lax"' in source, (
            "gadnet_access_token cookie in admin_registration.py must use "
            "samesite='lax' for setup→admin redirect to work"
        )

    def test_auth_endpoints_cookies_use_strict_samesite(self):
        import inspect

        from api.auth import endpoints

        source = inspect.getsource(endpoints)

        assert (
            'samesite="strict"' in source
        ), "Auth endpoint cookies should use samesite='strict' for security"


class TestFirstBootMarker:

    @pytest.fixture
    def temp_marker_dir(self, tmp_path):
        return tmp_path

    def test_is_first_boot_returns_true_without_marker(self, temp_marker_dir):
        from api.startup.first_boot import FirstBootManager

        manager = FirstBootManager(
            marker_file=temp_marker_dir / ".first-boot-completed"
        )
        assert manager.is_first_boot() is True

    def test_is_first_boot_returns_false_with_marker(self, temp_marker_dir):
        from api.startup.first_boot import FirstBootManager

        manager = FirstBootManager(
            marker_file=temp_marker_dir / ".first-boot-completed"
        )
        manager.mark_first_boot_complete()
        assert manager.is_first_boot() is False

    def test_marker_survives_manager_recreation(self, temp_marker_dir):
        from api.startup.first_boot import FirstBootManager

        marker_file = temp_marker_dir / ".first-boot-completed"

        manager1 = FirstBootManager(marker_file=marker_file)
        manager1.mark_first_boot_complete(metadata={"admin": "testuser"})

        manager2 = FirstBootManager(marker_file=marker_file)
        assert manager2.is_first_boot() is False

    def test_marker_contains_metadata(self, temp_marker_dir):
        from api.startup.first_boot import FirstBootManager

        marker_file = temp_marker_dir / ".first-boot-completed"
        manager = FirstBootManager(marker_file=marker_file)
        manager.mark_first_boot_complete(metadata={"admin": "testuser"})

        metadata = manager.get_boot_metadata()
        assert metadata is not None
        assert metadata.get("admin") == "testuser"
        assert "timestamp" in metadata

    def test_reset_allows_new_first_boot(self, temp_marker_dir):
        from api.startup.first_boot import FirstBootManager

        marker_file = temp_marker_dir / ".first-boot-completed"
        manager = FirstBootManager(marker_file=marker_file)
        manager.mark_first_boot_complete()
        assert manager.is_first_boot() is False

        manager.reset_first_boot()
        assert manager.is_first_boot() is True


class TestSetupAPMonitorLoop:

    @pytest_asyncio.fixture
    async def manager(self):
        from api.network.wireless.setup_ap import SetupAPManager

        with patch("shutil.which", return_value="/usr/bin/doas"):
            mgr = SetupAPManager()
            mgr.setup_interface = "wlan0"
            mgr.ap_info = MagicMock()
            yield mgr

    async def test_monitor_does_not_stop_when_only_admin_configured(self, manager):
        call_count = 0

        async def mock_is_admin_configured():
            return True

        async def mock_is_main_wifi_configured():
            nonlocal call_count
            call_count += 1
            if call_count >= 3:
                raise asyncio.CancelledError()
            return False

        manager.is_admin_configured = mock_is_admin_configured
        manager.is_main_wifi_configured = mock_is_main_wifi_configured
        manager.stop_setup_ap = AsyncMock()

        with patch("asyncio.sleep", new_callable=AsyncMock):
            await manager._monitor_ap_timeout()

        manager.stop_setup_ap.assert_not_called()

    async def test_monitor_stops_when_both_admin_and_wifi_configured(self, manager):
        manager.is_admin_configured = AsyncMock(return_value=True)
        manager.is_main_wifi_configured = AsyncMock(return_value=True)
        manager.stop_setup_ap = AsyncMock()

        with patch("asyncio.sleep", new_callable=AsyncMock):
            await manager._monitor_ap_timeout()

        manager.stop_setup_ap.assert_called_once_with(reason="setup_complete")

    async def test_monitor_does_not_stop_when_admin_not_configured(self, manager):
        check_count = 0

        async def mock_is_admin_configured():
            nonlocal check_count
            check_count += 1
            if check_count >= 3:
                raise asyncio.CancelledError()
            return False

        manager.is_admin_configured = mock_is_admin_configured
        manager.is_main_wifi_configured = AsyncMock(return_value=False)
        manager.stop_setup_ap = AsyncMock()

        with patch("asyncio.sleep", new_callable=AsyncMock):
            await manager._monitor_ap_timeout()

        manager.stop_setup_ap.assert_not_called()


class TestSetupAPWiFiConfigCheck:

    @pytest_asyncio.fixture
    async def manager(self):
        from api.network.wireless.setup_ap import SetupAPManager

        with patch("shutil.which", return_value="/usr/bin/doas"):
            mgr = SetupAPManager()
            yield mgr

    async def test_wifi_not_configured_when_no_metadata(self, manager):
        with patch("api.network.wireless.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(return_value=None)
            result = await manager.is_main_wifi_configured()
            assert result is False

    async def test_wifi_configured_when_metadata_exists(self, manager):
        with patch("api.network.wireless.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(
                return_value={
                    "modified_by": "admin",
                    "last_modified": datetime.now(UTC).isoformat(),
                    "ssid": "MyNetwork",
                }
            )
            result = await manager.is_main_wifi_configured()
            assert result is True

    async def test_wifi_not_configured_when_empty_metadata(self, manager):
        with patch("api.network.wireless.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(return_value={})
            result = await manager.is_main_wifi_configured()
            assert result is False

    async def test_wifi_check_handles_db_error(self, manager):
        with patch("api.network.wireless.setup_ap.db") as mock_db:
            mock_db.get = AsyncMock(side_effect=Exception("Redis unavailable"))
            result = await manager.is_main_wifi_configured()
            assert result is False


class TestStartupSetupAPDecision:

    @pytest_asyncio.fixture
    async def mock_setup_env(self):
        with patch("api.startup.startup_helpers.IS_WINDOWS", True), patch(
            "api.startup.startup_helpers.IS_DEVELOPMENT", True
        ), patch(
            "api.core.database.db._check_file_health",
            new_callable=AsyncMock,
            return_value={"available": True},
        ):
            yield

    async def test_starts_setup_ap_when_no_admin(self, mock_setup_env):
        mock_manager = AsyncMock()
        mock_manager.initialize = AsyncMock()
        mock_manager.setup_interface = "wlan0"
        mock_manager.is_admin_configured = AsyncMock(return_value=False)
        mock_manager.start_setup_ap = AsyncMock(
            return_value={
                "success": True,
                "ssid": "GadNet-Setup-ABC",
                "timeout_minutes": 30,
                "setup_url": "https://setup.gadnet:8443",
            }
        )

        with patch("api.network.wireless.setup_ap.setup_ap_manager", mock_manager):
            from api.startup.startup_helpers import check_and_start_setup_ap

            result = await check_and_start_setup_ap()

        ap_started, admin_configured = result
        assert ap_started is True
        assert admin_configured is False
        mock_manager.start_setup_ap.assert_called_once()

    async def test_keeps_setup_ap_when_admin_configured_but_no_wifi(
        self, mock_setup_env
    ):
        mock_manager = AsyncMock()
        mock_manager.initialize = AsyncMock()
        mock_manager.setup_interface = "wlan0"
        mock_manager.is_admin_configured = AsyncMock(return_value=True)
        mock_manager.is_main_wifi_configured = AsyncMock(return_value=False)
        mock_manager.setup_ap_info_key = "system:setup_ap_info"
        mock_manager.start_setup_ap = AsyncMock(
            return_value={
                "success": True,
                "ssid": "GadNet-Setup-ABC",
                "timeout_minutes": 30,
                "setup_url": "https://setup.gadnet:8443",
            }
        )

        with patch(
            "api.network.wireless.setup_ap.setup_ap_manager", mock_manager
        ), patch("api.startup.startup_helpers.Path") as mock_path:
            mock_pid_file = MagicMock()
            mock_pid_file.exists.return_value = False
            mock_path.return_value = mock_pid_file

            from api.startup.startup_helpers import check_and_start_setup_ap

            result = await check_and_start_setup_ap()

        ap_started, admin_configured = result
        assert ap_started is True
        assert admin_configured is True
        mock_manager.start_setup_ap.assert_called_once()
        mock_manager.stop_setup_ap.assert_not_called()

    async def test_stops_setup_ap_when_both_admin_and_wifi_configured(
        self, mock_setup_env
    ):
        mock_manager = AsyncMock()
        mock_manager.initialize = AsyncMock()
        mock_manager.setup_interface = "wlan0"
        mock_manager.is_admin_configured = AsyncMock(return_value=True)
        mock_manager.is_main_wifi_configured = AsyncMock(return_value=True)
        mock_manager.setup_ap_info_key = "system:setup_ap_info"

        with patch(
            "api.network.wireless.setup_ap.setup_ap_manager", mock_manager
        ), patch("api.startup.startup_helpers.Path") as mock_path:
            mock_pid_file = MagicMock()
            mock_pid_file.exists.return_value = False
            mock_path.return_value = mock_pid_file

            from api.startup.startup_helpers import check_and_start_setup_ap

            result = await check_and_start_setup_ap()

        ap_started, admin_configured = result
        assert ap_started is False
        assert admin_configured is True
        mock_manager.start_setup_ap.assert_not_called()


class TestTransitionOrder:

    def test_redirect_url_points_to_admin_gadnet(self):
        from unittest.mock import MagicMock, patch

        from api.registration.certificate import webauthn_routes

        cfg = MagicMock()
        cfg.pwa.RP_ID = "router.example"
        cfg.network.GADNET_PORT = 9443
        with patch.object(webauthn_routes, "get_config", return_value=cfg):
            url = webauthn_routes._build_admin_url("/admin/")

        assert url == "https://admin.router.example:9443/admin/"

    def test_cookies_set_on_gadnet_domain(self):
        from unittest.mock import MagicMock, patch

        from fastapi.responses import JSONResponse

        from api.registration.certificate._helpers import token_utils

        for domain in ("gadnet.lan", None):
            cfg = MagicMock()
            cfg.security.COOKIE_DOMAIN = domain
            response = JSONResponse(content={})
            with patch.object(token_utils, "get_config", return_value=cfg):
                token_utils.set_auth_cookie(response, "tok")
            header = response.headers["set-cookie"]
            assert header.startswith("gadnet_access_token=tok")
            if domain:
                assert f"Domain={domain}" in header
            else:
                assert "Domain=" not in header
