#!/usr/bin/env python3

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.wireless.hostapd_log_monitor import HostapdLogMonitor
from api.network.wireless.wifi_config import (
    WiFiConfig,
    WiFiConfigManager,
    WiFiSecurityMode,
)


def _config(mode: WiFiSecurityMode) -> WiFiConfig:
    return WiFiConfig(
        ssid="GadNet-Test",
        password="supersecret123",
        interface="wlan0",
        channel=6,
        security_mode=mode,
        last_modified=datetime.now(UTC),
        modified_by="tester",
    )


def _generate(mode: WiFiSecurityMode, sae_enabled: bool) -> str:
    manager = WiFiConfigManager()
    fake_cfg = SimpleNamespace(
        security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=sae_enabled),
        network=SimpleNamespace(AP_ISOLATION=True, WIFI_DFS_AP_ENABLED=False),
    )
    with patch("api.network.wireless.wifi_config.get_config", return_value=fake_cfg):
        return manager._generate_hostapd_config(_config(mode))


class TestHostapdSecurityGeneration:

    def test_wpa2_never_advertises_sae(self):
        out = _generate(WiFiSecurityMode.WPA2, sae_enabled=False)
        assert "wpa_key_mgmt=WPA-PSK\n" in out
        assert "SAE" not in out
        assert "ieee80211w=0" in out

    def test_wpa2_wpa3_flag_off_is_wpa2_pmf_no_sae(self):
        out = _generate(WiFiSecurityMode.WPA2_WPA3, sae_enabled=False)
        assert "wpa_key_mgmt=WPA-PSK\n" in out
        assert "SAE" not in out
        assert "sae_pwe" not in out
        assert "ieee80211w=1" in out

    def test_wpa3_flag_off_downgrades_to_wpa2(self):
        out = _generate(WiFiSecurityMode.WPA3, sae_enabled=False)
        assert "SAE" not in out
        assert "wpa_key_mgmt=WPA-PSK\n" in out
        assert "ieee80211w=1" in out

    def test_wpa2_wpa3_flag_on_advertises_sae(self):
        out = _generate(WiFiSecurityMode.WPA2_WPA3, sae_enabled=True)
        assert "wpa_key_mgmt=WPA-PSK SAE" in out
        assert "sae_pwe=2" in out
        assert "ieee80211w=1" in out

    def test_wpa3_flag_on_advertises_sae_required_pmf(self):
        out = _generate(WiFiSecurityMode.WPA3, sae_enabled=True)
        assert "wpa_key_mgmt=SAE" in out
        assert "sae_pwe=2" in out
        assert "ieee80211w=2" in out


class TestAssocWithoutHandshakeDetector:

    @pytest.mark.asyncio
    async def test_assoc_loop_triggers_ap_health_and_shields_bruteforce(self):
        mon = HostapdLogMonitor()
        fake_secmon = AsyncMock()
        mac = "0E:D8:46:00:53:E5"
        with (
            patch(
                "api.network.wireless.hostapd_log_monitor._get_wifi_security_monitor",
                return_value=fake_secmon,
            ),
            patch.object(mon, "_write_to_log_file", AsyncMock()),
        ):
            for _ in range(mon.CANNOT_AUTH_ASSOC_THRESHOLD):
                await mon._handle_event("associated", "wlan0", mac, None, "line")

            assert fake_secmon.record_client_cannot_authenticate.await_count >= 1
            assert mac in mon._cannot_auth_macs

            fake_secmon.record_auth_attempt.reset_mock()
            await mon._handle_event("disassociated", "wlan0", mac, None, "line")
            fake_secmon.record_auth_attempt.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_normal_disassociation_is_not_an_auth_failure(self):
        mon = HostapdLogMonitor()
        fake_secmon = AsyncMock()
        with (
            patch(
                "api.network.wireless.hostapd_log_monitor._get_wifi_security_monitor",
                return_value=fake_secmon,
            ),
            patch.object(mon, "_write_to_log_file", AsyncMock()),
        ):
            with patch(
                "api.network.wireless.router_disassoc.is_router_disassociation",
                AsyncMock(return_value=False),
            ):
                await mon._handle_event(
                    "disassociated", "wlan0", "11:22:33:44:55:66", None, "line"
                )
            fake_secmon.record_auth_attempt.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_handshake_complete_clears_loop_state(self):
        mon = HostapdLogMonitor()
        fake_secmon = AsyncMock()
        mac = "AA:BB:CC:DD:EE:FF"
        with (
            patch(
                "api.network.wireless.hostapd_log_monitor._get_wifi_security_monitor",
                return_value=fake_secmon,
            ),
            patch.object(mon, "_write_to_log_file", AsyncMock()),
        ):
            await mon._handle_event("associated", "wlan0", mac, None, "line")
            await mon._handle_event("handshake_complete", "wlan0", mac, None, "line")

            assert mac not in mon._cannot_auth_macs
            fake_secmon.record_client_cannot_authenticate.assert_not_awaited()
