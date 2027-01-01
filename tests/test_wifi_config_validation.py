#!/usr/bin/env python3

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.wireless.wifi_config import (
    WiFiConfig,
    WiFiConfigManager,
    WiFiSecurityMode,
)

pytestmark = pytest.mark.asyncio


@pytest.fixture
def manager() -> WiFiConfigManager:
    return WiFiConfigManager()


def _config(
    *, security_mode: WiFiSecurityMode = WiFiSecurityMode.WPA2, channel: int = 6
) -> WiFiConfig:
    return WiFiConfig(
        ssid="TestNetwork",
        password="TestPass123!",
        interface="wlan0",
        channel=channel,
        security_mode=security_mode,
    )


@pytest.mark.parametrize(
    "password",
    [
        "P@ss(2026)&x",
        "a;b|c$d`e{f}[g]<h>",
        'quote"and' "'" "apos",
        "Str0ng-Pass_2026!",
        "a" * 63,
        "12345678",
    ],
)
async def test_password_accepts_printable_ascii(manager, password):
    ok, err = manager.validate_password(password)
    assert ok is True, f"should accept WPA2-valid password {password!r}: {err}"


@pytest.mark.parametrize(
    "password",
    [
        "Password\n",
        "Pass\rword",
        "Password\x00",
        "Pass\x1bword",
        "Pass\x7fword",
        "short",
        "a" * 64,
        "",
    ],
)
async def test_password_rejects_unsafe_or_out_of_range(manager, password):
    ok, _ = manager.validate_password(password)
    assert ok is False, f"should reject {password!r}"


@pytest.mark.parametrize(
    "ssid",
    [
        "Bob's Net",
        "Home & Office",
        "Guest--2",
        "Café5G".encode("ascii", "ignore").decode() or "Cafe5G",
        "MyWiFi (5GHz)",
        "A",
        "A" * 32,
    ],
)
async def test_ssid_accepts_printable_ascii(manager, ssid):
    ok, err = manager.validate_ssid(ssid)
    assert ok is True, f"should accept SSID {ssid!r}: {err}"


@pytest.mark.parametrize(
    "ssid",
    [
        "GadNet\nssid=EVIL",
        "GadNet\r",
        "GadNet\x00",
        "GadNet\x1b[31m",
        "",
        "A" * 33,
    ],
)
async def test_ssid_rejects_unsafe_or_out_of_range(manager, ssid):
    ok, _ = manager.validate_ssid(ssid)
    assert ok is False, f"should reject SSID {ssid!r}"


async def test_generate_wpa2_only(manager):
    content = manager._generate_hostapd_config(
        _config(security_mode=WiFiSecurityMode.WPA2)
    )
    assert "wpa_key_mgmt=WPA-PSK\n" in content
    assert "ieee80211w=0" in content


def _sae_flag(enabled: bool):
    fake_cfg = SimpleNamespace(
        security=SimpleNamespace(WIFI_WPA3_SAE_AP_ENABLED=enabled),
        network=SimpleNamespace(AP_ISOLATION=True, WIFI_DFS_AP_ENABLED=False),
    )
    return patch("api.network.wireless.wifi_config.get_config", return_value=fake_cfg)


async def test_generate_wpa3_downgrades_when_sae_disabled(manager):
    with _sae_flag(False):
        content = manager._generate_hostapd_config(
            _config(security_mode=WiFiSecurityMode.WPA3)
        )
    assert "SAE" not in content
    assert "wpa_key_mgmt=WPA-PSK\n" in content
    assert "ieee80211w=1" in content


async def test_generate_wpa3_pure_sae_when_flag_enabled(manager):
    with _sae_flag(True):
        content = manager._generate_hostapd_config(
            _config(security_mode=WiFiSecurityMode.WPA3)
        )
    assert "wpa_key_mgmt=SAE\n" in content
    assert "ieee80211w=2" in content
    assert "sae_pwe=2" in content


async def test_generate_wpa2_wpa3_transition_disabled_is_wpa2(manager):
    with _sae_flag(False):
        content = manager._generate_hostapd_config(
            _config(security_mode=WiFiSecurityMode.WPA2_WPA3)
        )
    assert "SAE" not in content
    assert "wpa_key_mgmt=WPA-PSK\n" in content
    assert "sae_pwe" not in content
    assert "ieee80211w=1" in content
    assert "wpa=2" in content


async def test_generate_wpa2_wpa3_transition_enabled_offers_sae(manager):
    with _sae_flag(True):
        content = manager._generate_hostapd_config(
            _config(security_mode=WiFiSecurityMode.WPA2_WPA3)
        )
    assert "wpa_key_mgmt=WPA-PSK SAE" in content
    assert "ieee80211w=1" in content
    assert "sae_pwe=2" in content
    assert "wpa=2" in content


@pytest.mark.parametrize(
    "mode",
    [WiFiSecurityMode.WPA2, WiFiSecurityMode.WPA3, WiFiSecurityMode.WPA2_WPA3],
)
async def test_security_mode_round_trips(manager, mode):
    with _sae_flag(True):
        content = manager._generate_hostapd_config(_config(security_mode=mode))

    path = MagicMock()
    path.exists.return_value = True
    path.stat.return_value = MagicMock(st_mode=0o100600)
    manager.hostapd_config_path = path

    mock_db = MagicMock()
    mock_db.get = AsyncMock(return_value={})
    with (
        patch(
            "api.network.wireless.wifi_config.priv_read_async",
            new=AsyncMock(return_value=content.encode()),
        ),
        patch("api.network.wireless.wifi_config.db", new=mock_db),
    ):
        cfg = await manager.get_current_config()

    assert cfg is not None
    assert cfg.security_mode == mode


def _stub_save_pipeline(manager, *, backup_ok=True, write=(True, "")):
    manager._invalidate_status_cache = MagicMock()
    manager._check_config_rate_limits = AsyncMock(return_value=(True, ""))
    manager._validate_config_inputs = MagicMock(return_value=(True, "", 6))
    manager.get_current_config = AsyncMock(return_value=_config())
    manager._backup_config = AsyncMock(return_value=backup_ok)
    manager._write_and_test_config = AsyncMock(return_value=write)
    manager._log_config_change = AsyncMock()


async def test_save_succeeds_even_when_backup_fails(manager):
    _stub_save_pipeline(manager, backup_ok=False)
    success, _msg, cfg, failure_kind = await manager.save_config_only(
        ssid="MyNet", password="Str0ng-Pass_2026!", username="admin"
    )
    assert success is True
    assert failure_kind == ""
    assert cfg is not None
    manager._backup_config.assert_awaited_once()


async def test_save_write_failure_is_infra(manager):
    _stub_save_pipeline(manager, write=(False, "Failed to write configuration: boom"))
    success, _msg, cfg, failure_kind = await manager.save_config_only(
        ssid="MyNet", password="Str0ng-Pass_2026!", username="admin"
    )
    assert success is False
    assert failure_kind == "infra"
    assert cfg is None


async def test_save_validation_failure_is_validation(manager):
    manager._invalidate_status_cache = MagicMock()
    manager._check_config_rate_limits = AsyncMock(return_value=(True, ""))
    manager._validate_config_inputs = MagicMock(
        return_value=(False, "SSID cannot exceed 32 characters", None)
    )
    success, _msg, _cfg, failure_kind = await manager.save_config_only(
        ssid="x" * 40, password="Str0ng-Pass_2026!", username="admin"
    )
    assert success is False
    assert failure_kind == "validation"


async def test_save_rate_limit_failure_is_ratelimit(manager):
    manager._invalidate_status_cache = MagicMock()
    manager._check_config_rate_limits = AsyncMock(
        return_value=(False, "Too many changes")
    )
    success, _msg, _cfg, failure_kind = await manager.save_config_only(
        ssid="MyNet", password="Str0ng-Pass_2026!", username="admin"
    )
    assert success is False
    assert failure_kind == "ratelimit"
