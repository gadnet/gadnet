from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.wireless.wifi_config import WiFiConfigManager

PRODUCTION_CONF = (
    "interface=wlan0\nbridge=br-lan\nssid=GadNet-9D97F2\nwpa=2\n"
    "wpa_key_mgmt=WPA-PSK\nwpa_passphrase=correct horse\n"
)
PREVIOUS_CONF = (
    "interface=wlan0\nbridge=br-lan\nssid=GadNet-Old\nwpa=2\n"
    "wpa_key_mgmt=WPA-PSK\nwpa_passphrase=battery staple\n"
)
STOCK_CONF = "interface=wlan0\nssid=test\nhw_mode=g\nchannel=1\nauth_algs=3\n"


def _manager(tmp_path: Path, backup_text: str | None) -> WiFiConfigManager:
    manager = object.__new__(WiFiConfigManager)
    manager.hostapd_config_path = tmp_path / "hostapd.conf"
    manager.hostapd_config_path.write_text(PRODUCTION_CONF, encoding="utf-8")
    manager.backup_dir = tmp_path / "hostapd-backups"
    manager.backup_dir.mkdir()
    if backup_text is not None:
        (manager.backup_dir / "hostapd.conf.backup.20261005_133333").write_text(
            backup_text, encoding="utf-8"
        )
    manager.default_interface = "wlan0"
    manager.apply_runtime_radio_settings = AsyncMock()
    return manager


async def _real_copy(src: str, dst: str, **_kwargs: object) -> None:
    shutil.copyfile(src, dst)


def _privileged_copy() -> AsyncMock:
    return AsyncMock(side_effect=_real_copy)


async def _reconcile(tmp_path: Path, rc_status: str) -> tuple[bool, MagicMock]:
    from api.network.wireless.wifi_state_manager import WiFiState
    from api.startup import startup_helpers

    state_manager = MagicMock()
    state_manager._detect_current_state = AsyncMock()
    state_manager.get_state = AsyncMock(return_value=WiFiState.IDLE)

    wifi_config_manager = MagicMock()
    wifi_config_manager.hostapd_rc_status = AsyncMock(return_value=rc_status)
    wifi_config_manager.restart_hostapd_safe = AsyncMock(return_value=True)
    wifi_config_manager.adopt_openrc_hostapd_start = AsyncMock(return_value=True)

    hostapd_conf = tmp_path / "hostapd.conf"
    hostapd_conf.write_text(PRODUCTION_CONF, encoding="utf-8")

    with (
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=state_manager),
        ),
        patch(
            "api.network.wireless.wifi_config.wifi_config_manager",
            wifi_config_manager,
        ),
        patch("api.core.config._get_system_value", return_value=str(hostapd_conf)),
    ):
        result = await startup_helpers.reconcile_production_ap()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    return result, wifi_config_manager


@pytest.mark.asyncio
async def test_reconcile_adopts_a_hostapd_that_openrc_is_still_starting(
    tmp_path: Path,
) -> None:
    result, wifi_config_manager = await _reconcile(tmp_path, "starting")

    assert result is True
    wifi_config_manager.restart_hostapd_safe.assert_not_awaited()
    wifi_config_manager.adopt_openrc_hostapd_start.assert_awaited_once()


@pytest.mark.asyncio
async def test_reconcile_restarts_a_crashed_hostapd_without_a_rollback(
    tmp_path: Path,
) -> None:
    result, wifi_config_manager = await _reconcile(tmp_path, "crashed")

    assert result is True
    wifi_config_manager.adopt_openrc_hostapd_start.assert_not_awaited()
    wifi_config_manager.restart_hostapd_safe.assert_awaited_once_with(
        restore_backup_on_failure=False
    )


def _adopting_manager(tmp_path: Path, states: list[str]) -> WiFiConfigManager:
    manager = _manager(tmp_path, STOCK_CONF)
    manager.hostapd_rc_status = AsyncMock(side_effect=states)
    manager._finish_production_ap_start = AsyncMock()
    manager._announce_production_ap_started = AsyncMock()
    manager.restart_hostapd_safe = AsyncMock(return_value=True)
    return manager


@pytest.mark.asyncio
async def test_adoption_waits_for_openrc_and_finishes_the_start(
    tmp_path: Path,
) -> None:
    manager = _adopting_manager(tmp_path, ["starting", "starting", "started"])

    with patch("api.network.wireless.wifi_config.asyncio.sleep", AsyncMock()):
        adopted = await manager.adopt_openrc_hostapd_start()

    assert adopted is True
    assert manager.hostapd_rc_status.await_count == 3
    manager._finish_production_ap_start.assert_awaited_once()
    manager._announce_production_ap_started.assert_awaited_once()
    manager.apply_runtime_radio_settings.assert_awaited_once()
    manager.restart_hostapd_safe.assert_not_awaited()
    assert manager.hostapd_config_path.read_text(encoding="utf-8") == PRODUCTION_CONF


@pytest.mark.asyncio
async def test_adoption_restarts_a_start_openrc_lost_and_keeps_the_config(
    tmp_path: Path,
) -> None:
    manager = _adopting_manager(tmp_path, ["starting", "crashed"])

    with patch("api.network.wireless.wifi_config.asyncio.sleep", AsyncMock()):
        adopted = await manager.adopt_openrc_hostapd_start()

    assert adopted is True
    manager._announce_production_ap_started.assert_not_awaited()
    manager.restart_hostapd_safe.assert_awaited_once_with(
        restore_backup_on_failure=False
    )


@pytest.mark.asyncio
async def test_adoption_gives_up_on_a_service_that_never_leaves_starting(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path, STOCK_CONF)
    manager.hostapd_rc_status = AsyncMock(return_value="starting")
    manager.restart_hostapd_safe = AsyncMock(return_value=True)

    with (
        patch("api.network.wireless.wifi_config.asyncio.sleep", AsyncMock()),
        patch("api.core.config._get_system_value", return_value=0),
    ):
        adopted = await manager.adopt_openrc_hostapd_start()

    assert adopted is False
    manager.restart_hostapd_safe.assert_not_awaited()


@pytest.mark.asyncio
async def test_boot_restart_failure_leaves_the_live_config_alone(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path, PREVIOUS_CONF)
    manager._restart_hostapd = AsyncMock(
        return_value=(False, "hostapd service restarted but is not active")
    )
    copy = _privileged_copy()

    with (
        patch("api.network.wireless.wifi_config.asyncio.sleep", AsyncMock()),
        patch("api.infrastructure.system.privileged.priv_copy_async", copy),
        patch("api.network.wireless.wifi_config.priv_chmod_async", AsyncMock()),
    ):
        running = await manager.restart_hostapd_safe(restore_backup_on_failure=False)

    assert running is False
    copy.assert_not_awaited()
    assert manager._restart_hostapd.await_count == 1
    assert manager.hostapd_config_path.read_text(encoding="utf-8") == PRODUCTION_CONF


@pytest.mark.asyncio
async def test_a_failed_save_still_rolls_back_to_the_previous_network(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path, PREVIOUS_CONF)
    manager._restart_hostapd = AsyncMock(
        side_effect=[(False, "bad config"), (True, "restarted")]
    )

    with (
        patch("api.network.wireless.wifi_config.asyncio.sleep", AsyncMock()),
        patch(
            "api.infrastructure.system.privileged.priv_copy_async", _privileged_copy()
        ),
        patch("api.network.wireless.wifi_config.priv_chmod_async", AsyncMock()),
    ):
        running = await manager.restart_hostapd_safe()

    assert running is True
    assert manager.hostapd_config_path.read_text(encoding="utf-8") == PREVIOUS_CONF


@pytest.mark.asyncio
async def test_the_stock_open_network_backup_is_never_restored(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path, STOCK_CONF)
    copy = _privileged_copy()

    with (
        patch("api.infrastructure.system.privileged.priv_copy_async", copy),
        patch("api.network.wireless.wifi_config.priv_chmod_async", AsyncMock()),
    ):
        restored = await manager._restore_latest_backup()

    assert restored is False
    copy.assert_not_awaited()
    assert manager.hostapd_config_path.read_text(encoding="utf-8") == PRODUCTION_CONF


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stdout", "stderr", "expected"),
    [
        (b" * status: started\n", b"", "started"),
        (b"", b" * status: starting\n", "starting"),
        (b"", b" * status: crashed\n", "crashed"),
        (b"", b" * status: stopped\n", "stopped"),
        (b"", b"rc-service: service `hostapd' does not exist\n", ""),
    ],
)
async def test_rc_status_reads_the_state_word_from_either_stream(
    tmp_path: Path, stdout: bytes, stderr: bytes, expected: str
) -> None:
    manager = _manager(tmp_path, None)

    with patch(
        "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
        AsyncMock(return_value=(0, stdout, stderr)),
    ):
        assert await manager.hostapd_rc_status() == expected
