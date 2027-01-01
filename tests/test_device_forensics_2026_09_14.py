from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.asyncio
async def test_reconcile_restarts_hostapd_when_no_ap_is_running(tmp_path) -> None:
    from api.network.wireless.wifi_state_manager import WiFiState
    from api.startup import startup_helpers

    manager = MagicMock()
    manager._detect_current_state = AsyncMock()
    manager.get_state = AsyncMock(return_value=WiFiState.IDLE)

    wifi_config_manager = MagicMock()
    wifi_config_manager.restart_hostapd_safe = AsyncMock(return_value=True)
    wifi_config_manager.hostapd_rc_status = AsyncMock(return_value="crashed")

    hostapd_conf = tmp_path / "hostapd.conf"
    hostapd_conf.write_text("interface=wlan0\n", encoding="utf-8")

    with (
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=manager),
        ),
        patch(
            "api.network.wireless.wifi_config.wifi_config_manager",
            wifi_config_manager,
        ),
        patch(
            "api.core.config._get_system_value",
            return_value=str(hostapd_conf),
        ),
    ):
        repaired = await startup_helpers.reconcile_production_ap()

    assert repaired is True
    wifi_config_manager.restart_hostapd_safe.assert_awaited_once_with(
        restore_backup_on_failure=False
    )


@pytest.mark.asyncio
async def test_reconcile_reports_a_missing_hostapd_conf_instead_of_starting(
    tmp_path,
) -> None:
    from api.network.wireless.wifi_state_manager import WiFiState
    from api.startup import startup_helpers

    manager = MagicMock()
    manager._detect_current_state = AsyncMock()
    manager.get_state = AsyncMock(return_value=WiFiState.IDLE)

    wifi_config_manager = MagicMock()
    wifi_config_manager.restart_hostapd_safe = AsyncMock(return_value=True)

    with (
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=manager),
        ),
        patch(
            "api.network.wireless.wifi_config.wifi_config_manager",
            wifi_config_manager,
        ),
        patch(
            "api.core.config._get_system_value",
            return_value=str(tmp_path / "absent.conf"),
        ),
    ):
        repaired = await startup_helpers.reconcile_production_ap()

    assert repaired is False
    wifi_config_manager.restart_hostapd_safe.assert_not_awaited()


@pytest.mark.asyncio
async def test_reconcile_leaves_a_running_production_ap_alone() -> None:
    from api.network.wireless.wifi_state_manager import WiFiState
    from api.startup import startup_helpers

    manager = MagicMock()
    manager._detect_current_state = AsyncMock()
    manager.get_state = AsyncMock(return_value=WiFiState.PRODUCTION_AP_RUNNING)

    wifi_config_manager = MagicMock()
    wifi_config_manager.restart_hostapd_safe = AsyncMock(return_value=True)

    with (
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=manager),
        ),
        patch(
            "api.network.wireless.wifi_config.wifi_config_manager",
            wifi_config_manager,
        ),
    ):
        repaired = await startup_helpers.reconcile_production_ap()

    assert repaired is False
    wifi_config_manager.restart_hostapd_safe.assert_not_awaited()


@pytest.mark.asyncio
async def test_reconcile_does_not_steal_wlan0_from_the_setup_ap() -> None:
    from api.network.wireless.wifi_state_manager import WiFiState
    from api.startup import startup_helpers

    manager = MagicMock()
    manager._detect_current_state = AsyncMock()
    manager.get_state = AsyncMock(return_value=WiFiState.SETUP_AP_RUNNING)

    wifi_config_manager = MagicMock()
    wifi_config_manager.restart_hostapd_safe = AsyncMock(return_value=True)

    with (
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=manager),
        ),
        patch(
            "api.network.wireless.wifi_config.wifi_config_manager",
            wifi_config_manager,
        ),
    ):
        repaired = await startup_helpers.reconcile_production_ap()

    assert repaired is False
    wifi_config_manager.restart_hostapd_safe.assert_not_awaited()


@pytest.mark.asyncio
async def test_ordering_override_declares_rc_after_gadnet() -> None:
    from api.network.wireless.wifi_config import WiFiConfigManager

    write = AsyncMock()
    with patch("api.infrastructure.system.privileged.priv_write_async", write):
        await WiFiConfigManager._write_hostapd_ordering_override(MagicMock())

    write.assert_awaited_once()
    path, content = write.await_args.args[0], write.await_args.args[1]
    assert str(path).endswith("conf.d/hostapd")
    assert 'rc_after="gadnet"' in content


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def test_net_recovery_chain_includes_hostapd() -> None:
    src = _read("router/system/init.d/gadnet-net-recovery")
    chain = next(l for l in src.splitlines() if l.startswith("NET_RECOVERY_CHAIN="))
    assert "hostapd" in chain


def test_net_recovery_does_not_trust_the_started_marker_alone() -> None:
    src = _read("router/system/init.d/gadnet-net-recovery")
    assert "_nr_svc_running" in src
    assert '[ -e "/run/openrc/started/$_svc" ] && continue' not in src
    assert 'grep -q "status: started"' not in src


def test_unprivileged_port_start_is_not_gated_on_setup_completion() -> None:
    src = _read("router/system/init.d/iptables-base")
    assert "sysctl -w net.ipv4.ip_unprivileged_port_start=80" in src
    assert "[SKIP] Setup complete — captive portal not needed" not in src


def test_lbu_excludes_churning_csrf_tokens() -> None:
    assert "csrf_token_*" in _read("image/build-lib/image-finalize.sh")
    assert "csrf_token_*" in _read(
        "router/system/first-boot/lib/stages/stage2-finalize.sh"
    )


def test_health_check_calls_a_finished_device_post_boot() -> None:
    src = _read("router/scripts/validation/post-reboot-health-check.sh")
    body = src.split("detect_stage_context() {", 1)[1].split("\n}", 1)[0]
    code = "\n".join(
        line for line in body.splitlines() if not line.lstrip().startswith("#")
    )
    assert code.index(".first-boot-completed") < code.index(".stage1-completed")


def test_health_check_verifies_hostapd_when_wifi_is_configured() -> None:
    src = _read("router/scripts/validation/post-reboot-health-check.sh")
    assert 'critical_services="$critical_services hostapd"' in src
    assert (
        "if [ -f /etc/hostapd/hostapd.conf ] && [ -f /etc/gadnet/.setup-complete ]; then"
        in src
    )


def test_swclock_reference_is_refreshed_from_cron() -> None:
    helper = REPO_ROOT / "router/scripts/maintenance/gadnet-swclock-refresh.sh"
    assert helper.is_file()
    body = helper.read_text(encoding="utf-8")
    assert '[ "$now" -gt "$stored" ] || exit 0' in body

    finalization = _read("router/system/first-boot/lib/lbu/finalization.sh")
    assert "gadnet-swclock-refresh.sh" in finalization
    assert "SWCLOCK_REFRESH_INTERVAL_MINUTES" in finalization
    assert "SWCLOCK_REFRESH_INTERVAL_MINUTES" in _read("config/system.conf")
