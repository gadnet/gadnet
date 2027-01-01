from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.zones.services.dhcp_service import (
    DHCPService,
    disassociate_station,
)

MAC = "2e:90:8b:00:53:cc"
EXEC = "api.infrastructure.system.command_executor.CommandExecutor.execute_validated_command"


@pytest.mark.asyncio
async def test_disassociate_station_names_the_ap_interface_and_needs_ok():
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout="OK\n"))
    with (
        patch(EXEC, new=exec_mock),
        patch(
            "api.network.zones.services.dhcp_service._get_system_value",
            side_effect=lambda k, d=None: "wlan1" if k == "WLAN_INTERFACE" else d,
        ),
    ):
        assert await disassociate_station(MAC) is True
    cmd = exec_mock.await_args.kwargs["cmd"]
    assert cmd[:3] == ["hostapd_cli", "-i", "wlan1"]
    assert cmd[3] == "disassociate"
    assert cmd[4].lower() == MAC


@pytest.mark.asyncio
async def test_disassociate_station_fail_reply_with_rc0_is_not_success():
    exec_mock = AsyncMock(return_value=SimpleNamespace(return_code=0, stdout="FAIL\n"))
    with patch(EXEC, new=exec_mock):
        assert await disassociate_station(MAC) is False


@pytest.mark.asyncio
async def test_disassociate_station_no_socket_is_not_success():
    exec_mock = AsyncMock(
        return_value=SimpleNamespace(
            return_code=255, stdout="Failed to connect to hostapd - wpa_ctrl_open"
        )
    )
    with patch(EXEC, new=exec_mock):
        assert await disassociate_station(MAC) is False


@pytest.mark.asyncio
async def test_disassociate_station_rejects_bad_mac_without_running_anything():
    exec_mock = AsyncMock()
    with patch(EXEC, new=exec_mock):
        assert await disassociate_station("not-a-mac") is False
    exec_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_nudge_reports_wifi_only_when_hostapd_acknowledged():
    svc = DHCPService()
    cfg = SimpleNamespace(
        network=SimpleNamespace(ROUTER_IP="192.168.1.1", ROUTER_INTERFACE="br-lan")
    )

    async def wifi_ok(cmd, **kw):
        return SimpleNamespace(return_code=0, stdout="OK\n")

    async def wifi_fail(cmd, **kw):
        if cmd[0] == "hostapd_cli":
            return SimpleNamespace(return_code=0, stdout="FAIL\n")
        return SimpleNamespace(return_code=0, stdout="")

    with (
        patch(EXEC, new=AsyncMock(side_effect=wifi_ok)) as ex,
        patch("api.core.config.get_config", return_value=cfg),
    ):
        assert await svc.nudge_client_redhcp(MAC, "192.168.1.166") == "wifi"
        assert not any(c.kwargs["cmd"][0] == "arping" for c in ex.await_args_list)

    with (
        patch(EXEC, new=AsyncMock(side_effect=wifi_fail)) as ex,
        patch("api.core.config.get_config", return_value=cfg),
    ):
        assert await svc.nudge_client_redhcp(MAC, "192.168.1.166") == "arp"
        assert any(c.kwargs["cmd"][0] == "arping" for c in ex.await_args_list)


def test_hostapd_cli_resolves_to_the_path_the_image_ships():
    from pathlib import Path

    from api.infrastructure.system.command_executor import CommandExecutor
    from api.infrastructure.system.privileged import (
        WRAPPED_COMMANDS,
        priv_command_argv,
    )

    assert CommandExecutor.COMMAND_PATHS["hostapd_cli"] == "/usr/bin/hostapd_cli"
    assert "hostapd_cli" in WRAPPED_COMMANDS
    assert priv_command_argv("/usr/bin/hostapd_cli", "all_sta")[2:] == [
        "hostapd_cli",
        "all_sta",
    ]

    doas = (
        Path(__file__).resolve().parents[3] / "scripts/deployment/doas.conf"
    ).read_text(encoding="utf-8")
    permits = [
        line
        for line in doas.splitlines()
        if line.startswith("permit") and line.rstrip().endswith("hostapd_cli")
    ]
    assert permits == [], permits
