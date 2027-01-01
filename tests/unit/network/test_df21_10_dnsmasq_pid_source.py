from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.wireless.setup_ap import SetupAPManager

MOD = "api.network.wireless.setup_ap"


def _manager() -> SetupAPManager:
    return SetupAPManager.__new__(SetupAPManager)


@pytest.mark.asyncio
async def test_live_main_pidfile_needs_no_process_search(tmp_path):
    pidfile = tmp_path / "dnsmasq.pid"
    pidfile.write_text("27257\n", encoding="utf-8")
    mgr = _manager()
    pgrep = AsyncMock(return_value=(0, b"26125\n", b""))
    with (
        patch.object(mgr, "_DNSMASQ_PIDFILE_CANDIDATES", (str(pidfile),)),
        patch.object(
            SetupAPManager,
            "_read_process_args",
            new=AsyncMock(return_value=[b"dnsmasq"]),
        ),
        patch(f"{MOD}.run_command_with_timeout", new=pgrep),
    ):
        assert await mgr._main_dnsmasq_pid() == 27257
    pgrep.assert_not_awaited()


@pytest.mark.asyncio
async def test_stale_pidfile_does_not_select_dhcp_helper(tmp_path):
    pidfile = tmp_path / "dnsmasq.pid"
    pidfile.write_text("4242\n", encoding="utf-8")
    mgr = _manager()
    run = AsyncMock(return_value=(0, b"27257\n", b""))
    with (
        patch.object(mgr, "_DNSMASQ_PIDFILE_CANDIDATES", (str(pidfile),)),
        patch.object(mgr, "_read_process_args", AsyncMock(return_value=[])),
        patch(f"{MOD}.run_command_with_timeout", run),
    ):
        assert await mgr._main_dnsmasq_pid() is None
    run.assert_not_awaited()


@pytest.mark.asyncio
async def test_unreadable_pidfile_is_read_through_doas(tmp_path):
    missing = tmp_path / "absent.pid"
    mgr = _manager()

    async def fake_run(cmd, timeout=0, **kw):
        if cmd[:2] == ["doas", "/bin/cat"] and cmd[2] == str(missing):
            return (0, b"31337\n", b"")
        return (1, b"", b"")

    with (
        patch.object(mgr, "_DNSMASQ_PIDFILE_CANDIDATES", (str(missing),)),
        patch.object(
            SetupAPManager,
            "_read_process_args",
            new=AsyncMock(return_value=[b"dnsmasq"]),
        ),
        patch(f"{MOD}.run_command_with_timeout", new=fake_run),
    ):
        assert await mgr._main_dnsmasq_pid() == 31337


def test_candidate_paths_match_the_doas_permits():
    from pathlib import Path

    doas = (
        Path(__file__).resolve().parents[3] / "scripts/deployment/doas.conf"
    ).read_text(encoding="utf-8")
    for path in SetupAPManager._DNSMASQ_PIDFILE_CANDIDATES:
        assert f"cmd /bin/cat args {path}" in doas, path
