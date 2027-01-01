from __future__ import annotations

import asyncio
import importlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

hlm = importlib.import_module("api.network.wireless.hostapd_log_monitor")
MOD = "api.network.wireless.hostapd_log_monitor"
MAC = "aa:bb:cc:dd:ee:ff"


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, *a: (
            str(tmp_path / "logs") if key == "GADNET_RAM_LOG_DIR" else default
        ),
    )
    return hlm.HostapdLogMonitor()


@pytest.fixture
def security():
    sec = MagicMock()
    sec.record_auth_attempt = AsyncMock()
    sec.record_client_cannot_authenticate = AsyncMock()
    sec._hash_pii = lambda value: f"h-{value.lower()}"
    with patch(f"{MOD}._get_wifi_security_monitor", return_value=sec):
        yield sec


class FakeStdout:
    def __init__(self, items):
        self.items = list(items)

    async def readline(self):
        item = self.items.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


class FakeProcess:
    def __init__(self, lines=(), wait_exc=None):
        self.stdout = FakeStdout(lines)
        self.terminated = False
        self.killed = False
        self._wait_exc = wait_exc
        self._transport = MagicMock()

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    async def wait(self):
        if self._wait_exc is not None:
            raise self._wait_exc
        return 0


async def test_start_creates_log_dir_and_is_idempotent(monitor):
    with patch.object(monitor, "_monitor_loop", AsyncMock()):
        await monitor.start_monitoring()
        first = monitor._monitor_task
        await monitor.start_monitoring()
        assert monitor._monitor_task is first
        assert monitor.log_dir.is_dir()
        await monitor.stop_monitoring()
    assert monitor.monitoring is False
    assert monitor._monitor_task is None


async def test_start_survives_mkdir_failure(monitor):
    with (
        patch.object(monitor, "_monitor_loop", AsyncMock()),
        patch.object(type(monitor.log_dir), "mkdir", side_effect=PermissionError()),
    ):
        await monitor.start_monitoring()
        assert monitor.monitoring is True
        await monitor.stop_monitoring()


@pytest.mark.parametrize(
    "wait_exc, killed",
    [(None, False), (TimeoutError(), True), (ProcessLookupError(), False)],
)
async def test_stop_terminates_follower(monitor, wait_exc, killed):
    proc = FakeProcess(wait_exc=wait_exc)
    monitor._process = proc
    monitor.monitoring = True
    await monitor.stop_monitoring()
    assert proc.terminated is True
    assert proc.killed is killed
    assert monitor._process is None


async def test_stop_closes_pipe_when_signal_not_permitted(monitor):
    proc = FakeProcess(wait_exc=PermissionError())
    monitor._process = proc
    await monitor.stop_monitoring()
    proc._transport.close.assert_called_once()
    assert monitor._process is None


async def test_stop_tolerates_unexpected_error_and_close_pipes_errors(monitor):
    proc = FakeProcess(wait_exc=RuntimeError("odd"))
    monitor._process = proc
    await monitor.stop_monitoring()
    assert monitor._process is None
    broken = FakeProcess()
    broken._transport.close.side_effect = PermissionError()
    hlm.HostapdLogMonitor._close_pipes(broken)
    broken._transport.close.assert_called_once()


async def test_loop_without_log_source_disables(monitor, tmp_path):
    monitor.monitoring = True
    with (
        patch(f"{MOD}.shutil.which", return_value=None),
        patch(f"{MOD}._kernel_log_path", return_value=str(tmp_path / "none")),
    ):
        await monitor._monitor_loop()
    assert monitor.monitoring is False


async def test_loop_reads_journal_lines_and_retries(monitor, security):
    monitor.monitoring = True
    line = f"wlan0: STA {MAC} WPA: pairwise key handshake completed\n".encode()
    procs = [
        FakeProcess([TimeoutError(), ValueError("bad read"), line, b""]),
    ]
    spawned = []

    async def fake_exec(*cmd, **_kw):
        spawned.append(cmd)
        if not procs:
            raise OSError("spawn failed")
        return procs.pop(0)

    sleeps = []

    async def fake_sleep(delay):
        sleeps.append(delay)
        if len(sleeps) == 2:
            monitor.monitoring = False

    with (
        patch(f"{MOD}.shutil.which", return_value="/usr/bin/journalctl"),
        patch(f"{MOD}.asyncio.create_subprocess_exec", fake_exec),
        patch(f"{MOD}.asyncio.sleep", fake_sleep),
        patch(f"{MOD}.asyncio.wait_for", lambda coro, timeout: coro),
    ):
        await monitor._monitor_loop()
    assert spawned[0][0] == "journalctl"
    assert sleeps == [5, 10]
    security.record_auth_attempt.assert_awaited_once_with(
        mac_address=MAC.upper(),
        success=True,
        reason="WPA handshake completed",
        ip_address=None,
    )


async def test_loop_uses_syslog_and_stops_on_missing_binary(monitor, tmp_path):
    syslog = tmp_path / "messages"
    syslog.write_text("")
    monitor.monitoring = True
    exec_mock = AsyncMock(side_effect=FileNotFoundError())
    with (
        patch(f"{MOD}.shutil.which", return_value=None),
        patch(f"{MOD}._kernel_log_path", return_value=str(syslog)),
        patch(f"{MOD}.asyncio.create_subprocess_exec", exec_mock),
    ):
        await monitor._monitor_loop()
    assert monitor.monitoring is False
    assert str(syslog) in exec_mock.await_args.args


def test_kernel_log_path_reads_config(monkeypatch):
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: "/tmp/klog" if key == "KERNEL_LOG_PATH" else default,
    )
    assert hlm._kernel_log_path() == "/tmp/klog"


def test_lazy_security_monitor_accessor():
    sec_mod = importlib.import_module("api.network.wireless.wifi_security_monitor")
    assert hlm._get_wifi_security_monitor() is sec_mod.wifi_security_monitor


async def test_process_line_filters_and_routes(monitor):
    handle = AsyncMock()
    with patch.object(monitor, "_handle_event", handle):
        await monitor._process_log_line("")
        await monitor._process_log_line("unrelated kernel line")
        await monitor._process_log_line("hostapd: nothing parsable here")
        await monitor._process_log_line(
            f"wlan0: STA {MAC} RADIUS: authentication failed - EAP timeout"
        )
    handle.assert_awaited_once()
    args = handle.await_args.args
    assert args[:4] == (
        "radius_failed",
        "wlan0",
        MAC.upper(),
        "authentication failed - EAP timeout",
    )


async def test_failure_event_reported_and_logged(monitor, security):
    monitor.log_dir.mkdir(parents=True)
    await monitor._process_log_line(f"wlan1: STA {MAC} SAE: authentication failed")
    security.record_auth_attempt.assert_awaited_once_with(
        mac_address=MAC.upper(), success=False, reason="sae_failed", ip_address=None
    )
    line = monitor.wifi_log_file.read_text().strip()
    assert line.split(" | ")[1:] == [
        f"h-{MAC}",
        "sae_failed",
        "FAIL",
        "-",
        "wlan1",
    ]


async def test_reporting_errors_are_swallowed(monitor, security):
    security.record_auth_attempt.side_effect = RuntimeError("down")
    await monitor._handle_event("auth_failed", "wlan0", MAC, "x|y", "raw")
    await monitor._handle_event("handshake_complete", "wlan0", MAC, None, "raw")
    assert security.record_auth_attempt.await_count == 2


async def test_router_initiated_disassociation_is_not_tracked(monitor, security):
    monitor.log_dir.mkdir(parents=True)
    with patch(
        "api.network.wireless.router_disassoc.is_router_disassociation",
        AsyncMock(return_value=True),
    ):
        await monitor._handle_event("disassociated", "wlan0", MAC, None, "raw")
    security.record_auth_attempt.assert_not_awaited()
    assert "router_initiated" in monitor.wifi_log_file.read_text()


async def test_associate_loop_raises_cannot_auth_once_threshold_hit(monitor, security):
    for _ in range(monitor.CANNOT_AUTH_ASSOC_THRESHOLD - 1):
        assert (
            await monitor._track_assoc_without_handshake("associated", MAC, "wlan0")
            is False
        )
    assert (
        await monitor._track_assoc_without_handshake("associated", MAC, "wlan0") is True
    )
    security.record_client_cannot_authenticate.assert_awaited_once_with(
        mac_address=MAC, assoc_count=5, interface="wlan0"
    )
    assert (
        await monitor._track_assoc_without_handshake("disassociated", MAC, "wlan0")
        is True
    )
    assert (
        await monitor._track_assoc_without_handshake("handshake_complete", MAC, "w")
        is False
    )
    assert MAC not in monitor._cannot_auth_macs


async def test_cannot_auth_report_error_still_flags(monitor, security):
    security.record_client_cannot_authenticate.side_effect = RuntimeError("x")
    monitor.CANNOT_AUTH_ASSOC_THRESHOLD = 1
    assert (
        await monitor._track_assoc_without_handshake("associated", MAC, "wlan0") is True
    )
    assert MAC in monitor._cannot_auth_macs


async def test_write_log_file_error_is_swallowed(monitor):
    with patch(
        f"{MOD}._get_wifi_security_monitor", side_effect=RuntimeError("no monitor")
    ):
        await monitor._write_to_log_file(
            timestamp=MagicMock(),
            mac_address=MAC,
            event_type="associated",
            success=True,
            reason=None,
            interface="wlan0",
        )
    assert not monitor.wifi_log_file.exists()


async def test_stop_cancels_running_task(monitor):
    async def forever():
        await asyncio.sleep(3600)

    monitor._monitor_task = asyncio.create_task(forever())
    await asyncio.sleep(0)
    await monitor.stop_monitoring()
    assert monitor._monitor_task is None
