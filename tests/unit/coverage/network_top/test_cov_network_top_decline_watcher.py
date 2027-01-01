from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.infrastructure import dhcp_decline_watcher as dw


class _FakeStdout:
    def __init__(self, lines):
        self._lines = list(lines)

    async def readline(self):
        return self._lines.pop(0) if self._lines else b""


class _FakeProc:
    def __init__(self, lines, stdout=True, terminate_error=None, wait_error=None):
        self.stdout = _FakeStdout(lines) if stdout else None
        self.terminated = False
        self._terminate_error = terminate_error
        self._wait_error = wait_error

    def terminate(self):
        self.terminated = True
        if self._terminate_error:
            raise self._terminate_error

    async def wait(self):
        if self._wait_error:
            raise self._wait_error
        return 0


def _watcher(tmp_path, reconciler=None):
    log = tmp_path / "dnsmasq.log"
    log.write_text("")
    rec = reconciler or MagicMock(invalidate_on_decline=AsyncMock(return_value=True))
    return dw.DHCPDeclineWatcher(log_path=str(log), reconciler=rec), rec


def test_default_log_path_from_system_conf():
    with patch.object(dw, "_get_system_value", return_value="/tmp/custom.log"):
        w = dw.DHCPDeclineWatcher(reconciler=MagicMock())
    assert w._log_path == "/tmp/custom.log"
    with patch.object(dw, "_get_system_value", return_value=""):
        w = dw.DHCPDeclineWatcher(reconciler=MagicMock())
    assert w._log_path == dw.DHCPDeclineWatcher.DEFAULT_LOG_PATH


async def test_watch_once_missing_file_returns(tmp_path):
    w = dw.DHCPDeclineWatcher(
        log_path=str(tmp_path / "absent.log"), reconciler=MagicMock()
    )
    with patch.object(dw.asyncio, "create_subprocess_exec", AsyncMock()) as spawn:
        await w._watch_once()
    spawn.assert_not_called()


async def test_watch_once_invalidates_declines(tmp_path):
    rec = MagicMock(
        invalidate_on_decline=AsyncMock(side_effect=[True, False, RuntimeError("x")])
    )
    w, _ = _watcher(tmp_path, rec)
    lines = [
        b"dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.1.5 aa:bb:cc:dd:ee:ff\n",
        b"dnsmasq-dhcp[1]: DHCPDECLINE(br-lan) garbage\n",
        b"dnsmasq-dhcp[1]: DHCPDECLINE(br-lan) 192.168.1.50 AA:BB:CC:DD:EE:01 in use\n",
        b"dnsmasq-dhcp[1]: DHCPDECLINE(br-iot) 10.0.0.9 aa:bb:cc:dd:ee:02\n",
        b"dnsmasq-dhcp[1]: DHCPDECLINE(br-iot) 10.0.0.10 aa:bb:cc:dd:ee:03\n",
    ]
    proc = _FakeProc(lines, terminate_error=ProcessLookupError(), wait_error=OSError())
    announce = AsyncMock()
    with (
        patch.object(
            dw.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
        ) as spawn,
        patch.object(w, "_announce", announce),
    ):
        await w._watch_once()
    assert spawn.call_args.args[:5] == ("tail", "-n", "0", "-F", w._log_path)
    assert [c.args for c in announce.await_args_list] == [
        ("192.168.1.50", "aa:bb:cc:dd:ee:01", "br-lan"),
        ("10.0.0.9", "aa:bb:cc:dd:ee:02", "br-iot"),
        ("10.0.0.10", "aa:bb:cc:dd:ee:03", "br-iot"),
    ]
    calls = [c.kwargs for c in rec.invalidate_on_decline.await_args_list]
    assert calls == [
        {"mac": "aa:bb:cc:dd:ee:01", "declined_ip": "192.168.1.50"},
        {"mac": "aa:bb:cc:dd:ee:02", "declined_ip": "10.0.0.9"},
        {"mac": "aa:bb:cc:dd:ee:03", "declined_ip": "10.0.0.10"},
    ]
    assert proc.terminated is True


async def test_watch_once_without_stdout(tmp_path):
    w, rec = _watcher(tmp_path)
    proc = _FakeProc([], stdout=False, terminate_error=ProcessLookupError())
    with patch.object(
        dw.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
    ):
        await w._watch_once()
    assert proc.terminated is True
    rec.invalidate_on_decline.assert_not_called()


async def test_start_loops_until_cancelled(tmp_path):
    w, _ = _watcher(tmp_path)
    watch = AsyncMock(side_effect=[RuntimeError("loop"), asyncio.CancelledError()])
    sleep = AsyncMock()
    with (
        patch.object(w, "_watch_once", watch),
        patch.object(dw.asyncio, "sleep", sleep),
        pytest.raises(asyncio.CancelledError),
    ):
        await w.start()
    assert watch.await_count == 2
    sleep.assert_awaited_once_with(dw.DHCPDeclineWatcher._RETRY_DELAY_SECONDS)


async def test_announce_pushes_catalogue_alert_and_audits(tmp_path):
    from api.infrastructure.notifications.alert_catalog import ALERTS_BY_ID

    assert "dhcp_address_conflict" in ALERTS_BY_ID
    w, _ = _watcher(tmp_path)
    notify = AsyncMock(return_value=1)
    audit = MagicMock(log_security_event=AsyncMock())
    with (
        patch("api.infrastructure.notifications.dispatch.notify_admin_alert", notify),
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
    ):
        await w._announce("10.0.0.9", "aa:bb:cc:dd:ee:02", "br-iot")
    assert notify.await_args.args == ("dhcp_address_conflict",)
    assert notify.await_args.kwargs["event_key"] == "10.0.0.9"
    kwargs = audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "dhcp_decline"
    assert kwargs["details"] == {"mac": "aa:bb:cc:dd:ee:02", "interface": "br-iot"}


async def test_announce_never_raises(tmp_path):
    w, _ = _watcher(tmp_path)
    audit = MagicMock(log_security_event=AsyncMock(side_effect=RuntimeError("x")))
    with (
        patch(
            "api.infrastructure.notifications.dispatch.notify_admin_alert",
            AsyncMock(side_effect=RuntimeError("y")),
        ),
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
    ):
        await w._announce("10.0.0.9", "aa:bb:cc:dd:ee:02", "br-iot")


async def test_repeated_decline_is_announced_once_and_after_invalidation(tmp_path):
    order: list[str] = []

    async def invalidate(**kw):
        order.append("invalidate")
        return False

    async def announce(*args):
        order.append("announce")

    rec = MagicMock(invalidate_on_decline=AsyncMock(side_effect=invalidate))
    w, _ = _watcher(tmp_path, rec)
    line = b"dnsmasq-dhcp[1]: DHCPDECLINE(br-lan) 192.168.1.50 aa:bb:cc:dd:ee:01\n"
    other = b"dnsmasq-dhcp[1]: DHCPDECLINE(br-lan) 192.168.1.51 aa:bb:cc:dd:ee:01\n"
    proc = _FakeProc([line, line, line, other])
    with (
        patch.object(
            dw.asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)
        ),
        patch.object(w, "_announce", AsyncMock(side_effect=announce)) as ann,
    ):
        await w._watch_once()
    assert rec.invalidate_on_decline.await_count == 4
    assert [c.args[0] for c in ann.await_args_list] == ["192.168.1.50", "192.168.1.51"]
    assert order[:2] == ["invalidate", "announce"]


def test_announce_interval_from_system_conf_and_zero_disables(tmp_path):
    with patch.object(dw, "_get_system_value", side_effect=lambda k, d=None: "0"):
        w = dw.DHCPDeclineWatcher(log_path="x", reconciler=MagicMock())
    assert all(w._should_announce("10.0.0.9", "aa") for _ in range(3))
    with patch.object(dw, "_get_system_value", side_effect=lambda k, d=None: "60"):
        w = dw.DHCPDeclineWatcher(log_path="x", reconciler=MagicMock())
    assert w._announce_interval == 60
    assert [w._should_announce("10.0.0.9", "aa") for _ in range(2)] == [True, False]
