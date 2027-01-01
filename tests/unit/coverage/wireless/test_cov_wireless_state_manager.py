from __future__ import annotations

import importlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

wsm = importlib.import_module("api.network.wireless.wifi_state_manager")
WiFiState = wsm.WiFiState
MOD = "api.network.wireless.wifi_state_manager"


class Runner:

    def __init__(self, rules=None, default=(0, b"", b"")):
        self.calls: list[list[str]] = []
        self.rules = rules or []
        self.default = default

    async def __call__(self, argv, timeout=None, **_kw):
        self.calls.append(list(argv))
        joined = " ".join(argv)
        for needle, answer in self.rules:
            if needle in joined:
                if isinstance(answer, BaseException):
                    raise answer
                return answer
        return self.default

    def ran(self, needle: str) -> bool:
        return any(needle in " ".join(c) for c in self.calls)


@pytest.fixture
def bus():
    b = MagicMock()
    b.emit = AsyncMock()
    return b


@pytest.fixture
def manager(monkeypatch, bus):
    monkeypatch.setattr(wsm.WiFiStateManager, "_instance", None)
    monkeypatch.setattr(wsm, "_wifi_manager", None)
    monkeypatch.setattr(wsm, "get_event_bus", lambda: bus)
    monkeypatch.setattr(wsm, "priv_command_argv", lambda *a: ["doas", *a])
    mgr = wsm.WiFiStateManager()
    return mgr


def _emitted(bus):
    return [c.args[0] for c in bus.emit.await_args_list]


def test_second_constructor_is_refused(monkeypatch, manager):
    monkeypatch.setattr(wsm.WiFiStateManager, "_instance", manager)
    with pytest.raises(RuntimeError):
        wsm.WiFiStateManager()


async def test_get_wifi_manager_creates_singleton_once(monkeypatch, bus):
    monkeypatch.setattr(wsm.WiFiStateManager, "_instance", None)
    monkeypatch.setattr(wsm, "_wifi_manager", None)
    monkeypatch.setattr(wsm, "get_event_bus", lambda: bus)
    monkeypatch.setattr(wsm.os.path, "exists", lambda p: False)
    first = await wsm.get_wifi_manager()
    second = await wsm.get_wifi_manager()
    assert first is second
    assert await first.get_state() == WiFiState.IDLE


@pytest.mark.parametrize(
    "pgrep_rc, ps_out, expected",
    [
        (0, b"hostapd /etc/hostapd/hostapd-setup.conf", WiFiState.SETUP_AP_RUNNING),
        (0, b"hostapd /etc/hostapd/hostapd.conf", WiFiState.PRODUCTION_AP_RUNNING),
        (0, b"something else", WiFiState.IDLE),
        (1, b"", WiFiState.IDLE),
    ],
)
async def test_initialize_detects_running_ap(manager, pgrep_rc, ps_out, expected):
    runner = Runner([("pgrep", (pgrep_rc, b"", b"")), ("ps aux", (0, ps_out, b""))])
    with (
        patch(f"{MOD}.run_command_with_timeout", runner),
        patch.object(manager, "_interface_exists", AsyncMock(return_value=True)),
    ):
        await manager._initialize()
    assert manager._state == expected


async def test_detect_state_error_sets_error(manager):
    runner = Runner([("pgrep", OSError("no pgrep"))])
    with patch(f"{MOD}.run_command_with_timeout", runner):
        await manager._detect_current_state()
    assert manager._state == WiFiState.ERROR


async def test_setup_request_short_circuits(manager):
    manager._state = WiFiState.SETUP_AP_RUNNING
    assert await manager.request_interface_for_setup_ap() is True
    manager._state = WiFiState.TRANSITIONING
    assert await manager.request_interface_for_setup_ap() is False


async def test_setup_request_success(manager, bus):
    with patch.object(manager, "_ensure_interface_ready", AsyncMock(return_value=True)):
        assert await manager.request_interface_for_setup_ap() is True
    assert manager._state == WiFiState.SETUP_AP_STARTING
    assert "wifi.state.setup_ap_starting" in _emitted(bus)


async def test_setup_request_failure_sets_error(manager, bus):
    with patch.object(
        manager, "_ensure_interface_ready", AsyncMock(return_value=False)
    ):
        assert await manager.request_interface_for_setup_ap() is False
    assert manager._state == WiFiState.ERROR
    assert "wifi.state.error" in _emitted(bus)


async def test_setup_request_stops_running_production_ap(manager):
    manager._state = WiFiState.PRODUCTION_AP_RUNNING
    stop = AsyncMock()
    with (
        patch.object(manager, "_ensure_interface_ready", AsyncMock(return_value=True)),
        patch.object(manager, "_stop_production_ap_internal", stop),
    ):
        await manager.request_interface_for_setup_ap()
    stop.assert_awaited_once()


async def test_production_request_short_circuits(manager):
    manager._state = WiFiState.PRODUCTION_AP_RUNNING
    assert await manager.request_interface_for_production_ap() is True
    manager._state = WiFiState.TRANSITIONING
    assert await manager.request_interface_for_production_ap() is False


async def test_production_request_refused_without_admin(manager):
    manager._state = WiFiState.SETUP_AP_RUNNING
    fake_setup = MagicMock()
    fake_setup.is_admin_configured = AsyncMock(return_value=False)
    fake_setup.stop_setup_ap = AsyncMock()
    with patch("api.network.wireless.setup_ap.setup_ap_manager", fake_setup):
        assert await manager.request_interface_for_production_ap() is False
    assert manager._state == WiFiState.SETUP_AP_RUNNING
    fake_setup.stop_setup_ap.assert_not_awaited()


async def test_production_request_stops_setup_ap(manager, bus):
    manager._state = WiFiState.SETUP_AP_RUNNING
    manager._current_ap_info = {"ssid": "x"}
    fake_setup = MagicMock()
    fake_setup.is_admin_configured = AsyncMock(return_value=True)
    fake_setup.stop_setup_ap = AsyncMock()
    with (
        patch("api.network.wireless.setup_ap.setup_ap_manager", fake_setup),
        patch.object(manager, "_ensure_interface_ready", AsyncMock(return_value=True)),
    ):
        assert await manager.request_interface_for_production_ap() is True
    fake_setup.stop_setup_ap.assert_awaited_once_with(
        reason="production_wifi_starting", skip_state_notify=True
    )
    assert manager._state == WiFiState.PRODUCTION_AP_STARTING
    assert manager._current_ap_info == {}
    assert "wifi.setup_ap.stopped" in _emitted(bus)


async def test_production_request_falls_back_to_internal_stop(manager):
    manager._state = WiFiState.SETUP_AP_RUNNING
    fake_setup = MagicMock()
    fake_setup.is_admin_configured = AsyncMock(return_value=True)
    fake_setup.stop_setup_ap = AsyncMock(side_effect=RuntimeError("boom"))
    internal = AsyncMock()
    with (
        patch("api.network.wireless.setup_ap.setup_ap_manager", fake_setup),
        patch.object(manager, "_stop_setup_ap_internal", internal),
        patch.object(manager, "_ensure_interface_ready", AsyncMock(return_value=False)),
    ):
        assert await manager.request_interface_for_production_ap() is False
    internal.assert_awaited_once()
    assert manager._state == WiFiState.ERROR


async def test_notify_started_and_stopped(manager, bus):
    await manager.notify_ap_started("setup", {"ssid": "S"})
    assert manager._state == WiFiState.SETUP_AP_RUNNING
    assert (await manager.get_status())["ap_info"] == {"ssid": "S"}
    await manager.notify_ap_started("production")
    assert manager._state == WiFiState.PRODUCTION_AP_RUNNING
    await manager.notify_ap_stopped("production")
    await manager.notify_ap_stopped("setup")
    assert manager._state == WiFiState.IDLE
    status = await manager.get_status()
    assert status["state"] == "idle"
    assert status["interface"] == manager._interface
    assert _emitted(bus) == [
        "wifi.setup_ap.started",
        "wifi.production_ap.started",
        "wifi.production_ap.stopped",
        "wifi.setup_ap.stopped",
    ]


async def test_ensure_ready_brings_down_interface_up_and_unblocks(manager, bus):
    runner = Runner(
        [
            ("rfkill list", (0, b"Soft blocked: yes", b"")),
            ("link show", (0, b"wlan0: state DOWN", b"")),
        ]
    )
    with (
        patch(f"{MOD}.run_command_with_timeout", runner),
        patch.object(manager, "_interface_exists", AsyncMock(return_value=True)),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        assert await manager._ensure_interface_ready() is True
    assert runner.ran("rfkill unblock wifi")
    assert runner.ran(f"link set {manager._interface} up")
    assert "wifi.interface.ready" in _emitted(bus)


async def test_ensure_ready_loads_driver_and_waits(manager):
    exists = AsyncMock(side_effect=[False, False, True, True])
    runner = Runner(
        [
            ("modprobe", (1, b"", b"no module")),
            ("link show", (0, b"state UP", b"")),
        ]
    )
    with (
        patch(f"{MOD}.run_command_with_timeout", runner),
        patch.object(manager, "_interface_exists", exists),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        assert await manager._ensure_interface_ready() is True
    assert runner.ran("modprobe brcmfmac")
    assert runner.ran("udevadm settle")
    assert not runner.ran("link set")


async def test_ensure_ready_gives_up_when_interface_never_appears(manager):
    runner = Runner()
    with (
        patch(f"{MOD}.run_command_with_timeout", runner),
        patch.object(manager, "_interface_exists", AsyncMock(return_value=False)),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        assert await manager._ensure_interface_ready() is False
    assert not runner.ran("rfkill")


async def test_ensure_ready_error_returns_false(manager):
    runner = Runner([("rfkill", OSError("x"))])
    with (
        patch(f"{MOD}.run_command_with_timeout", runner),
        patch.object(manager, "_interface_exists", AsyncMock(return_value=True)),
    ):
        assert await manager._ensure_interface_ready() is False


async def test_stop_setup_internal_kills_and_flushes(manager):
    runner = Runner()
    with patch(f"{MOD}.run_command_with_timeout", runner):
        await manager._stop_setup_ap_internal()
    assert runner.ran("pkill -f hostapd-setup.conf")
    assert runner.ran("pkill -f /etc/gadnet/dnsmasq-setup.conf")
    assert runner.ran(f"addr flush dev {manager._interface}")


async def test_stop_setup_internal_tolerates_oserror(manager):
    runner = Runner([("pkill", OSError("x"))])
    with patch(f"{MOD}.run_command_with_timeout", runner):
        await manager._stop_setup_ap_internal()
    assert len(runner.calls) == 1


async def test_stop_production_internal_falls_back_to_pkill(manager):
    runner = Runner([("rc-service", (1, b"", b"failed"))])
    with patch(f"{MOD}.run_command_with_timeout", runner):
        await manager._stop_production_ap_internal()
    assert runner.ran("pkill -f hostapd")


async def test_stop_production_internal_ok_and_error(manager):
    runner = Runner()
    with patch(f"{MOD}.run_command_with_timeout", runner):
        await manager._stop_production_ap_internal()
    assert runner.calls == [["doas", "/sbin/rc-service", "hostapd", "stop"]]
    failing = Runner([("rc-service", TimeoutError())])
    with patch(f"{MOD}.run_command_with_timeout", failing):
        await manager._stop_production_ap_internal()
    assert not failing.ran("pkill")
