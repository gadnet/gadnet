from __future__ import annotations

import asyncio
import importlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import Runner, build_wifi_manager

wc = importlib.import_module("api.network.wireless.wifi_config")
wsm = importlib.import_module("api.network.wireless.wifi_state_manager")
MOD = "api.network.wireless.wifi_config"
RUN = "api.infrastructure.system.subprocess_manager.run_command_with_timeout"
MAC = "aa:bb:cc:dd:ee:01"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    return build_wifi_manager(tmp_path, monkeypatch)


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(wc, "IS_WINDOWS", False)
    monkeypatch.setattr(wc, "IS_DEVELOPMENT", False)


@pytest.fixture
def wifi_mgr():
    m = MagicMock()
    m.request_interface_for_production_ap = AsyncMock(return_value=True)
    m.notify_ap_stopped = AsyncMock()
    m.notify_ap_started = AsyncMock()
    m.get_state = AsyncMock(return_value=wsm.WiFiState.IDLE)
    m._current_ap_info = {}
    with patch(f"{MOD}.get_wifi_manager", AsyncMock(return_value=m)):
        yield m


def _config(**kw):
    base = {
        "ssid": "HomeNet",
        "password": "supersecret123",
        "interface": "wlan0",
        "channel": 36,
        "security_mode": wc.WiFiSecurityMode.WPA2,
        "country_code": "PL",
    }
    base.update(kw)
    return wc.WiFiConfig(**base)


class FakeProc:
    def __init__(self, rc=0, out=b"", err=b"", hang=False):
        self.returncode = rc
        self._out, self._err, self._hang = out, err, hang
        self.killed = False

    async def communicate(self):
        if self._hang:
            await asyncio.sleep(3600)
        return self._out, self._err

    def kill(self):
        self.killed = True

    async def wait(self):
        return self.returncode


async def test_restart_safe_success_applies_radio(mgr):
    restart = AsyncMock(return_value=(True, "ok"))
    radio = AsyncMock()
    with (
        patch.object(mgr, "_restart_hostapd", restart),
        patch.object(mgr, "apply_runtime_radio_settings", radio),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        assert await mgr.restart_hostapd_safe() is True
    radio.assert_awaited_once()


@pytest.mark.parametrize(
    "results, restore_flag, expected, restored",
    [
        ([(False, "a"), (True, "b")], True, True, True),
        ([(False, "a"), (False, "b")], True, False, True),
        ([(False, "a")], False, False, False),
    ],
)
async def test_restart_safe_failure_paths(
    mgr, results, restore_flag, expected, restored
):
    restore = AsyncMock(return_value=True)
    with (
        patch.object(mgr, "_restart_hostapd", AsyncMock(side_effect=results)),
        patch.object(mgr, "_restore_latest_backup", restore),
        patch.object(mgr, "apply_runtime_radio_settings", AsyncMock()),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        got = await mgr.restart_hostapd_safe(restore_backup_on_failure=restore_flag)
    assert got is expected
    assert restore.await_count == (1 if restored else 0)


async def test_restart_safe_exception_returns_false(mgr):
    with (
        patch.object(mgr, "_restart_hostapd", AsyncMock(side_effect=RuntimeError())),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        assert await mgr.restart_hostapd_safe() is False


@pytest.mark.parametrize(
    "out, err, expected",
    [
        (b" * status: started\n", b"", "started"),
        (b"", b" * status: crashed\n", "crashed"),
        (b"garbage", b"", ""),
    ],
)
async def test_hostapd_rc_status_parses(mgr, out, err, expected):
    runner = Runner(default=(0, out, err))
    with patch(RUN, runner):
        assert await mgr.hostapd_rc_status() == expected
    assert runner.calls == [["doas", "/sbin/rc-service", "hostapd", "status"]]


async def test_adopt_waits_for_started_then_finishes(mgr, wifi_mgr):
    status = AsyncMock(side_effect=["starting", "started"])
    finish = AsyncMock()
    announce = AsyncMock()
    with (
        patch.object(mgr, "hostapd_rc_status", status),
        patch.object(mgr, "_finish_production_ap_start", finish),
        patch.object(mgr, "_announce_production_ap_started", announce),
        patch.object(mgr, "apply_runtime_radio_settings", AsyncMock()),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        assert await mgr.adopt_openrc_hostapd_start() is True
    finish.assert_awaited_once_with(None)
    announce.assert_awaited_once()


async def test_adopt_gives_up_when_still_starting(mgr, monkeypatch):
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, *a: 0 if "ADOPT" in key else default,
    )
    restart = AsyncMock()
    with (
        patch.object(mgr, "hostapd_rc_status", AsyncMock(return_value="starting")),
        patch.object(mgr, "restart_hostapd_safe", restart),
    ):
        assert await mgr.adopt_openrc_hostapd_start() is False
    restart.assert_not_awaited()


async def test_adopt_restarts_without_restore_on_crash(mgr):
    restart = AsyncMock(return_value=True)
    with (
        patch.object(mgr, "hostapd_rc_status", AsyncMock(return_value="crashed")),
        patch.object(mgr, "restart_hostapd_safe", restart),
    ):
        assert await mgr.adopt_openrc_hostapd_start() is True
    restart.assert_awaited_once_with(restore_backup_on_failure=False)
    with patch.object(mgr, "hostapd_rc_status", AsyncMock(side_effect=OSError())):
        assert await mgr.adopt_openrc_hostapd_start() is False


async def test_announce_production_started(mgr, wifi_mgr):
    survive = AsyncMock()
    with (
        patch.object(mgr, "get_current_config", AsyncMock(return_value=None)),
        patch.object(mgr, "_ensure_hostapd_survives_reboot", survive),
    ):
        await mgr._announce_production_ap_started()
    wifi_mgr.notify_ap_started.assert_awaited_once_with(
        "production",
        {"ssid": "unknown", "channel": 0, "interface": mgr.default_interface},
    )
    survive.assert_awaited_once()


async def test_apply_runtime_radio_settings(mgr):
    tx = AsyncMock()
    with (
        patch.object(mgr, "_apply_tx_power", tx),
        patch.object(mgr, "get_current_config", AsyncMock(return_value=None)),
    ):
        await mgr.apply_runtime_radio_settings()
    tx.assert_not_awaited()
    with (
        patch.object(mgr, "_apply_tx_power", tx),
        patch.object(mgr, "get_current_config", AsyncMock(side_effect=OSError())),
    ):
        await mgr.apply_runtime_radio_settings()
    tx.assert_not_awaited()
    with (
        patch.object(mgr, "_apply_tx_power", tx),
        patch.object(
            mgr, "get_current_config", AsyncMock(return_value=_config(tx_power_dbm=9))
        ),
    ):
        await mgr.apply_runtime_radio_settings()
    tx.assert_awaited_once_with(9)


async def test_resolve_auto_channel_dev_and_empty(mgr):
    assert await mgr.resolve_auto_channel(wc.radio_profile.BAND_24, "PL") == 6
    with patch.object(mgr, "_allowed_channels_for", return_value=set()):
        assert await mgr.resolve_auto_channel(wc.radio_profile.BAND_5, "PL") == 36
    with patch.object(mgr, "_allowed_channels_for", return_value={40, 44}):
        assert await mgr.resolve_auto_channel(wc.radio_profile.BAND_5, "PL") == 40


async def test_resolve_auto_channel_uses_survey(mgr):
    mgr._skip_system_ops = False
    with patch.object(
        mgr, "_survey_channel_load", AsyncMock(return_value={1: 0.5, 11: 0.1})
    ):
        assert await mgr.resolve_auto_channel(wc.radio_profile.BAND_24, "PL") == 11
    with patch.object(mgr, "_survey_channel_load", AsyncMock(return_value={})):
        assert await mgr.resolve_auto_channel(wc.radio_profile.BAND_24, "PL") == 6


SURVEY = b"""Survey data from wlan0
\tfrequency:\t\t\t2412 MHz [in use]
\tchannel active time:\t\t1000 ms
\tchannel busy time:\t\t250 ms
\tfrequency:\t\t\t5180 MHz
\tchannel active time:\t\t2000 ms
\tchannel busy time:\t\t100 ms
\tfrequency:\t\t\t2437 MHz
\tchannel busy time:\t\t100 ms
\tfrequency:\t\t\tbogus
\tfrequency:\t\t\t2462 MHz
\tchannel active time:\t\tx ms
"""


async def test_survey_channel_load_parses_blocks(mgr):
    exec_mock = AsyncMock(return_value=FakeProc(out=SURVEY))
    with patch(f"{MOD}.asyncio.create_subprocess_exec", exec_mock):
        loads = await mgr._survey_channel_load({1, 6, 11, 36})
    assert loads == {1: 0.25, 36: 0.05}
    assert exec_mock.await_args.args[:6] == (
        "doas",
        "/usr/sbin/iw",
        "dev",
        mgr.default_interface,
        "survey",
        "dump",
    )


async def test_survey_channel_load_failures(mgr):
    with patch(
        f"{MOD}.asyncio.create_subprocess_exec", AsyncMock(return_value=FakeProc(rc=1))
    ):
        assert await mgr._survey_channel_load({1}) == {}
    hung = FakeProc(hang=True)

    async def instant_timeout(coro, timeout):
        coro.close()
        raise TimeoutError

    with (
        patch(f"{MOD}.asyncio.create_subprocess_exec", AsyncMock(return_value=hung)),
        patch(f"{MOD}.asyncio.wait_for", instant_timeout),
    ):
        assert await mgr._survey_channel_load({1}) == {}
    assert hung.killed is True
    with patch(
        f"{MOD}.asyncio.create_subprocess_exec", AsyncMock(side_effect=OSError())
    ):
        assert await mgr._survey_channel_load({1}) == {}


async def test_apply_tx_power(mgr):
    exec_mock = AsyncMock(return_value=FakeProc())
    with patch(f"{MOD}.asyncio.create_subprocess_exec", exec_mock):
        await mgr._apply_tx_power(10)
    exec_mock.assert_not_awaited()

    mgr._skip_system_ops = False
    with patch(f"{MOD}.asyncio.create_subprocess_exec", exec_mock):
        await mgr._apply_tx_power(10)
        await mgr._apply_tx_power(0)
    assert exec_mock.await_args_list[0].args[4:] == ("set", "txpower", "fixed", "1000")
    assert exec_mock.await_args_list[1].args[4:] == ("set", "txpower", "auto")

    failing = AsyncMock(return_value=FakeProc(rc=2, err=b"not permitted"))
    with patch(f"{MOD}.asyncio.create_subprocess_exec", failing):
        await mgr._apply_tx_power(5)
    failing.assert_awaited_once()
    with patch(
        f"{MOD}.asyncio.create_subprocess_exec", AsyncMock(side_effect=OSError())
    ):
        await mgr._apply_tx_power(5)


async def test_he_capability_and_bands(mgr):
    cap = await mgr.get_he_capability()
    assert cap.available is False
    assert cap.reason == "not running on the router hardware"

    off = SimpleNamespace(network=SimpleNamespace(WIFI_80211AX_ENABLED="off"))
    with patch(f"{MOD}.get_config", return_value=off):
        assert await mgr.resolve_he_bands() == frozenset()

    mgr._skip_system_ops = False
    real = wc.he_capability.HeCapability(
        "wlan1", "phy1", frozenset({"5GHz"}), True, None
    )
    on = SimpleNamespace(network=SimpleNamespace(WIFI_80211AX_ENABLED="auto"))
    with (
        patch(f"{MOD}.get_config", return_value=on),
        patch.object(
            wc.he_capability, "detect_he_capability", AsyncMock(return_value=real)
        ),
    ):
        assert await mgr.resolve_he_bands("wlan1") == frozenset({"5GHz"})


async def test_restart_hostapd_interface_busy(mgr, wifi_mgr):
    wifi_mgr.request_interface_for_production_ap.return_value = False
    assert await mgr._restart_hostapd() == (False, "WiFi interface busy or unavailable")


async def test_restart_hostapd_validation_failure(mgr, wifi_mgr):
    validator = MagicMock()
    validator.validate_command.return_value = SimpleNamespace(
        is_valid=False, errors=["nope"]
    )
    with patch(f"{MOD}.CommandValidator", return_value=validator):
        ok, msg = await mgr._restart_hostapd()
    assert ok is False and "nope" in msg
    wifi_mgr.notify_ap_stopped.assert_awaited_once_with("production")


@pytest.mark.parametrize(
    "rc, state, expected_ok",
    [(0, "started", True), (0, "stopped", False), (1, "started", False)],
)
async def test_restart_hostapd_outcomes(mgr, wifi_mgr, rc, state, expected_ok):
    runner = Runner(default=(rc, b"", b"boom"))
    announce = AsyncMock()
    with (
        patch(RUN, runner),
        patch.object(mgr, "_finish_production_ap_start", AsyncMock()),
        patch.object(mgr, "hostapd_rc_status", AsyncMock(return_value=state)),
        patch.object(mgr, "_announce_production_ap_started", announce),
        patch(f"{MOD}.asyncio.sleep", AsyncMock()),
    ):
        ok, _msg = await mgr._restart_hostapd()
    assert ok is expected_ok
    assert runner.calls == [["doas", "/sbin/rc-service", "hostapd", "restart"]]
    assert announce.await_count == (1 if expected_ok else 0)
    if not expected_ok:
        wifi_mgr.notify_ap_stopped.assert_awaited_with("production")


@pytest.mark.parametrize(
    "exc, fragment", [(TimeoutError(), "timed out"), (OSError("x"), "error")]
)
async def test_restart_hostapd_exceptions(mgr, wifi_mgr, exc, fragment):
    with patch(RUN, Runner([("rc-service", exc)])):
        ok, msg = await mgr._restart_hostapd()
    assert ok is False and fragment in msg
    wifi_mgr.notify_ap_stopped.assert_awaited_with("production")


async def test_restart_hostapd_exception_and_notify_failure(mgr, linux):
    calls = AsyncMock(side_effect=[RuntimeError("first"), RuntimeError("second")])
    with patch(f"{MOD}.get_wifi_manager", calls):
        ok, msg = await mgr._restart_hostapd()
    assert ok is False and "first" in msg
    with patch(f"{MOD}.get_wifi_manager", AsyncMock(side_effect=TimeoutError())):
        ok, msg = await mgr._restart_hostapd()
    assert msg == "Service restart timed out"


def _paths(monkeypatch, tmp_path, persistent=None, sysfs=None):
    pers = tmp_path / "br-lan-original-mac"
    sys_file = tmp_path / "sysfs-address"
    if persistent is not None:
        pers.write_text(persistent)
    if sysfs is not None:
        sys_file.write_text(sysfs)
    monkeypatch.setattr(wc, "_data_subpath", lambda name: str(pers))
    real = Path

    def fake_path(p):
        return sys_file if str(p) == "/sys/class/net/br-lan/address" else real(p)

    monkeypatch.setattr(wc, "Path", fake_path)
    return pers


def test_br_lan_mac_prefers_persistent(mgr, monkeypatch, tmp_path):
    _paths(monkeypatch, tmp_path, persistent=MAC + "\n", sysfs="11:11:11:11:11:11")
    assert mgr._get_br_lan_mac() == MAC


def test_br_lan_mac_falls_back_to_sysfs_and_saves(mgr, monkeypatch, tmp_path):
    pers = _paths(monkeypatch, tmp_path, persistent="junk", sysfs=MAC)
    assert mgr._get_br_lan_mac() == MAC
    assert pers.read_text() == MAC + "\n"


def test_br_lan_mac_absent_or_invalid(mgr, monkeypatch, tmp_path):
    _paths(monkeypatch, tmp_path)
    assert mgr._get_br_lan_mac() is None
    _paths(monkeypatch, tmp_path, sysfs="zz")
    assert mgr._get_br_lan_mac() is None


def test_br_lan_mac_save_failure_still_returns(mgr, monkeypatch, tmp_path):
    _paths(monkeypatch, tmp_path, sysfs=MAC)
    with patch.object(Path, "write_text", side_effect=OSError("ro")):
        assert mgr._get_br_lan_mac() == MAC


async def test_survives_reboot_registers_runlevel(mgr, monkeypatch):
    monkeypatch.setattr(wc, "_hostapd_confd_path", lambda: "/etc/conf.d/hostapd")
    write = AsyncMock()
    runner = Runner(default=(0, b"", b""))
    with (
        patch("api.infrastructure.system.privileged.priv_write_async", write),
        patch(RUN, runner),
    ):
        await mgr._ensure_hostapd_survives_reboot()
    assert write.await_args.args[0] == "/etc/conf.d/hostapd"
    assert 'rc_after="gadnet"' in write.await_args.args[1]
    assert runner.calls == [["doas", "/sbin/rc-update", "add", "hostapd", "default"]]


async def test_survives_reboot_failures_are_best_effort(mgr):
    runner = Runner(default=(1, b"", b"denied"))
    with (
        patch(
            "api.infrastructure.system.privileged.priv_write_async",
            AsyncMock(side_effect=OSError("ro")),
        ),
        patch(RUN, runner),
    ):
        await mgr._ensure_hostapd_survives_reboot()
    assert len(runner.calls) == 1
    with (
        patch("api.infrastructure.system.privileged.priv_write_async", AsyncMock()),
        patch(RUN, Runner([("rc-update", OSError("x"))])),
    ):
        await mgr._ensure_hostapd_survives_reboot()


async def test_port_isolation_dev_mode_is_noop(mgr):
    runner = Runner()
    with patch(RUN, runner):
        await mgr._configure_wlan_port_isolation()
        await mgr._pin_bridge_mac_and_announce(MAC)
    assert runner.calls == []


@pytest.mark.parametrize("isolation, word", [(True, "on"), (False, "off")])
async def test_port_isolation_sets_hairpin(mgr, linux, monkeypatch, isolation, word):
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, *a: "wlan1" if key == "WLAN_INTERFACE" else default,
    )
    runner = Runner(default=(1, b"", b"err"))
    cfg = SimpleNamespace(network=SimpleNamespace(AP_ISOLATION=isolation))
    with patch(RUN, runner), patch(f"{MOD}.get_config", return_value=cfg):
        await mgr._configure_wlan_port_isolation()
    assert runner.calls == [
        ["doas", "/sbin/bridge", "link", "set", "dev", "wlan1", "hairpin", word]
    ]


async def test_port_isolation_refuses_bad_iface_and_survives_errors(
    mgr, linux, monkeypatch
):
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None, *a: (
            "bad name;" if key == "WLAN_INTERFACE" else default
        ),
    )
    runner = Runner()
    with patch(RUN, runner):
        await mgr._configure_wlan_port_isolation()
    assert runner.calls == []
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda key, default=None, *a: "wlan0"
    )
    with patch(RUN, Runner([("bridge", OSError("x"))])) as r:
        await mgr._configure_wlan_port_isolation()
    assert len(r.calls) == 1


def _validator(valid=True):
    v = MagicMock()
    v.validate_command.return_value = SimpleNamespace(is_valid=valid, errors=["e"])
    return v


async def test_pin_bridge_mac_full_success(mgr, linux, monkeypatch, tmp_path):
    _paths(monkeypatch, tmp_path, sysfs="11:22:33:44:55:66")
    runner = Runner()
    cfg = SimpleNamespace(network=SimpleNamespace(ROUTER_IP="192.0.2.1"))
    with (
        patch(RUN, runner),
        patch(f"{MOD}.get_config", return_value=cfg),
        patch(f"{MOD}.CommandValidator", return_value=_validator()),
        patch(f"{MOD}.priv_command_argv", lambda *a: ["priv", *a]),
    ):
        await mgr._pin_bridge_mac_and_announce(MAC)
    assert runner.calls[0] == ["priv", "ip", "link", "set", "br-lan", "address", MAC]
    assert runner.calls[1][-1] == "192.0.2.1"
    assert "/usr/sbin/arping" in runner.calls[1]


@pytest.mark.parametrize(
    "mac, valid, router_ip, pin_rc, expected_calls",
    [
        ("", True, "192.0.2.1", 0, 0),
        ("not-a-mac", True, "192.0.2.1", 0, 0),
        (MAC, False, "192.0.2.1", 0, 0),
        (MAC, True, "192.0.2.1", 1, 1),
        (MAC, True, "not-an-ip", 0, 1),
    ],
)
async def test_pin_bridge_mac_refusals(
    mgr, linux, monkeypatch, tmp_path, mac, valid, router_ip, pin_rc, expected_calls
):
    _paths(monkeypatch, tmp_path)
    runner = Runner(default=(pin_rc, b"", b"err"))
    cfg = SimpleNamespace(network=SimpleNamespace(ROUTER_IP=router_ip))
    with (
        patch(RUN, runner),
        patch(f"{MOD}.get_config", return_value=cfg),
        patch(f"{MOD}.CommandValidator", return_value=_validator(valid)),
        patch(f"{MOD}.priv_command_argv", lambda *a: ["priv", *a]),
    ):
        await mgr._pin_bridge_mac_and_announce(mac)
    assert len(runner.calls) == expected_calls


async def test_pin_bridge_arp_validation_and_failure(mgr, linux, monkeypatch, tmp_path):
    _paths(monkeypatch, tmp_path)
    cfg = SimpleNamespace(network=SimpleNamespace(ROUTER_IP="192.0.2.1"))
    validator = MagicMock()
    validator.validate_command.side_effect = [
        SimpleNamespace(is_valid=True, errors=[]),
        SimpleNamespace(is_valid=False, errors=["arp"]),
    ]
    runner = Runner()
    with (
        patch(RUN, runner),
        patch(f"{MOD}.get_config", return_value=cfg),
        patch(f"{MOD}.CommandValidator", return_value=validator),
        patch(f"{MOD}.priv_command_argv", lambda *a: ["priv", *a]),
    ):
        await mgr._pin_bridge_mac_and_announce(MAC)
    assert len(runner.calls) == 1

    runner = Runner([("arping", (1, b"", b"no"))])
    with (
        patch(RUN, runner),
        patch(f"{MOD}.get_config", return_value=cfg),
        patch(f"{MOD}.CommandValidator", return_value=_validator()),
        patch(f"{MOD}.priv_command_argv", lambda *a: ["priv", *a]),
    ):
        await mgr._pin_bridge_mac_and_announce(MAC)
    assert runner.ran("arping")
    with patch(RUN, Runner([("priv", OSError("x"))])) as r:
        with patch(f"{MOD}.priv_command_argv", lambda *a: ["priv", *a]):
            await mgr._pin_bridge_mac_and_announce(MAC)
    assert len(r.calls) == 1


async def test_finish_production_start_pins_when_mac_known(mgr):
    pin = AsyncMock()
    iso = AsyncMock()
    with (
        patch.object(mgr, "_pin_bridge_mac_and_announce", pin),
        patch.object(mgr, "_configure_wlan_port_isolation", iso),
    ):
        await mgr._finish_production_ap_start(MAC)
        await mgr._finish_production_ap_start(None)
    pin.assert_awaited_once_with(MAC)
    assert iso.await_count == 2


async def test_status_in_setup_ap_mode_is_cached(mgr, wifi_mgr):
    wifi_mgr.get_state.return_value = wsm.WiFiState.SETUP_AP_RUNNING
    wifi_mgr._current_ap_info = {"ssid": "GadNet-Setup-1", "channel": 1}
    clients = AsyncMock(return_value=2)
    with patch.object(mgr, "_get_connected_clients_count", clients):
        first = await mgr.get_wifi_status()
        second = await mgr.get_wifi_status()
    assert first["mode"] == "setup_ap"
    assert first["ssid"] == "GadNet-Setup-1"
    assert first["connected_clients"] == 2
    assert second == first
    clients.assert_awaited_once()


async def test_status_in_production_mode(mgr, wifi_mgr):
    runner = Runner(default=(0, b" * status: started", b""))
    from datetime import UTC, datetime

    cfg = _config(last_modified=datetime(2026, 1, 1, tzinfo=UTC), modified_by="adm")
    with (
        patch(RUN, runner),
        patch.object(mgr, "get_current_config", AsyncMock(return_value=cfg)),
        patch.object(mgr, "_get_connected_clients_count", AsyncMock(return_value=None)),
    ):
        status = await mgr.get_wifi_status()
    assert status["service_active"] is True
    assert status["band"] == "5GHz"
    assert status["connected_clients_error"] is True
    assert status["effective_channel_width"] is not None
    assert status["modified_by"] == "adm"
    mgr._invalidate_status_cache()
    assert mgr._status_cache is None


async def test_status_without_config_and_error(mgr):
    with (
        patch(f"{MOD}.get_wifi_manager", AsyncMock(side_effect=RuntimeError())),
        patch(RUN, Runner(default=(0, b"status: stopped", b""))),
        patch.object(mgr, "get_current_config", AsyncMock(return_value=None)),
        patch.object(mgr, "_get_connected_clients_count", AsyncMock(return_value=0)),
    ):
        status = await mgr.get_wifi_status()
    assert status["service_active"] is False
    assert status["ssid"] is None and status["band"] is None
    mgr._invalidate_status_cache()
    with (
        patch(f"{MOD}.get_wifi_manager", AsyncMock(side_effect=RuntimeError())),
        patch(RUN, Runner([("rc-service", OSError("boom"))])),
        patch.object(mgr, "get_current_config", AsyncMock(return_value=None)),
        patch.object(mgr, "_get_connected_clients_count", AsyncMock(return_value=0)),
    ):
        status = await mgr.get_wifi_status()
    assert status["mode"] == "error"
    assert mgr._status_cache is None


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [(b" * status: starting", "starting"), (b"not available", "unknown")],
)
async def test_openrc_stderr_and_unknown_status(mgr, wifi_mgr, stderr, expected):
    with (
        patch(RUN, Runner(default=(1, b"", stderr))),
        patch.object(mgr, "get_current_config", AsyncMock(return_value=None)),
        patch.object(mgr, "_get_connected_clients_count", AsyncMock(return_value=None)),
    ):
        status = await mgr.get_wifi_status()
    assert status["service_state"] == expected
    assert status["service_active"] is False
    assert (mgr._status_cache is None) is (expected == "unknown")


async def test_connected_clients_count(mgr):
    with patch.object(
        mgr,
        "get_connected_stations",
        AsyncMock(return_value=[{"is_online": True}, {"is_online": False}]),
    ):
        assert await mgr._get_connected_clients_count() == 1
    with patch.object(mgr, "get_connected_stations", AsyncMock(side_effect=OSError())):
        assert await mgr._get_connected_clients_count() is None


ALL_STA = f"""{MAC.upper()}
signal=-55
rx_rate_info=866.7 VHT-MCS 9
tx_rate=400
connected_time=120
flags=[AUTH]
11:22:33:44:55:66
signal=-70
noequals
"""


def test_parse_all_sta():
    parsed = wc.WiFiConfigManager._parse_all_sta("orphan=1\n" + ALL_STA)
    assert parsed[0] == {
        "mac": MAC,
        "signal_dbm": -55,
        "rx_rate_mbps": 866.7,
        "tx_rate_mbps": 400.0,
        "connected_time_sec": 120,
    }
    assert parsed[1]["signal_dbm"] == -70


async def test_connected_stations_merges_registry_and_live(mgr):
    mgr._skip_system_ops = False
    result = SimpleNamespace(return_code=0, stdout=ALL_STA, stderr="")
    devices = [
        {
            "mac_address": MAC.upper(),
            "connection_type": "wifi",
            "hostname": "Phone",
            "is_online": False,
            "zone": "trusted",
        },
        {
            "mac_address": "22:22:22:22:22:22",
            "connection_type": "wifi",
            "hostname": "Laptop",
            "is_online": False,
        },
        {"mac_address": "33:33:33:33:33:33", "connection_type": "ethernet"},
    ]
    dm = MagicMock()
    dm.get_all_devices = AsyncMock(return_value=devices)
    zm = MagicMock()
    zm.get_device_zone = AsyncMock(return_value="guest")
    identity = SimpleNamespace(
        hostname="NewTab",
        name="Tablet",
        name_source="dhcp",
        icon="tablet",
        vendor="V",
        ip="192.0.2.7",
        device_type="tablet",
    )
    with (
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            AsyncMock(return_value=result),
        ),
        patch("api.devices.manager.device_manager", dm),
        patch("api.network.zones.manager.zone_manager", zm),
        patch(
            "api.devices.identity.resolve_identities",
            AsyncMock(return_value={"11:22:33:44:55:66": identity}),
        ),
    ):
        stations = await mgr.get_connected_stations()
        cached = await mgr.get_connected_stations()
    assert [s["mac"] for s in stations] == [
        "11:22:33:44:55:66",
        MAC,
        "22:22:22:22:22:22",
    ]
    assert stations[1]["is_online"] is True and stations[1]["signal_dbm"] == -55
    assert stations[1]["zone"] == "trusted"
    assert stations[0]["zone"] == "guest" and stations[0]["name"] == "Tablet"
    assert stations[2]["is_online"] is False and stations[2]["zone"] == "isolation"
    assert cached == stations
    dm.get_all_devices.assert_awaited_once()


async def test_connected_stations_degrade_on_errors(mgr):
    mgr._skip_system_ops = False
    zm = MagicMock()
    zm.get_device_zone = AsyncMock(side_effect=RuntimeError())
    with (
        patch(
            "api.infrastructure.system.command_executor.CommandExecutor."
            "execute_validated_command",
            AsyncMock(
                return_value=SimpleNamespace(return_code=0, stdout=ALL_STA, stderr="")
            ),
        ),
        patch("api.devices.manager.device_manager", None),
        patch("api.network.zones.manager.zone_manager", zm),
        patch(
            "api.devices.identity.resolve_identities", AsyncMock(side_effect=OSError())
        ),
    ):
        stations = await mgr.get_connected_stations()
    assert {s["zone"] for s in stations} == {"isolation"}
    assert all(s["hostname"] == "unknown" for s in stations)
    mgr._invalidate_status_cache()
    for answer in (
        AsyncMock(return_value=SimpleNamespace(return_code=1, stdout="", stderr="x")),
        AsyncMock(side_effect=OSError("no socket")),
    ):
        with (
            patch(
                "api.infrastructure.system.command_executor.CommandExecutor."
                "execute_validated_command",
                answer,
            ),
            patch("api.devices.manager.device_manager", None),
        ):
            assert await mgr.get_connected_stations() == []
        mgr._invalidate_status_cache()
