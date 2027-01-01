from __future__ import annotations

import asyncio
import importlib
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import (
    FakeDb,
    OsProxy,
    RaisingDb,
    Runner,
    build_setup_manager,
)

sa = importlib.import_module("api.network.wireless.setup_ap")
SA = "api.network.wireless.setup_ap"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    return build_setup_manager(tmp_path, monkeypatch)


@pytest.fixture
def fake_db():
    fake = FakeDb()

    async def delete_pattern(pattern):
        keys = await fake.keys(pattern)
        for k in keys:
            fake.store.pop(k, None)
        return len(keys)

    fake.delete_pattern = delete_pattern
    with patch(f"{SA}.db", fake):
        yield fake


def test_setup_ap_info_roundtrip():
    now = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
    info = sa.SetupAPInfo(
        ssid="S",
        password="P",
        ip_address="192.0.2.1",
        status=sa.APStatus.RUNNING,
        started_at=now,
        expires_at=now,
    )
    data = info.to_dict()
    assert data["status"] == "running"
    assert data["started_at"] == now.isoformat()
    again = sa.SetupAPInfo.from_dict(data)
    assert again == info


@pytest.mark.parametrize("raw, expected", [("2", 7200), ("0", 3600), ("x", 86400)])
def test_first_run_request_ttl(monkeypatch, raw, expected):
    def fake(key, default=None, cast=None):
        return cast(raw) if cast else raw

    monkeypatch.setattr(sa, "_get_system_value", fake)
    assert sa.first_run_setup_request_ttl_seconds() == expected


def test_setup_lan_input_ports_uses_probe_port(monkeypatch):
    monkeypatch.setattr(
        sa,
        "_get_system_value",
        lambda k, d=None, *a: "9444" if k == "CERT_PROBE_PORT" else d,
    )
    assert ("9444", "tcp") in sa._setup_lan_input_ports()


def test_pre_admin_dnsmasq_active(monkeypatch, tmp_path):
    flag = tmp_path / "setup-complete"
    pidfile = tmp_path / "pid"
    monkeypatch.setattr(sa, "_SETUP_COMPLETE_FLAG", str(flag))
    monkeypatch.setattr(sa, "_PRE_ADMIN_DNSMASQ_PIDFILE", str(pidfile))
    assert sa.is_pre_admin_dnsmasq_active() is True
    flag.write_text("x")
    assert sa.is_pre_admin_dnsmasq_active() is False
    pidfile.write_text("4242")

    def kill_gone(pid, sig):
        raise ProcessLookupError

    def kill_denied(pid, sig):
        raise PermissionError

    monkeypatch.setattr(sa, "os", OsProxy(kill=kill_gone))
    assert sa.is_pre_admin_dnsmasq_active() is False
    monkeypatch.setattr(sa, "os", OsProxy(kill=kill_denied))
    assert sa.is_pre_admin_dnsmasq_active() is True
    monkeypatch.setattr(sa, "os", OsProxy(kill=lambda pid, sig: None))
    assert sa.is_pre_admin_dnsmasq_active() is True


def test_routed_mode_uses_setup_subnet(tmp_path, monkeypatch):
    values = {
        "SETUP_AP_MODE": "isolated",
        "SETUP_AP_IP": "192.0.2.1",
        "SETUP_AP_SUBNET": "192.0.2.0/24",
    }
    monkeypatch.setattr(sa, "_get_system_value", lambda k, d=None, *a: values.get(k, d))
    mgr = build_setup_manager(tmp_path, monkeypatch)
    assert mgr.setup_ip == "192.0.2.1"
    assert mgr.is_client_on_setup_ap("192.0.2.77") is True
    assert mgr.is_client_on_setup_ap("198.51.100.1") is False
    assert mgr.is_client_on_setup_ap("not-an-ip") is False
    assert mgr.is_client_on_setup_ap("127.0.0.1") is False


def test_bridged_mode_never_claims_setup_client(mgr):
    assert mgr.setup_ap_mode == "bridged"
    assert mgr.is_client_on_setup_ap("192.168.1.50") is False
    assert mgr.is_client_on_setup_ap(None) is False


def test_load_timeouts_from_file(mgr, tmp_path, monkeypatch):
    conf = tmp_path / "wifi-timeouts.conf"
    conf.write_text(
        "# comment\nSETUP_AP_AUTO_SHUTDOWN=600\nWIFI_CONTROL_READY_WAIT=x\n"
        "SETUP_AP_RETRY_ATTEMPTS=7\nUNKNOWN=1\nnoequals\n"
    )
    real = Path
    monkeypatch.setattr(
        sa,
        "Path",
        lambda p: conf if str(p) == "/etc/gadnet/wifi-timeouts.conf" else real(p),
    )
    mgr._load_timeouts()
    assert mgr.setup_timeout_minutes == 10
    assert mgr.wifi_control_ready_wait == 10
    assert mgr.setup_ap_retry_attempts == 7
    with patch("builtins.open", side_effect=OSError("denied")):
        mgr._load_timeouts()
    assert mgr.setup_timeout_minutes == 30


@pytest.mark.parametrize("error", [PermissionError("denied"), OSError("unavailable")])
def test_load_timeouts_uses_defaults_when_config_cannot_be_inspected(
    mgr, monkeypatch, error, caplog
):
    config = MagicMock(spec=Path)
    config.exists.side_effect = error
    monkeypatch.setattr(sa, "Path", lambda _: config)
    with patch("builtins.open", side_effect=error):
        mgr._load_timeouts()
    assert mgr.setup_timeout_minutes == 30
    assert mgr.wifi_control_ready_wait == 10
    assert mgr.setup_ap_retry_attempts == 3
    assert mgr.setup_ap_retry_delay == 5
    assert "Failed to load WiFi timeouts config" in caplog.text


def test_load_timeouts_missing_file_uses_defaults_without_warning(
    mgr, monkeypatch, tmp_path, caplog
):
    monkeypatch.setattr(sa, "Path", lambda _: tmp_path / "missing-timeouts.conf")
    mgr._load_timeouts()
    assert mgr.setup_timeout_minutes == 30
    assert mgr.wifi_control_ready_wait == 10
    assert "Failed to load WiFi timeouts config" not in caplog.text


def _init_env(monkeypatch, tmp_path, *, doas=True, doas_conf=True):
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/doas" if doas else None)
    conf = tmp_path / "doas.conf"
    if doas_conf:
        conf.write_text("permit")
    real = Path

    def fake_path(p):
        if str(p) == "/etc/doas.conf":
            return conf
        if str(p) == "/lib/firmware/brcm":
            return tmp_path / "no-firmware"
        return real(p)

    monkeypatch.setattr(sa, "Path", fake_path)


@pytest.mark.parametrize("doas, conf", [(False, True), (True, False)])
async def test_initialize_requires_doas(mgr, monkeypatch, tmp_path, doas, conf):
    _init_env(monkeypatch, tmp_path, doas=doas, doas_conf=conf)
    with pytest.raises(sa.NetworkError):
        await mgr.initialize()


async def test_initialize_with_interface_and_saved_ap(
    mgr, monkeypatch, tmp_path, fake_db
):
    _init_env(monkeypatch, tmp_path)
    fake_db.store[mgr.setup_ap_info_key] = sa.SetupAPInfo(
        ssid="GadNet-Setup-1", password="p", ip_address="x", status=sa.APStatus.RUNNING
    ).to_dict()
    runner = Runner(default=(1, b"out", b"err"))
    wifi = MagicMock()
    with (
        patch(f"{SA}.run_command_with_timeout", runner),
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=wifi),
        ),
        patch.object(mgr, "_detect_wireless_interface", return_value="wlan9"),
    ):
        monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: True))
        await mgr.initialize()
    assert mgr.setup_interface == "wlan9"
    assert mgr.wifi_manager is wifi
    assert mgr.ap_info.ssid == "GadNet-Setup-1"
    assert runner.calls == [["doas", "/bin/ls", "/etc/hostname"]]


async def test_initialize_loads_driver_then_gives_up(
    mgr, monkeypatch, tmp_path, fake_db
):
    _init_env(monkeypatch, tmp_path)
    fake_db.store[mgr.setup_ap_info_key] = {"status": "bogus"}
    runner = Runner([("/bin/ls", TimeoutError()), ("modprobe", (1, b"", b"nomod"))])
    with (
        patch(f"{SA}.run_command_with_timeout", runner),
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=MagicMock()),
        ),
        patch.object(mgr, "_detect_wireless_interface", return_value=None),
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
    ):
        await mgr.initialize()
    assert mgr.setup_interface is None
    assert mgr.ap_info is None
    assert runner.ran("apk add --no-cache linux-firmware-brcm")
    assert runner.ran("iw reg set PL")


async def test_initialize_driver_appears_and_load_error(
    mgr, monkeypatch, tmp_path, fake_db
):
    _init_env(monkeypatch, tmp_path)
    detections = iter([None, "wlan0"])
    runner = Runner([("/bin/ls", RuntimeError("weird"))])
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: True))
    with (
        patch(f"{SA}.run_command_with_timeout", runner),
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=MagicMock()),
        ),
        patch.object(
            mgr,
            "_detect_wireless_interface",
            side_effect=lambda quick: next(detections),
        ),
    ):
        await mgr.initialize()
    assert mgr.setup_interface == "wlan0"

    runner = Runner([("modprobe", OSError("no modprobe"))])
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: False))
    with (
        patch(f"{SA}.run_command_with_timeout", runner),
        patch(
            "api.network.wireless.wifi_state_manager.get_wifi_manager",
            AsyncMock(return_value=MagicMock()),
        ),
        patch.object(mgr, "_detect_wireless_interface", return_value="wlan0"),
    ):
        await mgr.initialize()
    assert mgr.setup_interface is None


def _detect_env(monkeypatch, existing=(), listing=(), iw=None, listdir_exc=None):
    def exists(p):
        return p in existing

    def listdir(p):
        if listdir_exc is not None:
            raise listdir_exc
        return list(listing)

    monkeypatch.setattr(sa, "os", OsProxy(exists=exists, listdir=listdir))
    runs = []

    def fake_run(argv, **kw):
        runs.append(argv)
        if iw is None:
            raise FileNotFoundError
        if isinstance(iw, BaseException):
            raise iw
        return SimpleNamespace(returncode=0, stdout=iw)

    monkeypatch.setattr(
        sa,
        "subprocess",
        SimpleNamespace(
            run=fake_run,
            SubprocessError=subprocess.SubprocessError,
            TimeoutExpired=subprocess.TimeoutExpired,
        ),
    )
    monkeypatch.setattr("time.sleep", lambda s: None)
    return runs


def test_detect_wlan0_fast_path(mgr, monkeypatch):
    _detect_env(monkeypatch, existing={"/sys/class/net/wlan0/phy80211"})
    assert mgr._detect_wireless_interface() == "wlan0"


def test_detect_other_wl_interface_from_sysfs(mgr, monkeypatch):
    _detect_env(
        monkeypatch,
        existing={"/sys/class/net/wlp1s0/wireless"},
        listing=["eth0", "wlp1s0"],
    )
    assert mgr._detect_wireless_interface() == "wlp1s0"


def test_detect_via_iw_dev(mgr, monkeypatch):
    runs = _detect_env(
        monkeypatch, listing=["eth0"], iw="phy#0\n\tInterface\n\tInterface wlx001122\n"
    )
    assert mgr._detect_wireless_interface(quick=True) == "wlx001122"
    assert runs[0] == ["doas", "/usr/sbin/iw", "dev"]


def test_detect_falls_back_to_default(mgr, monkeypatch):
    runs = _detect_env(monkeypatch, listing=["eth0"], iw="phy#0\n")
    assert mgr._detect_wireless_interface(quick=True) is None
    assert mgr._detect_wireless_interface(quick=False) == "wlan0"
    assert len(runs) == 2 + 6
    _detect_env(monkeypatch, listing=["eth0"], iw=RuntimeError("iw broke"))
    assert mgr._detect_wireless_interface(quick=True) is None


def test_detect_listdir_missing_paths(mgr, monkeypatch):
    _detect_env(monkeypatch, listdir_exc=FileNotFoundError())
    assert mgr._detect_wireless_interface(quick=True) is None
    assert mgr._detect_wireless_interface(quick=False) == "wlan0"
    _detect_env(monkeypatch, listdir_exc=PermissionError())
    assert mgr._detect_wireless_interface(quick=True) is None
    assert mgr._detect_wireless_interface(quick=False) == "wlan0"


class _Proc:
    def __init__(self, rc=0, out=b"", hang=False):
        self.returncode, self._out, self._hang = rc, out, hang
        self.killed = False

    async def communicate(self):
        if self._hang:
            await asyncio.sleep(3600)
        return self._out, b""

    def kill(self):
        self.killed = True

    async def wait(self):
        return 0


SURVEY = b"""\tfrequency:\t2412 MHz [in use]
\tchannel active time:\t1000 ms
\tchannel busy time:\t600 ms
\tfrequency:\t2462 MHz
\tchannel active time:\t1000 ms
\tchannel busy time:\t100 ms
\tfrequency:\t5180 MHz
\tchannel busy time:\t1 ms
\tfrequency:\tbad MHz
\tfrequency:\t2437 MHz
\tchannel active time:\tx ms
\tchannel busy time:\ty ms
"""


async def test_find_best_channel_picks_least_busy(mgr):
    with patch(
        f"{SA}.asyncio.create_subprocess_exec",
        AsyncMock(return_value=_Proc(out=SURVEY)),
    ):
        assert await mgr._find_best_channel("wlan0") == 11


async def test_find_best_channel_ignores_incomplete_record(mgr):
    survey = SURVEY + b"frequency: 2437 MHz\nchannel busy time: 1 ms\n"
    with patch(
        f"{SA}.asyncio.create_subprocess_exec",
        AsyncMock(return_value=_Proc(out=survey)),
    ):
        assert await mgr._find_best_channel("wlan0") == 11


async def test_find_best_channel_fallbacks(mgr):
    with patch(
        f"{SA}.asyncio.create_subprocess_exec", AsyncMock(return_value=_Proc(rc=1))
    ):
        assert await mgr._find_best_channel("wlan0") == 6
    with patch(
        f"{SA}.asyncio.create_subprocess_exec", AsyncMock(return_value=_Proc(out=b""))
    ):
        assert await mgr._find_best_channel("wlan0") == 6
    hung = _Proc(hang=True)

    async def instant_timeout(coro, timeout):
        coro.close()
        raise TimeoutError

    with (
        patch(f"{SA}.asyncio.create_subprocess_exec", AsyncMock(return_value=hung)),
        patch(f"{SA}.asyncio.wait_for", instant_timeout),
    ):
        assert await mgr._find_best_channel("wlan0") == 6
    assert hung.killed is True
    with patch(
        f"{SA}.asyncio.create_subprocess_exec", AsyncMock(side_effect=OSError())
    ):
        assert await mgr._find_best_channel("wlan0") == 6


def test_interface_admin_up(tmp_path):
    (tmp_path / "wlan0").mkdir()
    (tmp_path / "wlan0" / "flags").write_text("0x1003\n")
    (tmp_path / "wlan1").mkdir()
    (tmp_path / "wlan1" / "flags").write_text("0x1002\n")
    assert sa.SetupAPManager._interface_admin_up("wlan0", tmp_path) is True
    assert sa.SetupAPManager._interface_admin_up("wlan1", tmp_path) is False
    assert sa.SetupAPManager._interface_admin_up("wlan2", tmp_path) is False


def test_check_wifi_control_ready_paths(mgr, monkeypatch, tmp_path):
    conf = tmp_path / "wifi-control.conf"
    conf.write_text("OTHER=1\nSETUP_AP_INTERFACE=wlan5\n")
    real = Path
    monkeypatch.setattr(
        sa,
        "Path",
        lambda p: conf if str(p) == "/etc/gadnet/wifi-control.conf" else real(p),
    )
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: True))
    with patch.object(sa.SetupAPManager, "_interface_admin_up", return_value=True):
        assert mgr._check_wifi_control_ready() is True
    with patch.object(sa.SetupAPManager, "_interface_admin_up", return_value=False):
        assert mgr._check_wifi_control_ready() is False
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: False))
    assert mgr._check_wifi_control_ready() is False

    conf.unlink()
    monkeypatch.setattr("glob.glob", lambda pattern: [])
    assert mgr._check_wifi_control_ready() is False
    monkeypatch.setattr("glob.glob", lambda pattern: ["/sys/class/net/wlan3"])
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: True))
    with patch.object(
        sa.SetupAPManager, "_interface_admin_up", return_value=True
    ) as up:
        assert mgr._check_wifi_control_ready() is True
    assert up.call_args.args[0] == "wlan3"


def test_check_wifi_control_ready_unreadable_conf(mgr, monkeypatch, tmp_path):
    conf = tmp_path / "wifi-control.conf"
    conf.mkdir()
    real = Path
    monkeypatch.setattr(
        sa,
        "Path",
        lambda p: conf if str(p) == "/etc/gadnet/wifi-control.conf" else real(p),
    )

    def boom(pattern):
        raise OSError("glob")

    monkeypatch.setattr("glob.glob", boom)
    assert mgr._check_wifi_control_ready() is False


async def test_is_admin_configured(mgr, fake_db):
    assert await mgr.is_admin_configured() is False
    fake_db.store["users:u1"] = {"username": "bob", "roles": ["user"]}
    fake_db.store["users:u2"] = {"username": "alice", "roles": ["admin"]}
    assert await mgr.is_admin_configured() is True
    assert fake_db.store[mgr.admin_configured_key]["username"] == "alice"
    del fake_db.store["users:u2"]
    assert await mgr.is_admin_configured() is True


async def test_is_admin_configured_fails_closed(mgr):
    with patch(f"{SA}.db", RaisingDb()):
        assert await mgr.is_admin_configured() is True


async def test_reconcile_clears_flag_and_ghosts(mgr, fake_db):
    fake_db.store[mgr.admin_configured_key] = {"configured": True}
    fake_db.store["users:g"] = {
        "uuid": "ghost-uuid-1234",
        "username": "ghost",
        "roles": ["admin"],
    }
    fake_db.store["users:h"] = {"uuid": "", "username": "nouuid", "roles": ["admin"]}
    fake_db.delete_user_with_indexes = AsyncMock(side_effect=[None])
    audit = MagicMock()
    audit.log_security_event = AsyncMock(side_effect=RuntimeError("audit down"))
    with (
        patch(f"{SA}.admin_authenticator_kind", AsyncMock(return_value=None)),
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
        patch(
            "api.startup.first_boot.clear_first_boot_marker",
            AsyncMock(side_effect=OSError("ro")),
        ),
    ):
        assert await mgr.reconcile_admin_flag() == "cleared"
    fake_db.delete_user_with_indexes.assert_awaited_once_with("ghost-uuid-1234")
    assert mgr.admin_configured_key not in fake_db.store


async def test_reconcile_ghost_delete_failure_still_clears(mgr, fake_db):
    fake_db.store[mgr.admin_configured_key] = {"configured": True}
    fake_db.store["users:g"] = {"uuid": "u-1", "username": "ghost", "roles": ["admin"]}
    fake_db.delete_user_with_indexes = AsyncMock(side_effect=RuntimeError("redis"))
    with (
        patch(f"{SA}.admin_authenticator_kind", AsyncMock(return_value=None)),
        patch(
            "api.startup.first_boot.clear_first_boot_marker",
            AsyncMock(return_value=True),
        ),
    ):
        assert await mgr.reconcile_admin_flag() == "cleared"


async def test_reconcile_reassert_audit_failure_and_error(mgr, fake_db):
    fake_db.store["users:a"] = {"uuid": "u", "username": "adm", "roles": ["admin"]}
    audit = MagicMock()
    audit.log_security_event = AsyncMock(side_effect=RuntimeError("x"))
    with (
        patch(f"{SA}.admin_authenticator_kind", AsyncMock(return_value="passkey")),
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
    ):
        assert await mgr.reconcile_admin_flag() == "reasserted"
    assert fake_db.store[mgr.admin_configured_key]["username"] == "adm"
    with patch(f"{SA}.db", RaisingDb()):
        assert await mgr.reconcile_admin_flag() == ""


async def test_lbu_deferral_coalesces_commits(mgr):
    commit = AsyncMock(return_value=True)
    with patch.object(mgr, "_commit_lbu_now", commit):
        assert await mgr.flush_deferred_lbu_commits("idle") is None
        mgr.begin_deferred_lbu_commits()
        mgr.begin_deferred_lbu_commits()
        assert await mgr._commit_lbu_or_defer("a") is None
        assert await mgr._commit_lbu_or_defer("b") is None
        assert await mgr.flush_deferred_lbu_commits("inner") is None
        assert await mgr.flush_deferred_lbu_commits("outer") is True
    commit.assert_awaited_once_with("outer (a, b)")
    with patch.object(mgr, "_commit_lbu_now", commit):
        await mgr._commit_lbu_or_defer("direct")
    assert commit.await_args.args == ("direct",)


@pytest.mark.parametrize(
    "result, expected", [(True, True), (False, False), (OSError("x"), None)]
)
async def test_commit_lbu_now(mgr, result, expected):
    mock = (
        AsyncMock(side_effect=result)
        if isinstance(result, BaseException)
        else AsyncMock(return_value=result)
    )
    with patch("api.infrastructure.system.privileged.priv_lbu_commit_async", mock):
        assert await mgr._commit_lbu_now("test") is expected


async def test_setup_complete_marker_written_and_idempotent(mgr):
    mgr._skip_system_ops = False
    commit = AsyncMock()
    with patch.object(mgr, "_commit_lbu_or_defer", commit):
        assert await mgr._ensure_setup_complete_marker("finalize") is True
        assert await mgr._ensure_setup_complete_marker("again") is True
    marker = mgr.config_dir / ".setup-complete"
    assert "reason=finalize" in marker.read_text()
    commit.assert_awaited_once()
    mgr._skip_system_ops = True
    assert await mgr._ensure_setup_complete_marker("dev") is True


async def test_setup_complete_marker_failures(mgr):
    mgr._skip_system_ops = False
    with patch.object(Path, "exists", side_effect=OSError("stat")):
        assert await mgr._ensure_setup_complete_marker("x") is False
    with patch(f"{SA}.os.replace", side_effect=OSError("rename")):
        assert await mgr._ensure_setup_complete_marker("x") is False
    assert not list(mgr.config_dir.glob("*.tmp"))


async def test_mark_admin_flag_and_mark_admin_configured(mgr, fake_db):
    fake_db.store["setup_pin_attempt:1.2.3.4"] = 3
    zones = AsyncMock()
    with patch.object(mgr, "_create_zones_background", zones):
        await mgr.mark_admin_configured("alice")
    assert fake_db.store[mgr.admin_configured_key]["username"] == "alice"
    assert "setup_pin_attempt:1.2.3.4" not in fake_db.store
    zones.assert_awaited_once_with("alice")

    spawned = []

    def fake_spawn(coro, **kw):
        spawned.append(kw["name"])
        coro.close()

    with (
        patch.object(mgr, "_create_zones_background", AsyncMock()),
        patch(f"{SA}.spawn_bg", fake_spawn),
    ):
        await mgr.mark_admin_configured("alice", defer_zones=True)
    assert spawned == ["setup_create_zones_background"]


async def test_mark_admin_flag_redis_failure_audits(mgr):
    failing = RaisingDb()
    audit = MagicMock()
    audit.log_security_event = AsyncMock(side_effect=RuntimeError("audit down"))
    with (
        patch(f"{SA}.db", failing),
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
    ):
        assert await mgr._mark_admin_flag("bob") is False
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "admin_flag_redis_write_failed"
    )
    zones = AsyncMock()
    with (
        patch(f"{SA}.db", failing),
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
        patch.object(mgr, "_create_zones_background", zones),
    ):
        await mgr.mark_admin_configured("bob")
    zones.assert_awaited_once()
