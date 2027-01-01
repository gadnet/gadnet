from __future__ import annotations

import asyncio
import errno
import importlib
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import FakeDb, OsProxy, Runner, build_setup_manager

sa = importlib.import_module("api.network.wireless.setup_ap")
SA = "api.network.wireless.setup_ap"
NFT = "api.network.wireless.setup_ap_nft"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    return build_setup_manager(tmp_path, monkeypatch)


@pytest.fixture
def fake_db():
    fake = FakeDb()
    with patch(f"{SA}.db", fake):
        yield fake


def _info(status=sa.APStatus.RUNNING, **kw):
    return sa.SetupAPInfo(
        ssid="GadNet-Setup-AB",
        password="PW",
        ip_address="192.168.1.1",
        status=status,
        setup_id="sid-1",
        **kw,
    )


async def test_start_setup_ap_retries_then_succeeds(mgr):
    mgr.wifi_manager = MagicMock()
    mgr.wifi_manager.request_interface_for_setup_ap = AsyncMock(return_value=True)
    mgr.wifi_manager.notify_ap_started = AsyncMock()
    inner = AsyncMock(side_effect=[sa.NetworkError("first"), {"ssid": "S"}])
    with (
        patch.object(mgr, "_start_setup_ap_internal", inner),
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
    ):
        result = await mgr.start_setup_ap(max_retries=2)
    assert result == {"ssid": "S"}
    mgr.wifi_manager.notify_ap_started.assert_awaited_once_with(
        "setup", {"ssid": "S", "interface": mgr.setup_interface}
    )


async def test_start_setup_ap_gives_up_and_refuses_without_interface(mgr):
    inner = AsyncMock(side_effect=sa.NetworkError("always"))
    with (
        patch.object(mgr, "_start_setup_ap_internal", inner),
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
        pytest.raises(sa.NetworkError, match="always"),
    ):
        await mgr.start_setup_ap(max_retries=2)
    assert inner.await_count == 2
    mgr.wifi_manager = MagicMock()
    mgr.wifi_manager.request_interface_for_setup_ap = AsyncMock(return_value=False)
    with pytest.raises(sa.NetworkError, match="acquire"):
        await mgr.start_setup_ap()


async def test_internal_already_running_rearms_rotation(mgr):
    mgr.ap_info = _info()
    pin = MagicMock()
    pin.start_pin_rotation = AsyncMock()
    listeners = AsyncMock()
    with (
        patch("api.infrastructure.setup.pin_manager.setup_pin_manager", pin),
        patch.object(mgr, "_start_setup_listeners", listeners),
        patch.object(mgr, "probe_setup_ap_radio", AsyncMock(return_value=True)),
    ):
        result = await mgr._start_setup_ap_internal()
        await mgr.pin_rotation_task
    pin.start_pin_rotation.assert_awaited_once_with("sid-1")
    listeners.assert_awaited_once()
    assert result["success"] is True
    assert result["setup_url"].endswith(":8443")

    with (
        patch.object(mgr, "_start_setup_listeners", listeners),
        patch.object(mgr, "probe_setup_ap_radio", AsyncMock(return_value=True)),
    ):
        result = await mgr._start_setup_ap_internal(skip_pin_rotation=True)
    assert listeners.await_count == 1
    assert result["status"] == "running"


async def test_internal_already_running_rotation_failure_is_tolerated(mgr):
    mgr.ap_info = _info()
    pin = MagicMock()
    pin.start_pin_rotation = MagicMock(side_effect=RuntimeError("no pin"))
    with (
        patch("api.infrastructure.setup.pin_manager.setup_pin_manager", pin),
        patch.object(mgr, "_start_setup_listeners", AsyncMock()),
        patch.object(mgr, "probe_setup_ap_radio", AsyncMock(return_value=True)),
    ):
        result = await mgr._start_setup_ap_internal()
    assert result["success"] is True


async def test_running_ap_reused_for_admin_wifi_does_not_rearm_onboarding(mgr):
    mgr.ap_info = _info()
    listeners = AsyncMock()
    with (
        patch.object(mgr, "probe_setup_ap_radio", AsyncMock(return_value=True)),
        patch.object(mgr, "_start_setup_listeners", listeners),
    ):
        result = await mgr._start_setup_ap_internal(force_for_wifi_config=True)
    assert result["success"] is True
    assert mgr.pin_rotation_task is None
    listeners.assert_not_awaited()


async def test_internal_refuses_when_admin_exists(mgr, fake_db):
    with (
        patch.object(mgr, "is_admin_configured", AsyncMock(return_value=True)),
        pytest.raises(sa.NetworkError, match="already configured"),
    ):
        await mgr._start_setup_ap_internal()


def _start_patches(mgr, monkeypatch, tmp_path, *, control_ok=True):
    creds = tmp_path / "setup-ap-credentials.txt"
    real = Path
    monkeypatch.setattr(
        sa,
        "Path",
        lambda p: (
            creds if str(p) == "/etc/gadnet/setup-ap-credentials.txt" else real(p)
        ),
    )
    patches = {
        "is_admin_configured": AsyncMock(return_value=False),
        "_check_wifi_control_ready": MagicMock(side_effect=[False, True]),
        "_detect_wireless_interface": MagicMock(return_value="wlan0"),
        "_generate_setup_ap_certificate": AsyncMock(return_value=False),
        "_find_best_channel": AsyncMock(return_value=11),
        "_create_hostapd_config": AsyncMock(),
        "_execute_ap_control": AsyncMock(return_value=control_ok),
        "_notify_boot_display_wifi_after_stage2": AsyncMock(),
        "_install_setup_portal_firewall": AsyncMock(return_value=True),
        "_start_setup_listeners": AsyncMock(),
        "_monitor_ap_timeout": AsyncMock(),
        "_detect_lan_ip": AsyncMock(return_value="192.168.1.1"),
    }
    from contextlib import ExitStack

    stack = ExitStack()
    for name, value in patches.items():
        stack.enter_context(patch.object(mgr, name, value))
    stack.enter_context(patch(f"{SA}.asyncio.sleep", AsyncMock()))
    return stack, patches, creds


async def test_internal_full_start(mgr, fake_db, monkeypatch, tmp_path):
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: False))
    pin = MagicMock()
    pin.start_pin_rotation = AsyncMock()
    old_rotation = asyncio.get_running_loop().create_future()
    mgr.pin_rotation_task = asyncio.ensure_future(old_rotation)
    stack, patches, creds = _start_patches(mgr, monkeypatch, tmp_path)
    old_temp = creds.with_suffix(".tmp")
    old_temp.write_text("keep me", encoding="utf-8")

    async def check_firewall_order():
        assert mgr.ap_info.status is sa.APStatus.STARTING
        assert fake_db.store[mgr.setup_ap_info_key]["status"] == "starting"
        return True

    patches["_install_setup_portal_firewall"].side_effect = check_firewall_order
    with stack, patch("api.infrastructure.setup.pin_manager.setup_pin_manager", pin):
        result = await mgr._start_setup_ap_internal()
        await asyncio.sleep(0)
        await mgr.pin_rotation_task
        await mgr.monitor_task
    assert result["success"] is True
    assert result["wifi_qr_data"].startswith("WIFI:T:WPA;S:GadNet-Setup-")
    assert Path(result["wifi_qr_image"]).exists()
    for path in (creds, Path(result["wifi_qr_image"]), Path(result["url_qr_image"])):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert old_temp.read_text(encoding="utf-8") == "keep me"
    assert mgr.ap_info.status == sa.APStatus.RUNNING
    assert mgr.ap_info.channel == 11
    setup_id = mgr.ap_info.setup_id
    assert f"setup_request:{setup_id}" in fake_db.store
    assert f"setup_challenge:{setup_id}" in fake_db.store
    assert fake_db.store[mgr.setup_ap_info_key]["status"] == "running"
    assert "WiFi SSID: GadNet-Setup-" in creds.read_text(encoding="utf-8")
    patches["_execute_ap_control"].assert_awaited_once()
    assert patches["_execute_ap_control"].await_args.args[0] == "start"
    patches["_start_setup_listeners"].assert_awaited_once()
    pin.start_pin_rotation.assert_awaited_once_with(setup_id)
    assert old_rotation.cancelled()


async def test_stored_running_without_hostapd_starts_fresh(
    mgr, fake_db, monkeypatch, tmp_path
):
    old = _info()
    mgr.ap_info = old
    stack, patches, _creds = _start_patches(mgr, monkeypatch, tmp_path)
    with (
        stack,
        patch.object(mgr, "probe_setup_ap_radio", AsyncMock(return_value=False)),
    ):
        result = await mgr._start_setup_ap_internal(skip_pin_rotation=True)
        await mgr.monitor_task
    assert result["success"] is True
    assert old.status is sa.APStatus.ERROR
    assert mgr.ap_info.setup_id != old.setup_id
    patches["_execute_ap_control"].assert_awaited_once()


@pytest.mark.parametrize(
    ("response", "running"),
    [((0, b"running\n", b""), True), ((0, b"stopped\n", b""), False)],
)
async def test_setup_radio_probe_distinguishes_confirmed_states(mgr, response, running):
    run = AsyncMock(return_value=response)
    with patch(f"{SA}.run_command_with_timeout", run):
        assert await mgr.probe_setup_ap_radio() is running
    assert run.await_args.args[0][-1] == "probe"


async def test_indeterminate_setup_radio_refuses_to_reuse_or_start(mgr):
    mgr.ap_info = _info()
    run = AsyncMock(return_value=(1, b"", b"unavailable"))
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(mgr, "_execute_ap_control", AsyncMock()) as control,
        patch.object(mgr, "_start_setup_listeners", AsyncMock()) as listeners,
        pytest.raises(sa.NetworkError, match="radio state could not be determined"),
    ):
        await mgr._start_setup_ap_internal()
    control.assert_not_awaited()
    listeners.assert_not_awaited()


async def test_internal_start_skip_rotation_and_qr_failure(
    mgr, fake_db, monkeypatch, tmp_path
):
    mgr.setup_interface = "wlan0"
    stack, patches, creds = _start_patches(mgr, monkeypatch, tmp_path)
    patches["_check_wifi_control_ready"].side_effect = None
    patches["_check_wifi_control_ready"].return_value = False
    patches["_detect_lan_ip"].return_value = None
    mgr.wifi_control_ready_wait = 2
    with (
        stack,
        patch.object(mgr, "_save_qr_image", side_effect=sa.NetworkError("disk")),
        patch(f"{SA}.os.open", side_effect=OSError("ro")),
    ):
        result = await mgr._start_setup_ap_internal(skip_pin_rotation=True)
        await mgr.monitor_task
    assert result["wifi_qr_image"] is None
    patches["_start_setup_listeners"].assert_not_awaited()
    assert mgr.pin_rotation_task is None
    assert not creds.exists()


async def test_internal_start_control_failure_marks_error(
    mgr, fake_db, monkeypatch, tmp_path
):
    mgr.setup_interface = "wlan0"
    stack, _patches, _creds = _start_patches(
        mgr, monkeypatch, tmp_path, control_ok=False
    )
    with stack, pytest.raises(sa.NetworkError, match="Failed to start Setup AP"):
        await mgr._start_setup_ap_internal(force_for_wifi_config=True)
    assert mgr.ap_info.status == sa.APStatus.ERROR
    assert fake_db.store[mgr.setup_ap_info_key]["status"] == "error"


@pytest.mark.parametrize(
    ("denied", "attempts"),
    [
        ("starting", []),
        ("setup_request", []),
        ("setup_challenge", []),
        ("running", ["start", "stop"]),
    ],
)
async def test_internal_start_requires_storage_acknowledgements(
    mgr, fake_db, monkeypatch, tmp_path, denied, attempts
):
    mgr.setup_interface = "wlan0"
    stack, patches, _creds = _start_patches(mgr, monkeypatch, tmp_path)
    store_set = fake_db.set

    async def set_record(key, value, **kwargs):
        if key.partition(":")[0] == denied or value.get("status") == denied:
            return False
        return await store_set(key, value, **kwargs)

    with stack, patch.object(fake_db, "set", side_effect=set_record):
        with pytest.raises(sa.NetworkError, match="write not acknowledged"):
            await mgr._start_setup_ap_internal()
    assert [
        call.args[0] for call in patches["_execute_ap_control"].await_args_list
    ] == attempts
    patches["_start_setup_listeners"].assert_not_awaited()
    assert mgr.ap_info.status is sa.APStatus.ERROR


async def test_internal_start_forced_for_wifi_config(
    mgr, fake_db, monkeypatch, tmp_path
):
    mgr.setup_interface = "wlan0"
    stack, patches, _creds = _start_patches(mgr, monkeypatch, tmp_path)
    patches["is_admin_configured"].return_value = True
    patches["_check_wifi_control_ready"].side_effect = None
    patches["_check_wifi_control_ready"].return_value = True
    with stack, patch("api.infrastructure.setup.pin_manager.setup_pin_manager", None):
        result = await mgr._start_setup_ap_internal(force_for_wifi_config=True)
        await mgr.monitor_task
    assert result["success"] is True
    assert mgr.pin_rotation_task is None


async def test_internal_start_requires_firewall_ack(
    mgr, fake_db, monkeypatch, tmp_path
):
    mgr.setup_interface = "wlan0"
    stack, patches, _creds = _start_patches(mgr, monkeypatch, tmp_path)
    patches["_install_setup_portal_firewall"].return_value = False
    store_set = fake_db.set
    writes = AsyncMock(side_effect=store_set)
    with stack, patch.object(fake_db, "set", writes):
        with pytest.raises(
            sa.NetworkError, match="firewall installation not acknowledged"
        ):
            await mgr._start_setup_ap_internal()
    statuses = [
        call.args[1]["status"]
        for call in writes.await_args_list
        if call.args[0] == mgr.setup_ap_info_key
    ]
    assert statuses == ["starting", "error"]
    assert [
        call.args[0] for call in patches["_execute_ap_control"].await_args_list
    ] == [
        "start",
        "stop",
    ]
    patches["_start_setup_listeners"].assert_not_awaited()


async def test_nft_apply_parts_paths(mgr):
    def bad():
        raise ValueError("bad iface")

    assert await mgr._nft_apply_parts("x", bad) is False
    with patch(f"{NFT}.apply_parts", AsyncMock(side_effect=RuntimeError("nft"))):
        assert await mgr._nft_apply_part("lan", lambda: {"input": []}) is False
    apply = AsyncMock()
    with patch(f"{NFT}.apply_parts", apply):
        assert await mgr._nft_apply_part("lan", lambda: {"input": ["r"]}) is True
    apply.assert_awaited_once_with({"lan": {"input": ["r"]}})


async def test_nft_delete_and_clear(mgr):
    with patch(f"{NFT}.delete_shell_stage1_rules", AsyncMock(return_value=3)):
        assert await mgr._nft_delete_shell_stage1(("t",)) == 3
    with patch(f"{NFT}.delete_shell_stage1_rules", AsyncMock(side_effect=OSError())):
        assert await mgr._nft_delete_shell_stage1(("t",)) == 0
    with patch(f"{NFT}.clear_parts", AsyncMock()) as clear:
        assert await mgr._nft_clear_parts("lan", "iface") is True
    clear.assert_awaited_once_with(("lan", "iface"))
    with patch(f"{NFT}.clear_parts", AsyncMock(side_effect=OSError())):
        assert await mgr._nft_clear_parts("lan") is False


async def test_nft_install_portal_isolated_and_bridged(mgr, monkeypatch, tmp_path):
    mgr.setup_ap_mode = "isolated"
    mgr.setup_interface = "wlan0"
    lan_file = tmp_path / "lan-iface"
    lan_file.write_text("eth1\n")
    values = {
        "SETUP_AP_LAN_IFACE_FILE": str(lan_file),
        "BRIDGE_LAN": "br-lan",
        "ROUTER_IP": "192.168.1.1",
        "CERT_PROBE_PORT": "8444",
    }
    monkeypatch.setattr(sa, "_get_system_value", lambda k, d=None, *a: values.get(k, d))
    apply = AsyncMock()
    with (
        patch(f"{NFT}.apply_parts", apply),
        patch(f"{NFT}.setup_mode_rules_present", AsyncMock(return_value=False)),
    ):
        assert await mgr._nft_install_setup_portal_firewall() is True
    applied = [list(c.args[0].keys()) for c in apply.await_args_list]
    assert applied == [["iface", "routed", "lan", "lanpermit"]]
    routed = apply.await_args.args[0]["routed"]
    assert any("eth1" in rule for rules in routed.values() for rule in rules)

    apply.reset_mock()
    mgr.setup_interface = None
    with (
        patch(f"{NFT}.apply_parts", apply),
        patch(f"{NFT}.setup_mode_rules_present", AsyncMock(return_value=True)),
    ):
        assert await mgr._nft_install_setup_portal_firewall() is False
    apply.assert_not_awaited()

    values["BRIDGE_LAN"] = ""
    with patch(f"{NFT}.apply_parts", apply):
        assert await mgr._nft_install_setup_portal_firewall() is False
    apply.assert_not_awaited()

    values["BRIDGE_LAN"] = "br-lan"
    mgr.setup_ap_mode = "bridged"
    with (
        patch(f"{NFT}.apply_parts", apply),
        patch(f"{NFT}.setup_mode_rules_present", AsyncMock(side_effect=OSError())),
    ):
        assert await mgr._nft_install_setup_portal_firewall() is True
    assert list(apply.await_args.args[0].keys()) == ["lan", "lanpermit"]


async def test_nft_portal_kernel_failure_rejects_full_install(mgr):
    mgr.setup_ap_mode = "isolated"
    mgr.setup_interface = "wlan0"
    apply = AsyncMock(side_effect=OSError("kernel rejected transaction"))
    with (
        patch(f"{NFT}.apply_parts", apply),
        patch(f"{NFT}.setup_mode_rules_present", AsyncMock(return_value=False)),
    ):
        assert await mgr._nft_install_setup_portal_firewall() is False
    apply.assert_awaited_once()
    assert set(apply.await_args.args[0]) == {"iface", "routed", "lan", "lanpermit"}


def test_nft_read_lan_setup_iface(monkeypatch, tmp_path):
    missing = tmp_path / "missing"
    monkeypatch.setattr(sa, "_get_system_value", lambda k, d=None, *a: str(missing))
    assert sa.SetupAPManager._nft_read_lan_setup_iface() is None
    missing.write_text("  \n")
    assert sa.SetupAPManager._nft_read_lan_setup_iface() is None


async def test_nft_refresh_zone_dispatch(mgr):
    with patch.object(mgr, "is_admin_configured", AsyncMock(return_value=False)):
        assert await mgr._nft_refresh_zone_dispatch() is False
    zm = SimpleNamespace(_firewall_svc=None)
    with (
        patch.object(mgr, "is_admin_configured", AsyncMock(return_value=True)),
        patch("api.network.zones.zone_manager", zm),
    ):
        assert await mgr._nft_refresh_zone_dispatch() is False
    svc = MagicMock()
    svc.nft_refresh_shared_chains = AsyncMock()
    with (
        patch.object(mgr, "is_admin_configured", AsyncMock(return_value=True)),
        patch("api.network.zones.zone_manager", SimpleNamespace(_firewall_svc=svc)),
    ):
        assert await mgr._nft_refresh_zone_dispatch() is True
    svc.nft_refresh_shared_chains = AsyncMock(side_effect=RuntimeError())
    with (
        patch.object(mgr, "is_admin_configured", AsyncMock(return_value=True)),
        patch("api.network.zones.zone_manager", SimpleNamespace(_firewall_svc=svc)),
    ):
        assert await mgr._nft_refresh_zone_dispatch() is False


async def test_nft_stop_firewall_and_finalize_sweep(mgr):
    mgr._lan_setup_interface = "eth1"
    clear = AsyncMock(return_value=True)
    delete = AsyncMock(return_value=2)
    refresh = AsyncMock(return_value=True)
    with (
        patch.object(mgr, "_nft_clear_parts", clear),
        patch.object(mgr, "_nft_delete_shell_stage1", delete),
        patch.object(mgr, "_nft_refresh_zone_dispatch", refresh),
        patch(
            "api.network.captive_portal.setup_https_grant.flush_grant_set",
            AsyncMock(side_effect=OSError()),
        ),
    ):
        await mgr._nft_stop_setup_ap_firewall()
    assert clear.await_args.args == sa.setup_ap_nft.PARTS
    delete.assert_awaited_once_with(sa.setup_ap_nft.STOP_SHELL_TAGS)
    assert mgr._lan_setup_interface is None

    listing = AsyncMock(side_effect=[[1, 2], OSError("x")] + [[3]] * 20)
    with (
        patch.object(sa.setup_ap_nft.nft, "list_chain", listing),
        patch.object(mgr, "_nft_clear_parts", clear),
        patch.object(mgr, "_nft_delete_shell_stage1", delete),
        patch.object(mgr, "_nft_refresh_zone_dispatch", refresh),
    ):
        held = await mgr._nft_finalize_sweep()
    hooks = sum(
        len(sa.setup_ap_nft.part_hooks(p)) for p in ("lan", "lanpermit", "iface")
    )
    assert held == 2 + (hooks - 2) + 2


async def test_ap_status_stopped_and_loaded(mgr, fake_db):
    assert (await mgr.get_ap_status())["status"] == "stopped"
    fake_db.store[mgr.setup_ap_info_key] = _info(
        started_at=datetime(2026, 1, 1, tzinfo=UTC)
    ).to_dict()
    status = await mgr.get_ap_status()
    assert status["active"] is True
    assert status["started_at"] == "2026-01-01T00:00:00+00:00"
    assert status["expires_at"] is None


@pytest.mark.parametrize(
    "admin, wifi, expired",
    [(True, True, True), (True, False, False), (False, False, False)],
)
async def test_ap_status_expiry_honours_both_gates(mgr, fake_db, admin, wifi, expired):
    mgr.ap_info = _info(expires_at=datetime.now(UTC) - timedelta(minutes=1))
    stop = AsyncMock()
    with (
        patch.object(mgr, "is_admin_configured", AsyncMock(return_value=admin)),
        patch.object(mgr, "is_main_wifi_configured", AsyncMock(return_value=wifi)),
        patch.object(mgr, "stop_setup_ap", stop),
    ):
        status = await mgr.get_ap_status()
    if expired:
        assert status["status"] == "expired"
        stop.assert_awaited_once_with(reason="timeout")
    else:
        assert status["active"] is True
        assert mgr.ap_info.expires_at is None
        stop.assert_not_awaited()


async def test_ap_status_error(mgr):
    from _cov_wireless_helpers import RaisingDb

    with patch(f"{SA}.db", RaisingDb()):
        status = await mgr.get_ap_status()
    assert status["status"] == "error"


async def test_create_hostapd_config_content(mgr, monkeypatch):
    mgr.setup_interface = "wlan0"
    mgr.ap_info = _info(channel=11)
    values = {"BRIDGE_LAN": "br-lan", "WIFI_COUNTRY": "DE"}
    monkeypatch.setattr(sa, "_get_system_value", lambda k, d=None, *a: values.get(k, d))
    write = AsyncMock()
    with patch(f"{SA}.priv_write_async", write):
        await mgr._create_hostapd_config("GadNet-Setup-XY", "PASSWORD123")
    text = write.await_args.args[1].decode()
    assert write.await_args.args[0] == str(mgr.hostapd_config_path)
    assert write.await_args.kwargs["mode"] == "600"
    for needle in (
        "interface=wlan0\nbridge=br-lan\n",
        "ssid=GadNet-Setup-XY\n",
        "country_code=DE\n",
        "channel=11\n",
        "wpa_passphrase=PASSWORD123\n",
        "ieee80211w=1\n",
    ):
        assert needle in text

    mgr.setup_ap_mode = "isolated"
    mgr.ap_info = None
    with patch(f"{SA}.priv_write_async", write):
        await mgr._create_hostapd_config("S", "P")
    text = write.await_args.args[1].decode()
    assert "bridge=" not in text and "channel=6\n" in text

    with (
        patch(f"{SA}.priv_write_async", AsyncMock(side_effect=OSError("ro"))),
        pytest.raises(sa.NetworkError),
    ):
        await mgr._create_hostapd_config("S", "P")


async def test_create_dnsmasq_config_records_lan_iface(mgr):
    with patch.object(
        mgr, "_detect_lan_setup_interface", AsyncMock(return_value="eth1")
    ):
        await mgr._create_dnsmasq_config()
    assert mgr._lan_setup_interface == "eth1"


@pytest.fixture
def script(mgr):
    mgr.scripts_dir.mkdir(exist_ok=True)
    path = mgr.scripts_dir / "setup-ap-control.sh"
    path.write_text("#!/bin/sh\n")
    return path


async def test_ap_control_missing_script(mgr):
    assert await mgr._execute_ap_control("start", "S", "P") is False


async def test_ap_control_start_passes_password_by_env(mgr, script):
    mgr.setup_interface = "wlan0"
    runner_calls = []

    async def fake_run(cmd, timeout=None, env=None):
        runner_calls.append((cmd, env))
        return 0, b"ok", b""

    with patch(f"{SA}.run_command_with_timeout", fake_run):
        assert await mgr._execute_ap_control("start", "SSID", "secretpw") is True
    cmd, env = runner_calls[0]
    assert cmd == ["doas", str(script), "start", "SSID"]
    assert "secretpw" not in " ".join(cmd)
    assert env["SETUP_AP_PASSWORD"] == "secretpw"
    assert env["SETUP_AP_INTERFACE"] == "wlan0"


@pytest.mark.parametrize(
    "stderr",
    [
        b"Operation not permitted",
        b"hostapd: command not found",
        b"interface wlan9 missing",
        b"",
    ],
)
async def test_ap_control_failure_diagnostics(mgr, script, stderr):
    runner = Runner(default=(1, b"partial output", stderr))
    with patch(f"{SA}.run_command_with_timeout", runner):
        assert await mgr._execute_ap_control("stop") is False
    assert runner.calls[0][-1] == "stop"


async def test_ap_control_timeout_and_error(mgr, script):
    with patch(f"{SA}.run_command_with_timeout", Runner([("doas", TimeoutError())])):
        assert await mgr._execute_ap_control("stop") is False
    with patch(f"{SA}.run_command_with_timeout", Runner([("doas", RuntimeError())])):
        assert await mgr._execute_ap_control("stop") is False


async def test_boot_display_after_stage2(mgr, monkeypatch, tmp_path):
    marker = tmp_path / "first-boot-completed"
    real = Path
    monkeypatch.setattr(
        sa,
        "Path",
        lambda p: marker if str(p) == "/etc/gadnet/.first-boot-completed" else real(p),
    )
    wifi = AsyncMock()
    error = AsyncMock()

    async def sleep_then_mark(_s):
        marker.write_text("done")

    with (
        patch.object(mgr, "_notify_boot_display_wifi", wifi),
        patch.object(mgr, "_notify_boot_display_error", error),
        patch(f"{SA}.asyncio.sleep", sleep_then_mark),
    ):
        await mgr._notify_boot_display_wifi_after_stage2("S", "P")
    wifi.assert_awaited_once_with("S", "P")
    error.assert_not_awaited()

    marker.unlink()
    clock = iter([0.0, 0.0, 99999.0])
    with (
        patch.object(mgr, "_notify_boot_display_wifi", wifi),
        patch.object(mgr, "_notify_boot_display_error", error),
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
        patch(f"{SA}.time.monotonic", lambda: next(clock)),
    ):
        await mgr._notify_boot_display_wifi_after_stage2("S", "P")
    assert error.await_args.kwargs["code"] == "stage2_incomplete"


class FifoOs:

    def __init__(self, exists=True, opens=()):
        self.writes: list[bytes] = []
        self._opens = list(opens)
        self._exists = exists

    def proxy(self):
        def fake_open(path, flags):
            outcome = self._opens.pop(0) if self._opens else 7
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        return OsProxy(
            exists=lambda p: self._exists,
            open=fake_open,
            write=lambda fd, data: self.writes.append(data),
            close=lambda fd: None,
            O_NONBLOCK=0,
        )


async def test_boot_display_error_frame(mgr, monkeypatch):
    fifo = FifoOs(opens=[OSError(errno.ENXIO, "no reader"), 7])
    monkeypatch.setattr(sa, "os", fifo.proxy())
    with patch(f"{SA}.asyncio.sleep", AsyncMock()):
        await mgr._notify_boot_display_error("c:1", "ph:x", "line1\nline2")
    assert fifo.writes == [b"ERROR:c_1:ph_x:line1 line2\n"]

    fifo = FifoOs(opens=[OSError(errno.EPIPE, "broken")])
    monkeypatch.setattr(sa, "os", fifo.proxy())
    await mgr._notify_boot_display_error("c", "p", "r")
    assert fifo.writes == []

    fifo = FifoOs(exists=False)
    monkeypatch.setattr(sa, "os", fifo.proxy())
    await mgr._notify_boot_display_error("c", "p", "r")
    assert fifo.writes == []


async def test_boot_display_wifi_frame(mgr, monkeypatch):
    fifo = FifoOs(opens=[OSError(errno.ENXIO, "x"), 7])
    monkeypatch.setattr(sa, "os", fifo.proxy())
    with patch(f"{SA}.asyncio.sleep", AsyncMock()):
        await mgr._notify_boot_display_wifi("SSID", "PW")
    assert fifo.writes == [b"WIFI:SSID:PW\n"]

    fifo = FifoOs(opens=[OSError(errno.EACCES, "denied")])
    monkeypatch.setattr(sa, "os", fifo.proxy())
    await mgr._notify_boot_display_wifi("SSID", "PW")
    assert fifo.writes == []

    fifo = FifoOs(opens=[OSError(errno.EIO, "io")] * 5)
    monkeypatch.setattr(sa, "os", fifo.proxy())
    await mgr._notify_boot_display_wifi("SSID", "PW")
    assert fifo.writes == []

    fifo = FifoOs(exists=False)
    monkeypatch.setattr(sa, "os", fifo.proxy())
    await mgr._notify_boot_display_wifi("SSID", "PW")
    assert fifo.writes == []


@pytest.mark.parametrize(
    "http_ok, probe",
    [
        (True, AsyncMock(return_value=True)),
        (False, AsyncMock(return_value=False)),
        (True, AsyncMock(side_effect=OSError("probe"))),
    ],
)
async def test_start_setup_listeners(mgr, http_ok, probe):
    http = AsyncMock(return_value=http_ok)
    with (
        patch(
            "api.network.captive_portal.server_manager.start_http_server_for_setup",
            http,
        ),
        patch(
            "api.registration.certificate.tls_probe.start_tls_probe_for_setup", probe
        ),
    ):
        await mgr._start_setup_listeners()
    http.assert_awaited_once()
    probe.assert_awaited_once()


async def test_start_setup_listeners_http_crash(mgr):
    probe = AsyncMock()
    with (
        patch(
            "api.network.captive_portal.server_manager.start_http_server_for_setup",
            AsyncMock(side_effect=OSError("bind")),
        ),
        patch(
            "api.registration.certificate.tls_probe.start_tls_probe_for_setup", probe
        ),
    ):
        await mgr._start_setup_listeners()
    probe.assert_not_awaited()


async def test_monitor_stops_ap_when_both_gates_pass(mgr):
    await mgr._monitor_ap_timeout()
    mgr.ap_info = _info()
    stop = AsyncMock()
    with (
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
        patch.object(
            mgr, "is_admin_configured", AsyncMock(side_effect=[False, True, True])
        ),
        patch.object(
            mgr, "is_main_wifi_configured", AsyncMock(side_effect=[False, True])
        ),
        patch.object(mgr, "stop_setup_ap", stop),
    ):
        await mgr._monitor_ap_timeout()
    stop.assert_awaited_once_with(reason="setup_complete")


async def test_monitor_exits_on_stop_and_errors(mgr):
    mgr.ap_info = _info(status=sa.APStatus.STOPPING)
    check = AsyncMock()
    with (
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
        patch.object(mgr, "is_admin_configured", check),
    ):
        await mgr._monitor_ap_timeout()
    check.assert_not_awaited()

    mgr.ap_info = _info()

    async def drop_info(_s):
        mgr.ap_info = None

    with patch(f"{SA}.asyncio.sleep", drop_info):
        await mgr._monitor_ap_timeout()
    assert mgr.ap_info is None

    mgr.ap_info = _info()
    with patch(f"{SA}.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError())):
        await mgr._monitor_ap_timeout()
    with patch(f"{SA}.asyncio.sleep", AsyncMock(side_effect=RuntimeError())):
        await mgr._monitor_ap_timeout()
    assert mgr.ap_info is not None
