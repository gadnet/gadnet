from __future__ import annotations

import asyncio
import contextlib
import importlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import FakeDb, build_setup_manager

sa = importlib.import_module("api.network.wireless.setup_ap")
SA = "api.network.wireless.setup_ap"
GRANT = "api.network.captive_portal.setup_https_grant"
SERVER = "api.network.captive_portal.server_manager"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    m = build_setup_manager(tmp_path, monkeypatch)
    values = {
        "BRIDGE_LAN": "br-lan",
        "ROUTER_IP": "192.168.1.1",
        "CERT_PROBE_PORT": "8444",
    }
    monkeypatch.setattr(sa, "_get_system_value", lambda k, d=None, *a: values.get(k, d))
    return m


@pytest.fixture
def iptables():
    with contextlib.nullcontext():
        yield


@pytest.fixture
def grants():
    with (patch(f"{GRANT}.flush_grant_set", AsyncMock()) as flush,):
        yield flush


async def test_install_portal_nft_delegates(mgr):
    nft = AsyncMock(side_effect=RuntimeError("nft down"))
    with (patch.object(mgr, "_nft_install_setup_portal_firewall", nft),):
        assert await mgr._install_setup_portal_firewall() is False
    nft.assert_awaited_once()


async def test_install_portal_unexpected_error_is_non_fatal(mgr, iptables):
    with patch.object(
        sa.SetupAPManager, "_setup_iface_rules_apply", side_effect=RuntimeError("x")
    ):
        await mgr._install_setup_portal_firewall()
    assert mgr.setup_interface is None


async def test_remove_iface_rules_paths(mgr):
    clear = AsyncMock(return_value=True)
    with (patch.object(mgr, "_nft_clear_parts", clear),):
        await mgr._remove_setup_iface_rules()
    clear.assert_awaited_once_with(sa.setup_ap_nft.PART_IFACE)

    with (patch(f"{SA}.run_command_with_timeout", AsyncMock()) as run,):
        await mgr._remove_setup_iface_rules()
    run.assert_not_awaited()


@pytest.mark.parametrize("reply", [True, False])
async def test_remove_post_registration_nft_requires_acknowledgment(mgr, reply):
    clear = AsyncMock(return_value=reply)
    with (patch.object(mgr, "_nft_clear_parts", clear),):
        if reply:
            await mgr.revoke_post_registration_internet()
        else:
            with pytest.raises(sa.NetworkError, match="Could not revoke"):
                await mgr.revoke_post_registration_internet()
    clear.assert_awaited_once_with(sa.setup_ap_nft.PART_POSTREG)


@pytest.fixture
def fake_db():
    fake = FakeDb()
    with patch(f"{SA}.db", fake):
        yield fake


def _info():
    return sa.SetupAPInfo(
        ssid="S", password="P", ip_address="192.168.1.1", status=sa.APStatus.RUNNING
    )


async def test_stop_refuses_before_admin(mgr):
    with patch.object(mgr, "is_admin_configured", AsyncMock(return_value=False)):
        assert await mgr.stop_setup_ap(reason="manual") is False
    with patch.object(mgr, "is_admin_configured", AsyncMock(side_effect=OSError())):
        assert await mgr.stop_setup_ap(reason="timeout") is False


async def test_stop_without_ap_info(mgr):
    assert await mgr.stop_setup_ap() is True


def _stop_patches(mgr, tmp_path, monkeypatch):
    creds = tmp_path / "creds.txt"
    creds.write_text("secret")
    real = Path
    monkeypatch.setattr(
        sa,
        "Path",
        lambda p: (
            creds if str(p) == "/etc/gadnet/setup-ap-credentials.txt" else real(p)
        ),
    )
    for name in ("setup-wifi-qr.png", "setup-url-qr.png"):
        (mgr.config_dir / name).write_bytes(b"png")
    http = MagicMock()
    http.is_running = True
    http.stop = AsyncMock()
    patches = {
        "_execute_ap_control": AsyncMock(return_value=True),
        "_stop_unified_pre_admin_dnsmasq": AsyncMock(return_value=True),
        "_cleanup_system_dnsmasq_captive_entries": AsyncMock(return_value=True),
        "_commit_lbu_or_defer": AsyncMock(),
        "_remove_setup_iface_rules": AsyncMock(),
        "revoke_post_registration_internet": AsyncMock(),
    }
    from contextlib import ExitStack

    stack = ExitStack()
    for name, value in patches.items():
        stack.enter_context(patch.object(mgr, name, value))
    stack.enter_context(patch(f"{SERVER}.http_server_manager", http))
    stack.enter_context(patch(f"{SERVER}.ensure_captive_http_listener", AsyncMock()))
    return stack, patches, creds, http


async def test_stop_nft_path_with_existing_marker(mgr, fake_db, tmp_path, monkeypatch):
    mgr.ap_info = _info()
    (mgr.config_dir / ".setup-complete").write_text("old")
    stack, patches, creds, http = _stop_patches(mgr, tmp_path, monkeypatch)
    creds.unlink()
    creds.mkdir()
    http.is_running = False
    nft_stop = AsyncMock()
    with (
        stack,
        patch.object(mgr, "_nft_stop_setup_ap_firewall", nft_stop),
    ):
        assert (
            await mgr.stop_setup_ap(reason="setup_complete", skip_state_notify=True)
            is True
        )
    nft_stop.assert_awaited_once()
    http.stop.assert_not_awaited()
    patches["_commit_lbu_or_defer"].assert_not_awaited()
    assert creds.is_dir()


async def test_stop_error_returns_false(mgr):
    mgr.ap_info = _info()
    from _cov_wireless_helpers import RaisingDb

    with patch(f"{SA}.db", RaisingDb()):
        assert await mgr.stop_setup_ap() is False


@pytest.mark.parametrize("handoff_confirmed", [True, False])
async def test_stop_persists_after_dns_handoff_attempt(
    mgr, fake_db, iptables, grants, tmp_path, monkeypatch, handoff_confirmed
):
    mgr.ap_info = _info()
    stack, _patches, creds, _http = _stop_patches(mgr, tmp_path, monkeypatch)
    events = []
    before_commit = ["pre-admin-dns-stop-attempted"]
    if handoff_confirmed:
        before_commit.append("main-dns-cleaned")

    async def stop_dns():
        assert (mgr.config_dir / ".setup-complete").is_file()
        assert not creds.exists()
        assert fake_db.store[mgr.setup_ap_info_key]["status"] == "stopped"
        events.append("pre-admin-dns-stop-attempted")
        return handoff_confirmed

    async def cleanup_dns():
        assert events == ["pre-admin-dns-stop-attempted"]
        events.append("main-dns-cleaned")
        return True

    async def commit(reason):
        assert events == before_commit
        events.append("committed")

    with (
        stack,
        patch(f"{SA}.run_command_with_timeout", AsyncMock(return_value=(1, b"", b""))),
        patch.object(mgr, "_stop_unified_pre_admin_dnsmasq", stop_dns),
        patch.object(mgr, "_cleanup_system_dnsmasq_captive_entries", cleanup_dns),
        patch.object(mgr, "_commit_lbu_or_defer", commit),
    ):
        assert await mgr.stop_setup_ap() is True
    assert events == [*before_commit, "committed"]


async def test_stop_filesystem_cleanup_does_not_block_loop(
    mgr, fake_db, tmp_path, monkeypatch
):
    import threading

    mgr.ap_info = _info()
    stack, patches, creds, http = _stop_patches(mgr, tmp_path, monkeypatch)
    started = threading.Event()
    release = threading.Event()
    real_cleanup = mgr._remove_setup_secrets

    def slow_cleanup():
        started.set()
        assert release.wait(5), "filesystem test was not released"
        real_cleanup()

    with (
        stack,
        patch.object(mgr, "_nft_stop_setup_ap_firewall", AsyncMock()),
        patch.object(mgr, "_remove_setup_secrets", slow_cleanup),
    ):
        task = asyncio.create_task(mgr.stop_setup_ap())
        try:
            async with asyncio.timeout(2):
                while not started.is_set():
                    await asyncio.sleep(0.01)
            assert not task.done()
        finally:
            release.set()
            assert await task is True


async def test_stop_drains_pin_task_created_while_monitor_is_cancelled(mgr):
    async def rotate():
        await asyncio.Future()

    async def monitor():
        try:
            await asyncio.Future()
        except asyncio.CancelledError:
            mgr.pin_rotation_task = asyncio.create_task(rotate())
            raise

    mgr.pin_rotation_task = None
    mgr.monitor_task = asyncio.create_task(monitor())
    await asyncio.sleep(0)
    await mgr._cancel_setup_ap_tasks()
    assert mgr.monitor_task.cancelled()
    assert mgr.pin_rotation_task is not None
    assert mgr.pin_rotation_task.cancelled()


@pytest.fixture
def stop_attempt(mgr, fake_db, tmp_path, monkeypatch):
    mgr.ap_info = _info()
    mgr.wifi_manager = SimpleNamespace(notify_ap_stopped=AsyncMock())
    stack, patches, creds, _http = _stop_patches(mgr, tmp_path, monkeypatch)
    callbacks = {
        "_remove_stopped_setup_firewall": AsyncMock(),
        "_reconcile_http_listener_after_setup": AsyncMock(),
        "_cancel_setup_ap_tasks": AsyncMock(),
        "_remove_setup_secrets": MagicMock(wraps=mgr._remove_setup_secrets),
        "_finalize_setup_dns": AsyncMock(),
    }
    for name, callback in callbacks.items():
        stack.enter_context(patch.object(mgr, name, callback))
    with stack:
        yield SimpleNamespace(
            control=patches["_execute_ap_control"],
            callbacks=callbacks,
            credentials=creds,
        )


@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_unconfirmed_stop_keeps_error_state_and_retry_material(
    mgr, fake_db, stop_attempt, ack, caplog
):
    original = mgr.ap_info
    stop_attempt.control.return_value = ack
    assert await mgr.stop_setup_ap(reason="admin_on_lan") is False
    assert mgr.ap_info is original
    assert mgr.ap_info.status is sa.APStatus.ERROR
    assert fake_db.store[mgr.setup_ap_info_key]["status"] == "error"
    assert stop_attempt.credentials.exists()
    assert (mgr.config_dir / "setup-wifi-qr.png").exists()
    stop_attempt.callbacks["_cancel_setup_ap_tasks"].assert_not_awaited()
    stop_attempt.callbacks["_remove_setup_secrets"].assert_not_called()
    stop_attempt.callbacks["_finalize_setup_dns"].assert_not_awaited()
    mgr.wifi_manager.notify_ap_stopped.assert_not_awaited()
    assert "Setup AP stopped successfully" not in caplog.text


async def test_stop_command_exception_keeps_error_state(mgr, fake_db, stop_attempt):
    stop_attempt.control.side_effect = OSError("AP control unavailable")
    assert await mgr.stop_setup_ap(reason="admin_on_lan") is False
    assert mgr.ap_info.status is sa.APStatus.ERROR
    assert fake_db.store[mgr.setup_ap_info_key]["status"] == "error"
    stop_attempt.callbacks["_remove_setup_secrets"].assert_not_called()
    mgr.wifi_manager.notify_ap_stopped.assert_not_awaited()


async def test_stop_retry_publishes_stopped_only_after_confirmed_control(
    mgr, fake_db, stop_attempt
):
    stop_attempt.control.side_effect = [False, True]
    assert await mgr.stop_setup_ap(reason="admin_on_lan") is False
    assert mgr.ap_info is not None
    assert stop_attempt.credentials.exists()
    assert await mgr.stop_setup_ap(reason="admin_on_lan") is True
    assert mgr.ap_info is None
    assert fake_db.store[mgr.setup_ap_info_key]["status"] == "stopped"
    assert not stop_attempt.credentials.exists()
    mgr.wifi_manager.notify_ap_stopped.assert_awaited_once_with("setup")
    stop_attempt.callbacks["_cancel_setup_ap_tasks"].assert_awaited_once()
    stop_attempt.callbacks["_finalize_setup_dns"].assert_awaited_once()


@pytest.mark.parametrize("error_write", [False, None, OSError("store down")])
async def test_stop_failure_survives_error_state_storage_failure(
    mgr, fake_db, stop_attempt, monkeypatch, error_write
):
    stop_attempt.control.return_value = False
    monkeypatch.setattr(fake_db, "set", AsyncMock(side_effect=[True, error_write]))
    assert await mgr.stop_setup_ap(reason="admin_on_lan") is False
    assert mgr.ap_info.status is sa.APStatus.ERROR
    stop_attempt.callbacks["_remove_setup_secrets"].assert_not_called()


async def test_cancelled_stop_retains_error_state_and_propagates(
    mgr, fake_db, stop_attempt
):
    stop_attempt.control.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        await mgr.stop_setup_ap(reason="admin_on_lan")
    assert mgr.ap_info.status is sa.APStatus.ERROR
    assert fake_db.store[mgr.setup_ap_info_key]["status"] == "error"
    assert stop_attempt.credentials.exists()
    stop_attempt.callbacks["_cancel_setup_ap_tasks"].assert_not_awaited()
    stop_attempt.callbacks["_remove_setup_secrets"].assert_not_called()
    mgr.wifi_manager.notify_ap_stopped.assert_not_awaited()
