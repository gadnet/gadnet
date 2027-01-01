from __future__ import annotations

import asyncio
import importlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_wireless_helpers import FakeDb, OsProxy, Runner, build_setup_manager

sa = importlib.import_module("api.network.wireless.setup_ap")
SA = "api.network.wireless.setup_ap"


class ZoneDb(FakeDb):
    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True

    async def scan(self, cursor=0, match="*", count=100):
        return 0, await self.keys(match)

    async def mget_primary(self, keys):
        return [self.store.get(key) for key in keys]

    async def delete_matching_primary(self, key, expected):
        if self.store.get(key) != expected:
            return self.store.get(key) is None
        self.store.pop(key)
        return True

    async def delete_confirmed(self, key):
        self.store.pop(key, None)
        return True


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    manager = build_setup_manager(tmp_path, monkeypatch)
    manager._dnsmasq_state_dir = tmp_path
    return manager


@pytest.fixture
def zdb(tmp_path, monkeypatch):
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    fake = ZoneDb()
    with patch(f"{SA}.db", fake):
        yield fake


@pytest.fixture
def audit():
    a = MagicMock()
    a.log_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", a):
        yield a


def _events(audit):
    return [c.kwargs["event_type"] for c in audit.log_security_event.await_args_list]


def map_paths(monkeypatch, mapping):
    real = Path

    def fake_path(p):
        return mapping.get(str(p), None) or real(p)

    monkeypatch.setattr(sa, "Path", fake_path)


def _zone_manager(topology):
    from api.network.zones.models import NetworkTopology

    zm = MagicMock()
    zm._initialized = True
    zm._topology = getattr(NetworkTopology, topology)
    zm.zones = {"isolation": SimpleNamespace(id="isolation")}
    zm._dhcp_svc.update_base_dnsmasq_for_flat_mode = AsyncMock(return_value=True)
    zm._dhcp_svc.configure_dhcp = AsyncMock()
    zm._dhcp_svc.release_and_remove_lease = AsyncMock()
    zm._create_default_zones = AsyncMock(return_value=True)
    zm.assign_device_to_zone = AsyncMock()
    return zm


async def test_zones_background_skips_when_locked(mgr, zdb, audit):
    zdb.store["setup:zones_creating"] = "123"
    await mgr._create_zones_background("alice")
    assert _events(audit) == ["zone_creation_duplicate_skipped"]


async def test_expired_zone_reservation_cannot_overlap_running_worker(mgr, zdb):
    started = asyncio.Event()
    finish = asyncio.Event()
    key = "setup:zones_creating"

    async def run_transition(*args, **kwargs):
        started.set()
        await finish.wait()

    with patch.object(
        mgr, "_run_zone_transition", AsyncMock(side_effect=run_transition)
    ) as run:
        first = asyncio.create_task(mgr._create_zones_background("alice"))
        try:
            await asyncio.wait_for(started.wait(), timeout=2)
            zdb.store.pop(key)
            newer_owner = await mgr.reserve_zone_transition()
            assert newer_owner
            await mgr._create_zones_background("alice", reservation=newer_owner)
            assert run.await_count == 1
            zdb.store[key] = "successor"
        finally:
            finish.set()
            await asyncio.wait_for(first, timeout=2)
    assert zdb.store[key] == "successor"


async def test_retry_worker_clears_markers_only_after_reservation(mgr, zdb):
    owner = await mgr.reserve_zone_transition()
    zdb.store["setup:zones_failed"] = {"error": "old"}
    zdb.store["setup:zones_ready"] = {"ready": True}
    with (
        patch("api.network.zones.zone_manager", _zone_manager("FLAT_NETWORK")),
        patch.object(mgr, "_sweep_setup_transition_firewall", AsyncMock()),
        patch.object(mgr, "_configure_post_admin_flat_zones", AsyncMock()),
    ):
        await mgr._create_zones_background("alice", reservation=owner)
    assert "setup:zones_failed" not in zdb.store
    assert zdb.store["setup:zones_ready"]["ready"] is True
    assert "setup:zones_creating" not in zdb.store


async def test_zones_background_flat_full_path(mgr, zdb, audit, monkeypatch):
    values = {
        "FLAT_ISOLATION_IP_START": "192.168.1.151",
        "FLAT_ISOLATION_IP_END": "192.168.1.250",
        "ROUTER_IP": "192.168.1.1",
    }
    monkeypatch.setattr(sa, "_get_system_value", lambda k, d=None, *a: values.get(k, d))
    zdb.store["dhcp_lease:aa:bb:cc:dd:ee:01"] = {"ip_address": "192.168.1.160"}
    zdb.store["dhcp_lease:aa:bb:cc:dd:ee:02"] = {"ip_address": "192.168.1.20"}
    zdb.store["dhcp_lease:aa:bb:cc:dd:ee:03"] = {"ip_address": "garbage"}
    zdb.store["dhcp_lease:aa:bb:cc:dd:ee:04"] = None
    binding = {
        "source": "admin_enrollment_finalize",
        "username": "alice",
        "zone": "admin",
    }
    zdb.store["mac_cert_binding:11:22:33:44:55:66"] = binding
    zdb.store["device_info:11:22:33:44:55:66"] = {"hostname": "Pixel"}
    zdb.store["mac_cert_binding:22:22:22:22:22:22"] = binding
    zdb.store["device_info:22:22:22:22:22:22"] = {"zone": "admin"}
    zdb.store["mac_cert_binding:33:33:33:33:33:33"] = dict(binding, username="bob")
    zdb.store["mac_cert_binding:44:44:44:44:44:44"] = "not-a-dict"
    zm = _zone_manager("FLAT_NETWORK")
    cert_binding = MagicMock()
    cert_binding.cleanup_stale_admin_static_conf = AsyncMock()
    with (
        patch("api.network.zones.zone_manager", zm),
        patch(
            "api.network.captive_portal.setup_https_grant.flush_grant_set", AsyncMock()
        ) as flush,
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager", cert_binding
        ),
    ):
        await mgr._create_zones_background("alice")
    flush.assert_awaited_once()
    zm._dhcp_svc.update_base_dnsmasq_for_flat_mode.assert_awaited_once_with(
        admin_configured=True, apply=False
    )
    zm._create_default_zones.assert_awaited_once_with(require_dnsmasq_restart=True)
    zm._dhcp_svc.configure_dhcp.assert_awaited_once()
    assert zm._dhcp_svc.configure_dhcp.await_args.kwargs["skip_restart"] is True
    zm._dhcp_svc.release_and_remove_lease.assert_awaited_once_with(
        "aa:bb:cc:dd:ee:01", lease_ip_hint="192.168.1.160"
    )
    zm.assign_device_to_zone.assert_awaited_once()
    kwargs = zm.assign_device_to_zone.await_args.kwargs
    assert kwargs["device_mac"] == "11:22:33:44:55:66"
    assert kwargs["device_name"] == "Pixel"
    assert zdb.store["setup:zones_ready"]["ready"] is True
    assert "setup:zones_creating" not in zdb.store
    assert _events(audit) == [
        "zone_creation_started",
        "admin_device_zone_assigned",
        "zone_creation_completed",
    ]


async def test_zones_background_flat_with_step_failures(mgr, zdb, audit):
    zm = _zone_manager("FLAT_NETWORK")
    zm.assign_device_to_zone = AsyncMock(side_effect=RuntimeError("assign"))
    zdb.store["mac_cert_binding:11:22:33:44:55:66"] = {
        "source": "admin_enrollment_finalize",
        "username": "alice",
        "zone": "admin",
    }
    audit.log_security_event.side_effect = RuntimeError("audit down")
    cert_binding = MagicMock()
    cert_binding.cleanup_stale_admin_static_conf = AsyncMock(side_effect=OSError())
    with (
        patch("api.network.zones.zone_manager", zm),
        patch.object(mgr, "_nft_finalize_sweep", AsyncMock(side_effect=RuntimeError())),
        patch(
            "api.certificates.network.ip_binding.cert_ip_binding_manager", cert_binding
        ),
    ):
        await mgr._create_zones_background("alice")
    zm._create_default_zones.assert_awaited_once()
    assert zdb.store["setup:zones_ready"]["ready"] is True


async def test_zones_background_failure_writes_sentinel(mgr, zdb, audit):
    zm = _zone_manager("FLAT_NETWORK")
    zm._dhcp_svc.update_base_dnsmasq_for_flat_mode = AsyncMock(
        side_effect=RuntimeError("dnsmasq broke")
    )
    with (
        patch("api.network.zones.zone_manager", zm),
        patch.object(mgr, "_nft_finalize_sweep", AsyncMock(return_value=0)),
        patch(
            "api.network.captive_portal.setup_https_grant.flush_grant_set", AsyncMock()
        ),
    ):
        await mgr._create_zones_background("alice")
    assert zdb.store["setup:zones_failed"]["error"] == "dnsmasq broke"
    assert "setup:zones_creating" not in zdb.store
    assert _events(audit)[-1] == "zone_creation_failed"


@pytest.mark.parametrize(
    ("failed_step", "message"),
    [
        ("topology", "Zone topology is unavailable"),
        ("base", "Post-admin base DHCP profile was not prepared"),
        ("isolation", "isolation.conf write failed"),
        ("restart", "dnsmasq restart failed"),
        ("defaults", "Default zone configuration was not applied"),
        ("ready", "Zone readiness write was not acknowledged"),
    ],
)
async def test_zones_background_does_not_report_unconfirmed_readiness(
    mgr, zdb, audit, failed_step, message
):
    zm = _zone_manager("FLAT_NETWORK")
    if failed_step == "topology":
        zm._initialized = False
    if failed_step == "base":
        zm._dhcp_svc.update_base_dnsmasq_for_flat_mode.return_value = False
    if failed_step == "isolation":
        zm._dhcp_svc.configure_dhcp.side_effect = OSError(message)
    if failed_step == "restart":
        zm._create_default_zones.side_effect = RuntimeError(message)
    if failed_step == "defaults":
        zm._create_default_zones.return_value = False
    set_record = zdb.set

    async def store(key, value, **kwargs):
        if failed_step == "ready" and key == "setup:zones_ready":
            return False
        return await set_record(key, value, **kwargs)

    with (
        patch("api.network.zones.zone_manager", zm),
        patch.object(mgr, "_sweep_setup_transition_firewall", AsyncMock()),
        patch.object(mgr, "_cleanup_setup_static_config", AsyncMock()),
        patch.object(zdb, "set", side_effect=store),
    ):
        await mgr._create_zones_background("alice")
    assert "setup:zones_ready" not in zdb.store
    assert zdb.store["setup:zones_failed"]["error"].startswith(message)
    assert _events(audit)[-1] == "zone_creation_failed"


async def test_zones_background_non_flat_topology(mgr, zdb, audit):
    zm = _zone_manager("VLAN_MANAGED")
    with (
        patch("api.network.zones.zone_manager", zm),
        patch.object(mgr, "_nft_finalize_sweep", AsyncMock(return_value=0)),
        patch(
            "api.network.captive_portal.setup_https_grant.flush_grant_set", AsyncMock()
        ),
    ):
        await mgr._create_zones_background("alice")
    zm._create_default_zones.assert_not_awaited()
    assert "setup:zones_ready" not in zdb.store
    assert _events(audit)[-1] == "zone_creation_completed"


async def test_post_registration_dev_mode_noop(mgr):
    assert await mgr.enable_post_registration_internet() is True


async def test_post_registration_bridged_nft_and_errors(mgr, audit):
    mgr._skip_system_ops = False
    runner = Runner()
    with (
        patch(f"{SA}.run_command_with_timeout", runner),
        patch.object(mgr, "_detect_wan_interface", AsyncMock(return_value="eth0")),
    ):
        assert await mgr.enable_post_registration_internet() is True
    assert not runner.ran("FORWARD")

    apply_part = AsyncMock(return_value=False)
    with (
        patch.object(mgr, "_detect_wan_interface", AsyncMock(return_value="eth0")),
        patch.object(mgr, "_nft_apply_part", apply_part),
    ):
        assert await mgr.enable_post_registration_internet() is False
    assert apply_part.await_args.args[0] == sa.setup_ap_nft.PART_POSTREG

    with patch.object(mgr, "_detect_wan_interface", AsyncMock(return_value=None)):
        assert await mgr.enable_post_registration_internet() is False
    with patch.object(mgr, "_detect_wan_interface", AsyncMock(side_effect=OSError())):
        assert await mgr.enable_post_registration_internet() is False


async def test_detect_lan_ip(mgr):
    assert await mgr._detect_lan_ip() is None
    mgr._skip_system_ops = False
    runner = Runner(
        [
            ("br-lan", OSError("x")),
            ("eth1", (0, b"2: eth1\n    inet 192.0.2.9/24 brd x\n", b"")),
        ]
    )
    with patch(f"{SA}.run_command_with_timeout", runner):
        assert await mgr._detect_lan_ip() == "192.0.2.9"
    with patch(f"{SA}.run_command_with_timeout", Runner(default=(1, b"", b""))):
        assert await mgr._detect_lan_ip() is None


async def test_read_pidfile_via_doas(tmp_path):
    missing = str(tmp_path / "nope.pid")
    with patch(f"{SA}.run_command_with_timeout", Runner(default=(0, b"77\n", b""))):
        assert await sa.SetupAPManager._read_pidfile(missing) == 77
    with patch(f"{SA}.run_command_with_timeout", Runner(default=(0, b"abc", b""))):
        assert await sa.SetupAPManager._read_pidfile(missing) is None
    with patch(f"{SA}.run_command_with_timeout", Runner([("cat", OSError())])):
        assert await sa.SetupAPManager._read_pidfile(missing) is None


async def test_reconcile_captive_dns_state(mgr, monkeypatch, tmp_path):
    assert await mgr.reconcile_captive_dns_state() is True
    mgr._skip_system_ops = False
    conf = tmp_path / "dnsmasq.conf"
    map_paths(
        monkeypatch,
        {
            "/etc/dnsmasq.conf": conf,
            "/var/run/dnsmasq-gadnet-setup.pid": tmp_path / "setup.pid",
            "/etc/dnsmasq-gadnet-setup.conf": tmp_path / "setup.conf",
        },
    )
    cleanup = AsyncMock(return_value=True)
    with (
        patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
        ),
        patch.object(mgr, "_cleanup_system_dnsmasq_captive_entries", cleanup),
    ):
        assert await mgr.reconcile_captive_dns_state() is True
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch.object(mgr, "_cleanup_system_dnsmasq_captive_entries", cleanup),
    ):
        assert await mgr.reconcile_captive_dns_state() is True
        conf.write_text("server=1.1.1.1\n")
        assert await mgr.reconcile_captive_dns_state() is True
        conf.write_text("address=/captive.apple.com/192.168.1.1\n")
        assert await mgr.reconcile_captive_dns_state() is True
    assert cleanup.await_count == 3
    with patch(
        "api.core.admin_state.is_admin_configured", AsyncMock(side_effect=OSError())
    ):
        assert await mgr.reconcile_captive_dns_state() is False


CAPTIVE_CONF = (
    "interface=br-lan\n"
    "# Captive portal detection domains - SETUP MODE\n"
    "address=/captive.apple.com/192.168.1.1\n"
    "dhcp-option-force=114,http://192.168.1.1/captive\n"
    "address=/ocsp.digicert.com/\n"
    "server=127.0.0.1#5354\n"
)


@pytest.fixture
def scrub(mgr, monkeypatch, tmp_path):
    mgr._skip_system_ops = False
    conf = tmp_path / "dnsmasq.conf"
    conf.write_text(CAPTIVE_CONF)
    map_paths(
        monkeypatch,
        {
            "/etc/dnsmasq.conf": conf,
            "/var/run/dnsmasq-gadnet-setup.pid": tmp_path / "setup.pid",
            "/etc/dnsmasq-gadnet-setup.conf": tmp_path / "setup.conf",
        },
    )
    return conf


async def test_scrub_dev_mode_and_missing_file(mgr, monkeypatch, tmp_path):
    assert await mgr._cleanup_system_dnsmasq_captive_entries() is True
    mgr._skip_system_ops = False
    map_paths(monkeypatch, {"/etc/dnsmasq.conf": tmp_path / "missing"})
    assert await mgr._cleanup_system_dnsmasq_captive_entries() is True


async def test_scrub_writes_clean_config_and_restarts(mgr, scrub, audit):
    write = AsyncMock()
    runner = Runner()
    with (
        patch(f"{SA}.priv_write_async", write),
        patch(f"{SA}.run_command_with_timeout", runner),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(side_effect=[100, 200])),
    ):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is True
    written = write.await_args.args[1].decode()
    assert written == "interface=br-lan\nserver=127.0.0.1#5354\n"
    assert runner.calls == [
        ["doas", "/sbin/rc-service", "dnsmasq", "restart"],
        ["doas", "/sbin/rc-service", "dnsmasq", "status"],
    ]
    assert _events(audit) == ["captive_dns_entries_cleaned"]


async def test_scrub_already_clean_skips_restart(mgr, scrub):
    scrub.write_text("interface=br-lan\n")
    runner = Runner()
    with patch(f"{SA}.run_command_with_timeout", runner):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is True
    assert runner.calls == []


async def test_scrub_write_failure(mgr, scrub):
    with patch(f"{SA}.priv_write_async", AsyncMock(side_effect=OSError("ro"))):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is False


async def test_scrub_restart_recovery_targets_only_original_pid(mgr, scrub, audit):
    runner = Runner([("dnsmasq restart", (1, b"", b"already running"))])
    live = AsyncMock(side_effect=[True] * 9 + [False])
    ensured = AsyncMock(return_value=True)
    terminate = AsyncMock()
    with (
        patch(f"{SA}.priv_write_async", AsyncMock()),
        patch(f"{SA}.run_command_with_timeout", runner),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(side_effect=[100, 100])),
        patch.object(mgr, "_is_main_dnsmasq_process", live),
        patch.object(mgr, "_ensure_main_dnsmasq_running_locked", ensured),
        patch(f"{SA}.priv_kill_async", terminate),
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
    ):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is True
    assert runner.ran("dnsmasq stop")
    assert not runner.ran("killall")
    terminate.assert_awaited_once_with(100, timeout=5.0)
    assert all(call.args == (100,) for call in live.await_args_list)
    ensured.assert_awaited_once()
    assert _events(audit) == ["captive_dns_entries_cleaned"]


async def test_scrub_unreplaced_pid_reports_failure(mgr, scrub, audit):
    with (
        patch(f"{SA}.priv_write_async", AsyncMock()),
        patch(f"{SA}.run_command_with_timeout", Runner()),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(side_effect=[5, 5])),
        patch.object(mgr, "_is_main_dnsmasq_process", AsyncMock(return_value=True)),
        patch.object(mgr, "_ensure_main_dnsmasq_running_locked", AsyncMock()) as ensure,
        patch(f"{SA}.priv_kill_async", AsyncMock()),
        patch(f"{SA}.asyncio.sleep", AsyncMock()),
    ):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is False
    ensure.assert_not_awaited()
    assert audit.log_security_event.await_count == 0
    assert mgr._captive_dns_pending_path().exists()


async def test_scrub_requires_supervision_even_with_new_pid(mgr, scrub, audit):
    run = Runner([("dnsmasq status", (3, b"", b""))])
    with (
        patch(f"{SA}.priv_write_async", AsyncMock()),
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(side_effect=[100, 200])),
    ):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is False
    assert not run.ran("dnsmasq stop")
    assert mgr._captive_dns_pending_path().exists()
    assert audit.log_security_event.await_count == 0


async def test_scrub_retries_after_config_is_clean(mgr, scrub, audit):
    import copy

    pending = mgr._captive_dns_pending_path()

    async def write_config(_path, data, **_kwargs):
        assert pending.exists()
        scrub.write_bytes(data)

    write = AsyncMock(side_effect=write_config)
    with (
        patch(f"{SA}.priv_write_async", write),
        patch(f"{SA}.run_command_with_timeout", Runner()),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(side_effect=[5, None])),
    ):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is False
    assert pending.exists()
    assert "captive.apple.com" not in scrub.read_text()
    assert audit.log_security_event.await_count == 0

    reopened = copy.copy(mgr)
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
        patch(f"{SA}.priv_write_async", write),
        patch(f"{SA}.run_command_with_timeout", Runner()),
        patch.object(reopened, "_main_dnsmasq_pid", AsyncMock(side_effect=[5, 6])),
    ):
        assert await reopened.reconcile_captive_dns_state() is True
    write.assert_awaited_once()
    assert not pending.exists()
    assert _events(audit) == ["captive_dns_entries_cleaned"]


async def test_scrub_honors_legacy_pending_marker(mgr, scrub):
    pending = mgr._captive_dns_pending_path()
    legacy = mgr.config_dir / pending.name
    legacy.touch()
    scrub.write_text("interface=br-lan\n")
    restart = AsyncMock(return_value=True)
    with patch.object(mgr, "_restart_dnsmasq_after_captive_cleanup", restart):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is True
    restart.assert_awaited_once()
    assert not legacy.exists() and not pending.exists()


async def test_scrub_read_error(mgr, scrub):
    with patch.object(Path, "read_text", side_effect=OSError("io")):
        assert await mgr._cleanup_system_dnsmasq_captive_entries() is False


@pytest.fixture
def teardown(mgr, monkeypatch, tmp_path):
    mgr._skip_system_ops = False
    pidfile = tmp_path / "setup.pid"
    rendered = tmp_path / "setup.conf"
    rendered.write_text("x")
    map_paths(
        monkeypatch,
        {
            "/var/run/dnsmasq-gadnet-setup.pid": pidfile,
            "/etc/dnsmasq-gadnet-setup.conf": rendered,
        },
    )
    ensure = AsyncMock(return_value=True)
    with patch.object(mgr, "_ensure_main_dnsmasq_running", ensure):
        yield pidfile, rendered, ensure


@pytest.mark.parametrize("pid_contents", [None, "abc", "9999"])
async def test_stop_pre_admin_finds_only_setup_instance(
    mgr, teardown, monkeypatch, pid_contents
):
    pidfile, conf, ensure = teardown
    if pid_contents is not None:
        pidfile.write_text(pid_contents)

    setup_proc = conf.with_name("setup-cmdline")
    setup_proc.write_bytes(b"dnsmasq\0-C\0" + str(conf).encode() + b"\0")
    main_proc = conf.with_name("main-cmdline")
    main_proc.write_bytes(b"dnsmasq\0-C\0/etc/dnsmasq.conf\0")
    map_paths(
        monkeypatch,
        {
            "/var/run/dnsmasq-gadnet-setup.pid": pidfile,
            "/etc/dnsmasq-gadnet-setup.conf": conf,
            "/proc/4242/cmdline": setup_proc,
            "/proc/9999/cmdline": main_proc,
        },
    )
    runner = Runner([("pgrep", (0, b"4242\n9999\n", b""))])

    async def terminate(pid, **_kwargs):
        assert pid == 4242
        ensure.assert_not_called()
        setup_proc.unlink()

    kill_mock = AsyncMock(side_effect=terminate)
    commit = AsyncMock()
    with (
        patch(f"{SA}.run_command_with_timeout", runner),
        patch(f"{SA}.priv_kill_async", kill_mock),
        patch.object(mgr, "_commit_lbu_or_defer", commit),
    ):
        assert await mgr._stop_unified_pre_admin_dnsmasq() is True
    assert not pidfile.exists() and not conf.exists()
    kill_mock.assert_awaited_once_with(4242, timeout=5.0)
    assert runner.ran("rc-update del dnsmasq-gadnet-setup default")
    commit.assert_awaited_once()
    ensure.assert_awaited_once()


async def test_stop_pre_admin_does_not_start_main_until_process_exits(mgr, teardown):
    pidfile, conf, ensure = teardown
    pidfile.write_text("4242")

    async def wait_timeout(_delay):
        raise TimeoutError("daemon still running")

    with (
        patch.object(mgr, "_pre_admin_dnsmasq_pids", AsyncMock(return_value=[4242])),
        patch.object(
            mgr, "_uses_pre_admin_dnsmasq_config", AsyncMock(return_value=True)
        ),
        patch(f"{SA}.priv_kill_async", AsyncMock()) as kill,
        patch(f"{SA}.asyncio.sleep", wait_timeout),
    ):
        assert await mgr._stop_unified_pre_admin_dnsmasq() is False
    kill.assert_awaited_once_with(4242, timeout=5.0)
    assert pidfile.exists() and conf.exists()
    ensure.assert_not_awaited()


async def test_stop_pre_admin_reports_main_start_failure(mgr, teardown):
    _pidfile, conf, ensure = teardown
    ensure.return_value = False
    with patch(f"{SA}.run_command_with_timeout", Runner(default=(1, b"", b""))):
        assert await mgr._stop_unified_pre_admin_dnsmasq() is False
    ensure.assert_awaited_once()
    assert not conf.exists()
    assert mgr._dnsmasq_handoff_pending_path().exists()


async def test_boot_retries_dns_handoff_after_setup_files_are_removed(mgr, teardown):
    pidfile, conf, ensure = teardown
    ensure.side_effect = [False, False, True]
    run = Runner(default=(1, b"", b""))
    scrub = AsyncMock(return_value=True)
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(mgr, "_cleanup_system_dnsmasq_captive_entries", scrub),
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        assert await mgr._stop_unified_pre_admin_dnsmasq() is False
        assert not pidfile.exists() and not conf.exists()
        assert mgr._dnsmasq_handoff_pending_path().exists()
        assert await mgr.reconcile_captive_dns_state() is False
        scrub.assert_not_awaited()
        assert mgr._dnsmasq_handoff_pending_path().exists()
        assert await mgr.reconcile_captive_dns_state() is True
        assert not mgr._dnsmasq_handoff_pending_path().exists()
        scrub.assert_awaited_once()
        assert ensure.await_count == 3


async def test_boot_finishes_old_dns_handoff_without_marker(mgr, teardown):
    _pidfile, conf, ensure = teardown
    assert conf.exists()
    assert not mgr._dnsmasq_handoff_pending_path().exists()
    with (
        patch(f"{SA}.run_command_with_timeout", Runner()),
        patch.object(mgr, "_pre_admin_dnsmasq_pids", AsyncMock(return_value=[4242])),
        patch.object(
            mgr, "_uses_pre_admin_dnsmasq_config", AsyncMock(side_effect=[True, False])
        ),
        patch(f"{SA}.priv_kill_async", AsyncMock()) as kill,
        patch.object(mgr, "_commit_lbu_or_defer", AsyncMock()),
        patch.object(
            mgr, "_cleanup_system_dnsmasq_captive_entries", AsyncMock(return_value=True)
        ) as scrub,
        patch(
            "api.core.admin_state.is_admin_configured",
            AsyncMock(side_effect=[False, True]),
        ),
    ):
        assert await mgr.reconcile_captive_dns_state() is True
        ensure.assert_not_awaited()
        scrub.assert_not_awaited()
        assert conf.exists()
        assert await mgr.reconcile_captive_dns_state() is True
    ensure.assert_awaited_once()
    scrub.assert_awaited_once()
    kill.assert_awaited_once_with(4242, timeout=5.0)
    assert not conf.exists()


async def test_boot_ignores_stale_setup_config_without_setup_daemon(mgr, teardown):
    _pidfile, conf, ensure = teardown
    assert conf.exists()
    run = Runner(default=(1, b"", b""))
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(
            mgr, "_cleanup_system_dnsmasq_captive_entries", AsyncMock(return_value=True)
        ) as scrub,
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        assert await mgr.reconcile_captive_dns_state() is True
    ensure.assert_not_awaited()
    scrub.assert_awaited_once()
    assert run.calls == [["pgrep", "-x", "dnsmasq"]]


async def test_stop_pre_admin_lookup_failure_preserves_retry_state(mgr, teardown):
    pidfile, conf, ensure = teardown
    pidfile.write_text("4242")
    with patch(f"{SA}.run_command_with_timeout", Runner(default=(2, b"", b"error"))):
        assert await mgr._stop_unified_pre_admin_dnsmasq() is False
    assert pidfile.exists() and conf.exists()
    ensure.assert_not_awaited()


async def test_main_dnsmasq_pid_ignores_setup_and_reused_pids(mgr):
    pidfile = AsyncMock(side_effect=[414, 515, 616])
    setup = [b"dnsmasq", b"-C", b"/etc/dnsmasq-gadnet-setup.conf"]
    process = AsyncMock(
        side_effect=[setup, [b"/bin/sleep", b"30"], [b"/usr/sbin/dnsmasq"]]
    )
    with (
        patch.object(mgr, "_DNSMASQ_PIDFILE_CANDIDATES", ("a", "b", "c")),
        patch.object(mgr, "_read_pidfile", pidfile),
        patch.object(mgr, "_read_process_args", process),
    ):
        assert await mgr._main_dnsmasq_pid() == 616


@pytest.mark.parametrize("pid", [None, 100])
async def test_ensure_main_checks_openrc_and_pid_on_running_path(mgr, pid):
    run = Runner([("status", (0, b"", b""))])
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(return_value=pid)),
    ):
        assert await mgr._ensure_main_dnsmasq_running() is (pid is not None)
    assert run.calls == [["doas", "/sbin/rc-service", "dnsmasq", "status"]]


@pytest.mark.parametrize(
    "start_reply, final_status, final_pid, expected",
    [
        ((0, b"", b""), 0, 200, True),
        ((0, b"", b""), 0, None, False),
        ((0, b"", b""), 3, 200, False),
        ((1, b"", b"already running"), 0, 200, True),
        ((1, b"", b"start failed"), 0, None, False),
    ],
)
async def test_ensure_main_confirms_service_and_pid_after_start(
    mgr, audit, start_reply, final_status, final_pid, expected
):
    run = Runner(
        [
            ("dnsmasq status", [(3, b"", b""), (final_status, b"", b"")]),
            ("dnsmasq start", start_reply),
        ]
    )
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(
            mgr, "_main_dnsmasq_pid", AsyncMock(side_effect=[None, final_pid])
        ),
        patch(f"{SA}.note_dnsmasq_restarted") as note,
    ):
        assert await mgr._ensure_main_dnsmasq_running() is expected
    assert run.ran("dnsmasq_check") and run.ran("dnsmasq start")
    assert note.called is expected
    assert _events(audit) == (["dnsmasq_unsupervised"] if final_status else [])


async def test_ensure_main_never_zaps_running_unsupervised_daemon(mgr, audit):
    run = Runner([("dnsmasq status", (3, b"", b""))])
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(return_value=200)),
    ):
        assert await mgr._ensure_main_dnsmasq_running() is False
    assert not run.ran("dnsmasq zap") and not run.ran("dnsmasq start")
    assert _events(audit) == ["dnsmasq_unsupervised"]


async def test_ensure_main_does_not_start_invalid_config(mgr):
    run = Runner(
        [("dnsmasq status", (3, b"", b"")), ("dnsmasq_check", (1, b"", b"bad"))]
    )
    with (
        patch(f"{SA}.run_command_with_timeout", run),
        patch.object(mgr, "_main_dnsmasq_pid", AsyncMock(return_value=None)),
    ):
        assert await mgr._ensure_main_dnsmasq_running() is False
    assert not run.ran("dnsmasq zap") and not run.ran("dnsmasq start")


async def test_detect_lan_setup_interface(mgr, monkeypatch):
    assert await mgr._detect_lan_setup_interface() is None
    mgr._skip_system_ops = False
    monkeypatch.setattr("api.core.config.resolve_lan_interfaces", list)
    present = {"/sys/class/net/eth0", "/sys/class/net/eth1", "/sys/class/net/end0"}
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: p in present))
    runner = Runner(
        [
            ("eth0/carrier", (0, b"1\n", b"")),
            ("show eth0", (0, b"inet 10.0.0.2/24", b"")),
            ("eth1/carrier", (0, b"0\n", b"")),
            ("end0/carrier", (0, b"1\n", b"")),
            ("show end0", (0, b"", b"")),
        ]
    )
    with patch(f"{SA}.run_command_with_timeout", runner):
        assert await mgr._detect_lan_setup_interface() == "end0"

    monkeypatch.setattr(
        "api.core.config.resolve_lan_interfaces", lambda: ["eth0", "eth1"]
    )
    runner = Runner(
        [
            ("eth0/carrier", (0, b"1\n", b"")),
            ("show eth0", (0, b"inet 10.0.0.2/24", b"")),
            ("eth1/carrier", OSError()),
        ]
    )
    with patch(f"{SA}.run_command_with_timeout", runner):
        assert await mgr._detect_lan_setup_interface() == "eth0"
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: False))
    assert await mgr._detect_lan_setup_interface() is None


async def test_detect_wan_interface(mgr, monkeypatch):
    assert await mgr._detect_wan_interface() == "eth0"
    mgr._skip_system_ops = False
    monkeypatch.setattr(
        "api.core.config.resolve_wan_interface_optional", lambda: "wan9"
    )
    monkeypatch.setattr("api.core.config.resolve_lan_interfaces", lambda: ["eth1"])
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: p == "/sys/class/net/wan9"))
    assert await mgr._detect_wan_interface() == "wan9"

    monkeypatch.setattr("api.core.config.resolve_wan_interface_optional", lambda: None)
    present = {"/sys/class/net/eth0", "/sys/class/net/end0"}
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: p in present))
    runner = Runner(
        [("show end0", (0, b"inet 1.2.3.4/24", b""))], default=(0, b"", b"")
    )
    with patch(f"{SA}.run_command_with_timeout", runner):
        assert await mgr._detect_wan_interface() == "end0"
    with patch(f"{SA}.run_command_with_timeout", Runner(default=(1, b"", b""))):
        assert await mgr._detect_wan_interface() == "eth0"
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: False))
    assert await mgr._detect_wan_interface() is None
    monkeypatch.setattr(sa, "os", OsProxy(exists=lambda p: True))
    with patch(f"{SA}.run_command_with_timeout", Runner([("ip", OSError())])):
        assert await mgr._detect_wan_interface() is None


async def test_is_main_wifi_configured(mgr, zdb):
    assert await mgr.is_main_wifi_configured() is False
    zdb.store["network:wifi_config_metadata"] = {"modified_by": "admin"}
    assert await mgr.is_main_wifi_configured() is True
    from _cov_wireless_helpers import RaisingDb

    with patch(f"{SA}.db", RaisingDb()):
        assert await mgr.is_main_wifi_configured() is False


def test_ap_credentials_and_qr(mgr):
    ssid, password = mgr._generate_ap_credentials()
    assert ssid.startswith("GadNet-Setup-") and len(ssid) == 19
    assert len(password) == 20 and not set(password) & set("01OIl")
    art = mgr._generate_qr_ascii("WIFI:S:x;;")
    assert "██" in art and len(art.splitlines()) > 10
    with patch(f"{SA}.qrcode.QRCode", side_effect=RuntimeError("no qr")):
        assert mgr._generate_qr_ascii("x") == "[QR Code generation failed]"
        with pytest.raises(sa.NetworkError):
            mgr._save_qr_image("x", "qr.png")
    path = mgr._save_qr_image("WIFI:S:x;;", "qr.png")
    assert path.read_bytes()[:4] == b"\x89PNG"
