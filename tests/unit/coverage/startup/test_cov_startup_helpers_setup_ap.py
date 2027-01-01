from __future__ import annotations

import asyncio
import importlib
import subprocess
import sys
import types
from unittest.mock import AsyncMock

import pytest
from _cov_startup_helpers_fakes import (
    FakeDB,
    FakeRedisBackend,
    FakeRedisClient,
    FsRedirect,
)

from api.startup import startup_helpers as sh

HOSTAPD_SETUP_PID = "/var/run/hostapd-setup.pid"
DNSMASQ_SETUP_PID = "/var/run/dnsmasq-setup.pid"
HOSTAPD_CONF = "/etc/hostapd/hostapd.conf"
MOTD = "/etc/motd"


class _AsyncioProxy:

    def __init__(self):
        self.sleeps: list[float] = []
        self.tasks: list = []

    async def sleep(self, delay, *a, **k):
        self.sleeps.append(delay)

    def create_task(self, coro, *a, **k):
        task = asyncio.get_running_loop().create_task(coro)
        self.tasks.append(task)
        return task

    def __getattr__(self, name):
        return getattr(asyncio, name)


@pytest.fixture
def aio(monkeypatch):
    proxy = _AsyncioProxy()
    monkeypatch.setattr(sh, "asyncio", proxy)
    return proxy


@pytest.fixture
def fake_db(monkeypatch):
    from api.core import database

    db = FakeDB()
    monkeypatch.setattr(database, "db", db)
    return db


@pytest.fixture
def prod(monkeypatch):
    monkeypatch.setattr(sh, "IS_WINDOWS", False)
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", False)


@pytest.fixture
def linux(prod, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")


@pytest.fixture
def fs(tmp_path, monkeypatch):
    redirect = FsRedirect(tmp_path)
    for p in (HOSTAPD_SETUP_PID, DNSMASQ_SETUP_PID, HOSTAPD_CONF, MOTD):
        redirect.target(p)
    redirect.install(monkeypatch, sh)
    return redirect


async def test_services_ready_first_attempt(linux, fake_db, aio):
    res = await sh.wait_for_critical_services(max_wait_seconds=10)
    assert res["success"] is True
    assert res["redis"]["status"] == "healthy"
    assert res["file_backend"]["status"] == "healthy"
    assert res["errors"] == []
    assert aio.sleeps == []
    assert (
        fake_db.redis_backend.client.deleted and not fake_db.redis_backend.client.store
    )


async def test_services_redis_recovers_after_backoff(linux, fake_db, aio):
    fake_db.redis_backend = FakeRedisBackend(FakeRedisClient(fail_ping=3))
    res = await sh.wait_for_critical_services(max_wait_seconds=10)
    assert res["success"] is True
    assert aio.sleeps == [1, 2, 4]
    assert fake_db.redis_backend.client.ping_calls == 4


async def test_services_redis_deadline_interrupts_backoff(linux, fake_db):
    fake_db.redis_backend = FakeRedisBackend(FakeRedisClient(), fail_connect=999)
    res = await asyncio.wait_for(
        sh.wait_for_critical_services(max_wait_seconds=0.05), timeout=2
    )
    assert res["success"] is False
    assert res["redis"]["status"] == "unhealthy"
    assert res["redis"]["retries_attempted"] == 1
    assert res["errors"] == ["Redis timeout after 0.05s: connect refused"]


async def test_services_redis_deadline_interrupts_stalled_read(
    linux, fake_db, monkeypatch
):
    client = fake_db.redis_backend.client
    write = AsyncMock(wraps=client.set)
    cancelled = asyncio.Event()

    async def stalled_get(key):
        assert key in client.store
        try:
            await asyncio.Future()
        finally:
            cancelled.set()

    monkeypatch.setattr(client, "set", write)
    monkeypatch.setattr(client, "get", stalled_get)
    res = await asyncio.wait_for(
        sh.wait_for_critical_services(max_wait_seconds=0.05), timeout=2
    )

    assert cancelled.is_set()
    assert res["success"] is False
    assert res["file_backend"]["status"] == "healthy"
    assert res["redis"]["status"] == "unhealthy"
    assert res["redis"]["retries_attempted"] == 1
    assert write.await_args.kwargs["ex"] == 10


async def test_services_redis_data_mismatch_counts_as_failure(linux, fake_db):
    fake_db.redis_backend = FakeRedisBackend(FakeRedisClient(corrupt=True))
    res = await sh.wait_for_critical_services(max_wait_seconds=0.05)
    assert res["success"] is False
    assert "data mismatch" in res["redis"]["error"]


async def test_services_file_backend_unavailable_fails_even_with_redis(
    linux, fake_db, aio
):
    fake_db.file_health = {"available": False, "error": "read-only fs"}
    res = await sh.wait_for_critical_services(max_wait_seconds=3)
    assert res["redis"]["available"] is True
    assert res["file_backend"] == {
        "status": "unhealthy",
        "available": False,
        "error": "read-only fs",
    }
    assert res["success"] is False


async def test_services_file_backend_probe_raises(linux, fake_db, aio):
    fake_db.file_health = OSError("no disk")
    res = await sh.wait_for_critical_services(max_wait_seconds=3)
    assert res["file_backend"]["available"] is False
    assert "File backend error: no disk" in res["errors"]


async def test_services_stalled_file_probe_times_out_independently(
    linux, fake_db, monkeypatch
):
    async def stalled_file():
        await asyncio.Future()

    probe = AsyncMock(side_effect=stalled_file)
    monkeypatch.setattr(fake_db, "_check_file_health", probe)
    monkeypatch.setattr(sh, "_FILE_READINESS_TIMEOUT_SECONDS", 0.05)

    res = await asyncio.wait_for(sh.wait_for_critical_services(), timeout=2)

    probe.assert_awaited_once_with()
    assert res["success"] is False
    assert res["redis"]["status"] == "healthy"
    assert res["file_backend"]["status"] == "timeout"
    assert res["errors"] == ["File backend check timed out after 0.05s"]


async def test_services_dev_mode_skips_redis(monkeypatch, fake_db, aio):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(sys, "platform", "linux")
    fake_db.redis_backend = FakeRedisBackend(FakeRedisClient(), fail_connect=999)
    res = await sh.wait_for_critical_services()
    assert res["redis"]["status"] == "skipped"
    assert res["success"] is True
    assert fake_db.redis_backend.connect_calls == 0


@pytest.mark.parametrize(("requested", "expected"), [(60, 5), (2, 2)])
async def test_services_win32_caps_wait(monkeypatch, fake_db, requested, expected):
    monkeypatch.setattr(sh, "IS_WINDOWS", False)
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(sys, "platform", "win32")
    check = AsyncMock(return_value=({"status": "healthy", "available": True}, None))
    monkeypatch.setattr(sh, "_check_startup_redis", check)
    res = await sh.wait_for_critical_services(max_wait_seconds=requested)
    check.assert_awaited_once_with(fake_db.redis_backend, expected)
    assert res["success"] is True


class FakeSetupAP:
    setup_ap_info_key = "setup_ap:info"

    def __init__(self):
        self.setup_interface = "wlan0"
        self.setup_ip = "192.168.100.1"
        self.admin = False
        self.admin_error = None
        self.wifi = False
        self.start_result = {
            "success": True,
            "ssid": "GADNET-Setup",
            "timeout_minutes": 30,
            "setup_url": "http://setup",
        }
        self.start_calls: list[dict] = []
        self.stop_calls: list[str] = []
        self.reconcile_error = None
        self.init_error = None
        self.stop_error = None
        self.stop_result = True
        self.radio_running = False
        self.radio_probe_error = None
        self.revoke_internet_calls = 0
        self.revoke_internet_error = None
        self.ap_info = None

    async def initialize(self):
        if self.init_error:
            raise self.init_error

    async def is_admin_configured(self):
        if self.admin_error:
            raise self.admin_error
        return self.admin

    async def reconcile_admin_flag(self):
        if self.reconcile_error:
            raise self.reconcile_error

    async def start_setup_ap(self, **kw):
        self.start_calls.append(kw)
        return self.start_result

    async def is_main_wifi_configured(self):
        return self.wifi

    async def probe_setup_ap_radio(self):
        if self.radio_probe_error:
            raise self.radio_probe_error
        return self.radio_running

    async def stop_setup_ap(self, reason):
        if self.stop_error:
            raise self.stop_error
        self.stop_calls.append(reason)
        return self.stop_result

    async def revoke_post_registration_internet(self):
        self.revoke_internet_calls += 1
        if self.revoke_internet_error:
            raise self.revoke_internet_error


class FakeSetupAPInfo:
    @classmethod
    def from_dict(cls, d):
        obj = cls()
        obj.data = d
        return obj


@pytest.fixture
def ap(monkeypatch):
    mod = importlib.import_module("api.network.wireless.setup_ap")
    fake = FakeSetupAP()
    monkeypatch.setattr(mod, "setup_ap_manager", fake)
    monkeypatch.setattr(mod, "SetupAPInfo", FakeSetupAPInfo)
    return fake


@pytest.fixture
def wifi_cfg(monkeypatch):
    mod = importlib.import_module("api.network.wireless.wifi_config")
    calls = []

    async def restart_hostapd_safe(**kw):
        calls.append(kw)
        return True

    fake = types.SimpleNamespace(restart_hostapd_safe=restart_hostapd_safe)
    monkeypatch.setattr(mod, "wifi_config_manager", fake)
    return calls


@pytest.fixture
def side_calls(monkeypatch):
    calls = {"dns": 0, "reconcile": 0}

    async def ensure_dns(mgr):
        calls["dns"] += 1

    async def reconcile():
        calls["reconcile"] += 1
        return False

    monkeypatch.setattr(sh, "_ensure_setup_ap_dns_if_wifi_active", ensure_dns)
    monkeypatch.setattr(sh, "reconcile_production_ap", reconcile)
    return calls


async def test_setup_ap_redis_lost_refuses_to_start(prod, fake_db, ap, fs):
    fake_db.redis_backend = FakeRedisBackend(FakeRedisClient(fail_ping=1))
    assert await sh.check_and_start_setup_ap() == (False, False)
    assert ap.start_calls == []


async def test_setup_ap_bounds_the_single_redis_probe(
    prod, fake_db, ap, fs, monkeypatch
):
    client = fake_db.redis_backend.client

    async def stalled_get(key):
        await asyncio.Future()

    read = AsyncMock(side_effect=stalled_get)
    monkeypatch.setattr(client, "get", read)
    monkeypatch.setattr(sh, "REDIS_SOCKET_TIMEOUT", 0.05)

    result = await asyncio.wait_for(sh.check_and_start_setup_ap(), timeout=2)

    assert result == (False, False)
    read.assert_awaited_once()
    assert ap.start_calls == []


async def test_setup_ap_refuses_redis_mismatch_even_when_ping_succeeds(
    prod, fake_db, ap, fs
):
    client = FakeRedisClient(corrupt=True)
    fake_db.redis_backend = FakeRedisBackend(client)
    fake_db.data["system:setup_complete"] = "1"

    assert await sh.check_and_start_setup_ap() == (False, False)
    assert ap.start_calls == []
    assert fake_db.data["system:setup_complete"] == "1"
    assert client.ping_calls == 1
    assert not client.store

    client.corrupt = False
    assert await sh.check_and_start_setup_ap() == (True, False)
    assert "system:setup_complete" not in fake_db.data


@pytest.mark.parametrize("development", [False, True])
async def test_setup_ap_requires_writable_file_backend(
    prod, fake_db, ap, fs, monkeypatch, development
):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", development)
    fake_db.file_health = {"available": False, "error": "read-only fs"}
    fake_db.data["system:setup_complete"] = "1"

    assert await sh.check_and_start_setup_ap() == (False, False)
    assert ap.start_calls == []
    assert fake_db.redis_backend.connect_calls == 0
    assert fake_db.data["system:setup_complete"] == "1"


async def test_setup_ap_no_wireless_interface(prod, fake_db, ap, fs):
    ap.setup_interface = None
    ap.admin = True
    assert await sh.check_and_start_setup_ap() == (False, True)
    ap.admin_error = RuntimeError("redis")
    assert await sh.check_and_start_setup_ap() == (False, False)
    assert ap.start_calls == []


async def test_stage2_revokes_setup_internet_without_wireless_interface(
    prod, fake_db, ap, side_calls
):
    ap.setup_interface = None
    ap.admin = ap.wifi = True
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.revoke_internet_calls == 1
    assert side_calls["reconcile"] == 0


async def test_development_startup_skips_real_setup_firewall_cleanup(
    fake_db, ap, side_calls, monkeypatch
):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", True)
    ap.admin = ap.wifi = True
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.revoke_internet_calls == 0
    assert side_calls["reconcile"] == 1


async def test_stage1_clears_stale_flags_and_starts_ap(prod, fake_db, ap, fs):
    fake_db.data["system:admin_configured"] = "1"
    fake_db.data["system:setup_complete"] = "1"
    ap.reconcile_error = RuntimeError("reconcile broke")
    assert await sh.check_and_start_setup_ap(skip_pin_rotation=True) == (True, False)
    assert "system:admin_configured" not in fake_db.data
    assert "system:setup_complete" not in fake_db.data
    assert ap.start_calls == [{"skip_pin_rotation": True}]


async def test_stage1_dev_mode_skips_redis_check(monkeypatch, fake_db, ap, fs):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", True)
    fake_db.redis_backend = FakeRedisBackend(FakeRedisClient(fail_ping=99))
    assert await sh.check_and_start_setup_ap() == (True, False)


async def test_stage1_start_failure_writes_motd(prod, fake_db, ap, fs):
    ap.start_result = {"success": False}
    assert await sh.check_and_start_setup_ap() == (False, False)
    motd = fs.target(MOTD).read_text(encoding="utf-8")
    assert "SETUP WIFI ACCESS POINT DID NOT START" in motd


async def test_stage1_start_failure_motd_unwritable(prod, fake_db, ap, fs, monkeypatch):
    ap.start_result = None

    def bad_open(*a, **k):
        raise PermissionError("ro")

    monkeypatch.setattr(sh, "open", bad_open, raising=False)
    assert await sh.check_and_start_setup_ap() == (False, False)


async def test_stage1_stale_cleanup_error_is_non_fatal(prod, fake_db, ap, fs):
    fake_db.fail_get.add("system:admin_configured")
    assert await sh.check_and_start_setup_ap() == (True, False)


async def test_stage2_lan_admin_without_wifi_keeps_ap_down(prod, fake_db, ap, fs):
    ap.admin = True
    fake_db.data["setup:admin_connection_type"] = "lan"
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.start_calls == []


async def test_stage2_no_wifi_routes_existing_ap_through_manager(prod, fake_db, ap, fs):
    ap.admin = True
    fs.put(HOSTAPD_SETUP_PID, "4242\n")
    fs.live_pids.add(4242)
    fake_db.data[ap.setup_ap_info_key] = {"ssid": "GADNET-Setup"}
    assert await sh.check_and_start_setup_ap() == (True, True)
    assert ap.start_calls == [
        {"skip_pin_rotation": False, "force_for_wifi_config": True}
    ]
    assert ap.revoke_internet_calls == 0


async def test_stage2_no_wifi_restarts_setup_ap_for_wifi_config(prod, fake_db, ap, fs):
    ap.admin = True
    fake_db.data["setup:admin_connection_type"] = "wifi"
    fs.put(HOSTAPD_SETUP_PID, "4242")
    assert await sh.check_and_start_setup_ap(skip_pin_rotation=True) == (True, True)
    assert ap.start_calls == [
        {"skip_pin_rotation": True, "force_for_wifi_config": True}
    ]


async def test_stage2_no_wifi_restart_failure(prod, fake_db, ap, fs):
    ap.admin = True
    fs.put(HOSTAPD_SETUP_PID, "garbage")
    ap.start_result = {"success": False}
    assert await sh.check_and_start_setup_ap() == (False, True)


async def test_stage2_complete_tears_down_setup_ap_and_starts_production(
    prod, fake_db, ap, fs, wifi_cfg, side_calls, aio
):
    ap.admin = True
    ap.wifi = True
    ap.radio_running = True
    fs.put(HOSTAPD_SETUP_PID, "77")
    fs.live_pids.add(77)
    fs.put(HOSTAPD_CONF, "ssid=home\n")
    fake_db.data[ap.setup_ap_info_key] = {"ssid": "x"}
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.stop_calls == ["setup_complete_restart"]
    assert side_calls == {"dns": 1, "reconcile": 0}
    await asyncio.gather(*aio.tasks)
    assert wifi_cfg == [{}]


async def test_stage2_complete_without_hostapd_conf(
    prod, fake_db, ap, fs, wifi_cfg, side_calls, aio
):
    ap.admin = True
    ap.wifi = True
    ap.radio_running = True
    fake_db.data[ap.setup_ap_info_key] = {"ssid": "x"}
    fs.put(HOSTAPD_SETUP_PID, "77")
    fs.live_pids.add(77)
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.stop_calls == ["setup_complete_restart"]
    assert aio.tasks == [] and wifi_cfg == []


async def test_stage2_steady_reboot_reconciles_production_ap(
    prod, fake_db, ap, fs, side_calls
):
    ap.admin = True
    ap.wifi = True
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert side_calls == {"dns": 0, "reconcile": 1}
    assert ap.stop_calls == []
    assert ap.revoke_internet_calls == 1


async def test_stage2_defers_production_if_setup_internet_revocation_fails(
    prod, fake_db, ap, side_calls
):
    ap.admin = ap.wifi = True
    ap.revoke_internet_error = RuntimeError("firewall busy")

    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.revoke_internet_calls == 1
    assert side_calls["reconcile"] == 0

    ap.revoke_internet_error = None
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.revoke_internet_calls == 2
    assert side_calls["reconcile"] == 1


@pytest.mark.parametrize("read_fails", [False, True])
async def test_stage2_revokes_setup_internet_without_ap_metadata(
    prod, fake_db, ap, side_calls, read_fails
):
    ap.admin = ap.wifi = ap.radio_running = True
    if read_fails:
        fake_db.fail_get.add(ap.setup_ap_info_key)
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.revoke_internet_calls == 1
    assert ap.stop_calls == []
    assert side_calls["reconcile"] == 0


async def test_stage2_steady_reboot_bad_pid_reconciles(
    prod, fake_db, ap, fs, side_calls
):
    ap.admin = True
    ap.wifi = True
    fs.put(HOSTAPD_SETUP_PID, "not-a-pid")
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert side_calls["reconcile"] == 1


async def test_stage2_stop_failure_still_ensures_dns(prod, fake_db, ap, fs, side_calls):
    ap.admin = True
    ap.wifi = True
    ap.radio_running = True
    fake_db.data[ap.setup_ap_info_key] = {"ssid": "x"}
    ap.stop_error = RuntimeError("hostapd stuck")
    fs.put(HOSTAPD_SETUP_PID, "77")
    fs.live_pids.add(77)
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert side_calls["dns"] == 1


async def test_stage2_unconfirmed_stop_does_not_start_production(
    prod, fake_db, ap, fs, wifi_cfg, side_calls, aio
):
    ap.admin = ap.wifi = ap.radio_running = True
    ap.stop_result = False
    fs.put(HOSTAPD_CONF, "ssid=home\n")
    fake_db.data[ap.setup_ap_info_key] = {"ssid": "x"}
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.stop_calls == ["setup_complete_restart"]
    assert aio.tasks == [] and wifi_cfg == []


async def test_stage2_indeterminate_radio_does_not_replace_production(
    prod, fake_db, ap, side_calls
):
    ap.admin = ap.wifi = True
    ap.radio_probe_error = RuntimeError("radio state unavailable")
    assert await sh.check_and_start_setup_ap() == (False, True)
    assert ap.stop_calls == []
    assert side_calls == {"dns": 0, "reconcile": 0}
    assert ap.revoke_internet_calls == 1


async def test_setup_ap_unexpected_error_writes_motd(prod, fake_db, ap, fs):
    ap.init_error = RuntimeError("nl80211 exploded")
    assert await sh.check_and_start_setup_ap() == (False, False)
    motd = fs.target(MOTD).read_text(encoding="utf-8")
    assert "FAILED TO START" in motd and "nl80211 exploded" in motd


async def test_setup_ap_unexpected_error_motd_unwritable(
    prod, fake_db, ap, monkeypatch
):
    ap.init_error = RuntimeError("boom")

    def bad_open(*a, **k):
        raise PermissionError("ro")

    monkeypatch.setattr(sh, "open", bad_open, raising=False)
    assert await sh.check_and_start_setup_ap() == (False, False)


@pytest.fixture
def dns_env(monkeypatch, fs):
    writes: list[str] = []
    runs: list[list] = []
    state = {"rc": 0, "run_error": None}

    def run(argv, **kw):
        if state["run_error"]:
            raise state["run_error"]
        runs.append(argv)
        writes.append(kw["input"].decode())
        return types.SimpleNamespace(returncode=state["rc"], stderr=b"bind failed")

    monkeypatch.setattr(subprocess, "run", run)
    return {"writes": writes, "runs": runs, "state": state, "fs": fs}


def _mgr(iface="wlan0"):
    return types.SimpleNamespace(setup_interface=iface, setup_ip="192.168.100.1")


async def test_dns_no_interface(dns_env):
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr(None))
    assert dns_env["writes"] == [] and dns_env["runs"] == []


async def test_dns_hostapd_not_running(dns_env):
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    fs = dns_env["fs"]
    fs.put(HOSTAPD_SETUP_PID, "55")
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    fs.put(HOSTAPD_SETUP_PID, "x")
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    assert dns_env["writes"] == [] and dns_env["runs"] == []


@pytest.mark.parametrize(
    "pid_file", [DNSMASQ_SETUP_PID, "/var/run/dnsmasq-setup-dns.pid"]
)
async def test_dns_dnsmasq_already_running(dns_env, pid_file):
    fs = dns_env["fs"]
    fs.put(HOSTAPD_SETUP_PID, "55")
    fs.put(pid_file, "66")
    fs.live_pids.update({55, 66})
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    assert dns_env["writes"] == [] and dns_env["runs"] == []


async def test_dns_starts_minimal_dnsmasq(dns_env, monkeypatch):
    import api.core.config as cfg

    fs = dns_env["fs"]
    fs.put(HOSTAPD_SETUP_PID, "55")
    fs.put(DNSMASQ_SETUP_PID, "bogus")
    fs.live_pids.add(55)
    orig = cfg._get_system_value
    monkeypatch.setattr(
        cfg,
        "_get_system_value",
        lambda k, d=None, *a, **kw: (
            "router.home" if k == "GADNET_HOSTNAME" else orig(k, d, *a, **kw)
        ),
    )
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    [conf] = dns_env["writes"]
    assert "listen-address=192.168.100.1" in conf
    assert "no-dhcp-interface=wlan0" in conf
    assert "address=/admin.router/192.168.100.1" in conf
    assert "address=/admin.router.home/192.168.100.1" in conf
    [argv] = dns_env["runs"]
    assert argv[0] == "doas" and argv[-1] == "setup_dns_start"


async def test_dns_dnsmasq_start_failure_and_config_fallback(dns_env, monkeypatch):
    import api.core.config as cfg

    def boom():
        raise RuntimeError("no config")

    monkeypatch.setattr(cfg, "get_config", boom)
    fs = dns_env["fs"]
    fs.put(HOSTAPD_SETUP_PID, "55")
    fs.live_pids.add(55)
    dns_env["state"]["rc"] = 1
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    assert len(dns_env["runs"]) == 1
    dns_env["state"]["run_error"] = subprocess.TimeoutExpired("dnsmasq", 10)
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())


async def test_dns_config_write_failure_skips_start(dns_env):
    fs = dns_env["fs"]
    fs.put(HOSTAPD_SETUP_PID, "55")
    fs.live_pids.add(55)
    dns_env["state"]["run_error"] = subprocess.SubprocessError("helper refused")
    await sh._ensure_setup_ap_dns_if_wifi_active(_mgr())
    assert dns_env["runs"] == []


async def test_dns_unexpected_error_is_non_fatal(dns_env):
    class Exploding:
        @property
        def setup_interface(self):
            raise RuntimeError("bad manager")

    await sh._ensure_setup_ap_dns_if_wifi_active(Exploding())


async def test_dns_slow_start_does_not_block_event_loop(dns_env, monkeypatch):
    import threading

    started = threading.Event()
    release = threading.Event()
    fs = dns_env["fs"]
    fs.put(HOSTAPD_SETUP_PID, "55")
    fs.live_pids.add(55)

    def slow_run(*args, **kwargs):
        started.set()
        assert release.wait(5), "test did not release dnsmasq"
        return types.SimpleNamespace(returncode=0, stderr=b"")

    monkeypatch.setattr(subprocess, "run", slow_run)
    task = asyncio.create_task(sh._ensure_setup_ap_dns_if_wifi_active(_mgr()))
    try:
        async with asyncio.timeout(2):
            while not started.is_set():
                await asyncio.sleep(0.01)
        assert not task.done()
    finally:
        release.set()
        await task


@pytest.fixture
def prod_ap(monkeypatch, tmp_path):
    import api.core.config as cfg
    from api.network.wireless import wifi_state_manager as wsm

    conf = tmp_path / "hostapd.conf"
    state = {
        "wifi": wsm.WiFiState.IDLE,
        "rc": "crashed",
        "restart": True,
        "error": None,
    }
    calls = {"restart": [], "adopt": 0}

    class WM:
        async def _detect_current_state(self):
            if state["error"]:
                raise state["error"]

        async def get_state(self):
            return state["wifi"]

    async def get_wifi_manager():
        return WM()

    async def hostapd_rc_status():
        return state["rc"]

    async def adopt():
        calls["adopt"] += 1

    async def restart_hostapd_safe(**kw):
        calls["restart"].append(kw)
        return state["restart"]

    wcm = types.SimpleNamespace(
        hostapd_rc_status=hostapd_rc_status,
        adopt_openrc_hostapd_start=adopt,
        restart_hostapd_safe=restart_hostapd_safe,
    )
    orig = cfg._get_system_value
    monkeypatch.setattr(
        cfg,
        "_get_system_value",
        lambda k, d=None, *a, **kw: (
            str(conf) if k == "HOSTAPD_CONFIG" else orig(k, d, *a, **kw)
        ),
    )
    monkeypatch.setattr(wsm, "get_wifi_manager", get_wifi_manager)
    monkeypatch.setattr(
        importlib.import_module("api.network.wireless.wifi_config"),
        "wifi_config_manager",
        wcm,
    )
    return state, calls, conf, wsm.WiFiState


@pytest.mark.parametrize("running", ["PRODUCTION_AP_RUNNING", "SETUP_AP_RUNNING"])
async def test_production_ap_left_alone_when_wlan0_owned(prod_ap, running):
    state, calls, conf, WiFiState = prod_ap
    conf.write_text("x")
    state["wifi"] = WiFiState[running]
    assert await sh.reconcile_production_ap() is False
    assert calls == {"restart": [], "adopt": 0}


async def test_production_ap_down_without_config(prod_ap):
    state, calls, conf, _ = prod_ap
    assert await sh.reconcile_production_ap() is False
    assert calls["restart"] == []


async def test_production_ap_openrc_starting_is_adopted_not_restarted(prod_ap):
    state, calls, conf, _ = prod_ap
    conf.write_text("ssid=home")
    state["rc"] = "starting"
    assert await sh.reconcile_production_ap() is True
    await asyncio.gather(*list(sh._production_ap_tasks))
    assert calls["adopt"] == 1
    assert calls["restart"] == []
    assert not sh._production_ap_tasks


async def test_production_ap_restarted_without_backup_restore(prod_ap):
    state, calls, conf, _ = prod_ap
    conf.write_text("ssid=home")
    assert await sh.reconcile_production_ap() is True
    assert calls["restart"] == [{"restore_backup_on_failure": False}]


async def test_production_ap_restart_failure(prod_ap):
    state, calls, conf, _ = prod_ap
    conf.write_text("ssid=home")
    state["restart"] = False
    assert await sh.reconcile_production_ap() is False


async def test_production_ap_detection_error(prod_ap):
    state, calls, conf, _ = prod_ap
    state["error"] = RuntimeError("iw failed")
    assert await sh.reconcile_production_ap() is False
