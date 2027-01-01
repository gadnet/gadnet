from __future__ import annotations

import asyncio
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_monitoring_helpers import FakeKV, FakeProc, fake_open_factory

import api.network as network_pkg
import api.network.zones as zones_pkg
from api.core import config as core_config
from api.core.health import database as health_db
from api.monitoring import dashboard_health as dh
from api.monitoring import nft_state
from api.network.netfilter import names, nft
from api.security import monitor as security_monitor_mod


@pytest.fixture
def kv(monkeypatch):
    store = FakeKV()
    monkeypatch.setattr(dh, "db", store)
    return store


@pytest.fixture
def checker(monkeypatch, kv):
    monkeypatch.setattr(dh.DashboardHealthChecker, "_health_cache", None)
    monkeypatch.setattr(dh.DashboardHealthChecker, "_health_cache_time", 0.0)
    return dh.DashboardHealthChecker()


@pytest.fixture
def sysfs(monkeypatch):
    files: dict[str, str] = {}
    dirs: set[str] = set()
    real_exists = dh.os.path.exists

    def _exists(p):
        p = str(p)
        if p.startswith("/sys/"):
            return p in files or p in dirs
        return real_exists(p)

    class _AFile:
        def __init__(self, path):
            self.path = path

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def read(self):
            return files[self.path]

    monkeypatch.setattr(dh.os.path, "exists", _exists)
    monkeypatch.setattr(dh, "aiofiles", SimpleNamespace(open=_AFile), raising=False)
    monkeypatch.setattr(dh, "AIOFILES_AVAILABLE", True)
    monkeypatch.setattr(dh, "open", fake_open_factory(files), raising=False)

    def add(name, state=None):
        dirs.add(f"/sys/class/net/{name}")
        if state is not None:
            files[f"/sys/class/net/{name}/operstate"] = state + "\n"

    return SimpleNamespace(add=add, files=files, dirs=dirs)


def test_zone_bridges_dedup_and_skip_missing(monkeypatch):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "BRIDGE_LAN", "br-lan")
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "TRUSTED_BRIDGE", "br-lan")
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "IOT_BRIDGE", "br-iot")
    monkeypatch.delitem(core_config.SYSTEM_CONFIG, "NOPE_BRIDGE", raising=False)
    assert dh._zone_bridges(("trusted", "iot", "nope")) == ["br-lan", "br-iot"]


def test_result_omits_none_fields():
    assert dh._result("healthy") == {"status": "healthy"}
    r = dh._exception_result("error", "Redis", RuntimeError("x" * 200))
    assert r["reason"] == "check_exception" and len(r["error"]) == 100


async def test_settings_roundtrip(checker, kv, monkeypatch):
    monkeypatch.setattr(dh, "ALL_BRIDGES", ["br-lan", "br-iot"])
    monkeypatch.setattr(dh, "DEFAULT_BRIDGES", ["br-lan"])
    assert await checker._get_configured_bridges() == ["br-lan"]
    assert (await checker.get_health_check_settings())["bridges"] == ["br-lan"]
    assert await checker.save_health_check_settings(["br-iot", "evil0"]) is True
    assert kv.data[dh.HEALTH_CHECK_SETTINGS_KEY] == {"bridges": ["br-iot"]}
    assert await checker._get_configured_bridges() == ["br-iot"]
    s = await checker.get_health_check_settings()
    assert s == {"bridges": ["br-iot"], "all_available_bridges": ["br-lan", "br-iot"]}
    kv.fail = True
    assert await checker.save_health_check_settings(["br-lan"]) is False
    assert await checker._get_configured_bridges() == ["br-lan"]
    assert (await checker.get_health_check_settings())["bridges"] == ["br-lan"]


async def test_strict_bridge_selection_distinguishes_empty_missing_and_failed(
    monkeypatch, checker, kv
):
    read = AsyncMock(
        side_effect=[[{"bridges": []}], [None], RuntimeError("unavailable")]
    )
    monkeypatch.setattr(kv, "mget_confirmed_records", read, raising=False)
    monkeypatch.setattr(dh, "DEFAULT_BRIDGES", ["br-lan"])

    assert await checker.read_bridge_selection(strict=True) == ([], "saved")
    assert await checker.read_bridge_selection(strict=True) == (["br-lan"], "default")
    with pytest.raises(RuntimeError, match="unavailable"):
        await checker.read_bridge_selection(strict=True)

    assert all(
        row.args == ([dh.HEALTH_CHECK_SETTINGS_KEY],) for row in read.await_args_list
    )


async def test_bridge_save_reports_rejected_storage_write(monkeypatch, checker, kv):
    reject = AsyncMock(return_value=False)
    monkeypatch.setattr(kv, "set", reject)
    assert await checker.save_health_check_settings(["br-lan"]) is False
    reject.assert_awaited_once()


async def test_all_checks_cached_and_exceptions_mapped(checker, monkeypatch):
    calls = {"n": 0}

    async def ok():
        return {"status": "healthy"}

    async def boom():
        raise RuntimeError("wifi crash")

    async def bridges(_b):
        calls["n"] += 1
        return {"status": "healthy"}

    for name in (
        "_check_firewall",
        "_check_redis",
        "_check_security_monitor",
        "_check_unbound",
        "_check_unbound_resolver",
        "_check_dnsmasq",
    ):
        monkeypatch.setattr(checker, name, ok)
    monkeypatch.setattr(checker, "_check_wifi", boom)
    monkeypatch.setattr(checker, "_check_bridges", bridges)
    out = await checker.get_all_health_checks()
    assert out["checks"]["wifi"]["reason"] == "check_exception"
    assert out["overall_status"] == "unhealthy"
    again = await checker.get_all_health_checks()
    assert again is out and calls["n"] == 1


@pytest.mark.parametrize(
    ("checks", "expected"),
    [
        (
            {"wifi": {"status": "not_available"}, "redis": {"status": "healthy"}},
            "healthy",
        ),
        ({"dnsmasq": {"status": "not_available"}}, "unhealthy"),
        ({"firewall": {"status": "warning"}}, "degraded"),
        ({"wifi": {"status": "down"}}, "degraded"),
        ({"firewall": {"status": "initializing"}}, "unknown"),
        ({"wifi": {"status": "unknown"}}, "unknown"),
        ({"x": {}}, "unknown"),
    ],
)
def test_overall_status(checks, expected):
    assert dh.DashboardHealthChecker()._calculate_overall_status(checks) == expected


@pytest.fixture
def fw(monkeypatch):
    st = {
        "fw": SimpleNamespace(enabled=True),
        "zm": SimpleNamespace(_initialized=True, zones={"guest": 1, "iot": 2}),
    }
    monkeypatch.setattr(network_pkg, "firewall_manager", st["fw"])
    monkeypatch.setattr(zones_pkg, "zone_manager", st["zm"])
    return st


async def test_firewall_disabled(checker, fw):
    fw["fw"].enabled = False
    r = await checker._check_firewall()
    assert r["status"] == "warning" and r["reason"] == "firewall_disabled"


async def test_firewall_exception(checker, fw, monkeypatch):
    monkeypatch.setattr(network_pkg, "firewall_manager", SimpleNamespace())
    r = await checker._check_firewall()
    assert r["status"] == "unknown" and r["reason"] == "check_exception"


async def test_is_firewall_initializing_shapes(checker, kv):
    assert await checker._is_firewall_initializing() is True
    kv.data["setup:zones_ready"] = "yes"
    assert await checker._is_firewall_initializing() is False
    kv.data["setup:zones_ready"] = {"other": 1}
    assert await checker._is_firewall_initializing() is False
    kv.data["setup:zones_ready"] = {"timestamp": datetime.now().isoformat()}
    assert await checker._is_firewall_initializing() is True
    kv.data["setup:zones_ready"] = {"timestamp": "not-a-date"}
    assert await checker._is_firewall_initializing() is False


def _view(targets, chains=(names.BASE_FORWARD,)):
    rules = [
        {
            "rule": {
                "chain": names.BASE_FORWARD,
                "expr": [{"jump": {"target": t}}],
            }
        }
        for t in targets
    ]
    return nft_state.TableView(
        chains=list(chains), rules=nft.rules_from({"nftables": rules})
    )


@pytest.fixture
def nft_fw(fw, monkeypatch):
    st = {
        "read_max_ages": [],
        "view": _view(
            names.FORWARD_DISPATCH, (names.BASE_FORWARD, "ZONE_GUEST", "ZONE_IOT")
        ),
    }

    async def _read(*, max_age=None):
        st["read_max_ages"].append(max_age)
        if isinstance(st["view"], BaseException):
            raise st["view"]
        return st["view"]

    monkeypatch.setattr(nft_state, "read_table", _read)
    return st


async def test_nft_firewall_healthy(checker, nft_fw):
    r = await checker._check_firewall()
    assert r["status"] == "healthy"
    assert r["forward_rule_count"] == len(names.FORWARD_DISPATCH)
    assert r["zone_chains"] == {"ZONE_GUEST": "present", "ZONE_IOT": "present"}
    assert nft_fw["read_max_ages"] == [None]


async def test_nft_firewall_live_check_requests_a_fresh_table(checker, nft_fw):
    result = await checker._check_firewall(max_age=0.0)
    assert result["status"] == "healthy"
    assert nft_fw["read_max_ages"] == [0.0]


async def test_nft_firewall_zone_chain_missing(checker, nft_fw):
    nft_fw["view"] = _view(names.FORWARD_DISPATCH, (names.BASE_FORWARD, "ZONE_GUEST"))
    r = await checker._check_firewall()
    assert r["reason"] == "zone_chains_missing" and r["details"]["chains"] == "ZONE_IOT"


async def test_nft_firewall_listing_failed(checker, nft_fw):
    nft_fw["view"] = RuntimeError("nft_list refused")
    r = await checker._check_firewall()
    assert r["reason"] == "iptables_probe_failed"
    assert r["details"]["stderr"] == "nft_list refused"


async def test_nft_firewall_empty_forward_initializing(checker, nft_fw):
    nft_fw["view"] = _view([])
    r = await checker._check_firewall()
    assert r["status"] == "initializing"


async def test_nft_firewall_missing_and_unexpected(checker, nft_fw, kv):
    kv.data["setup:zones_ready"] = {"timestamp": "2020-01-01T00:00:00+00:00"}
    nft_fw["view"] = _view(list(names.FORWARD_DISPATCH[:-1]) + ["ROGUE"])
    r = await checker._check_firewall()
    assert r["reason"] == "forward_flushed"
    assert r["forward_missing"] == [names.FORWARD_DISPATCH[-1]]
    assert r["forward_unexpected"] == ["ROGUE"]
    assert "missing jumps" in r["message"] and "unexpected: ROGUE" in r["message"]


async def test_nft_firewall_out_of_order(checker, nft_fw, kv):
    kv.data["setup:zones_ready"] = {"timestamp": "2020-01-01T00:00:00+00:00"}
    order = list(names.FORWARD_DISPATCH)
    order[0], order[1] = order[1], order[0]
    nft_fw["view"] = _view(order)
    r = await checker._check_firewall()
    assert r["reason"] == "forward_flushed"
    assert "dispatch out of order" in r["message"] and r["forward_rule_count"] == 0


async def test_bridges_all_up_partial_and_down(checker, sysfs):
    sysfs.add("br-a", "up")
    sysfs.add("br-b", "unknown")
    sysfs.add("br-c")
    r = await checker._check_bridges(["br-a", "br-b", "br-c", "br-x"])
    assert r["status"] == "healthy"
    assert r["bridges"]["br-x"] == "not_configured"
    assert r["up_count"] == 3 and r["total"] == 3

    sysfs.add("br-d", "down")
    r = await checker._check_bridges(["br-a", "br-d"])
    assert r["reason"] == "bridges_partial_down" and r["details"]["names"] == "br-d"

    r = await checker._check_bridges(["br-d"])
    assert r["status"] == "error" and r["reason"] == "bridges_all_down"

    assert (await checker._check_bridges(["nothing"]))["status"] == "healthy"


async def test_bridges_interface_error_and_sync_fallback(checker, sysfs, monkeypatch):
    async def boom(_n):
        raise RuntimeError("x")

    monkeypatch.setattr(checker, "_check_interface_exists", boom)
    r = await checker._check_bridges(["br-a"])
    assert r["bridges"] == {"br-a": "error"} and r["status"] == "error"


async def test_interface_exists_without_aiofiles(checker, sysfs, monkeypatch):
    monkeypatch.setattr(dh, "AIOFILES_AVAILABLE", False)
    sysfs.add("eth9", "up")
    assert await checker._check_interface_exists("eth9") is True
    sysfs.files["/sys/class/net/eth9/operstate"] = OSError("gone")
    assert await checker._check_interface_exists("eth9") is False


async def test_check_bridges_unexpected_error(checker, monkeypatch):
    r = await checker._check_bridges(None)
    assert r["reason"] == "check_exception"


@pytest.mark.parametrize(
    ("health", "status", "reason"),
    [
        ({"status": "healthy", "circuit_breaker": "closed"}, "healthy", None),
        ({"status": "degraded", "circuit_breaker": "open"}, "degraded", "circuit_open"),
        (
            {"status": "degraded", "circuit_breaker": "closed"},
            "degraded",
            "latency_high",
        ),
        (
            {"status": "unhealthy", "error": "Database read/write test failed"},
            "unhealthy",
            "rw_test_failed",
        ),
        (
            {"status": "unhealthy", "error": "conn refused", "error_type": "OSError"},
            "unhealthy",
            "connection_failed",
        ),
    ],
)
async def test_redis_check(checker, monkeypatch, health, status, reason):
    async def _h():
        return health

    monkeypatch.setattr(health_db, "check_database_health", _h)
    r = await checker._check_redis()
    assert r["status"] == status
    assert r.get("reason") == reason


async def test_redis_check_exception(checker, monkeypatch):
    async def _h():
        raise RuntimeError("x")

    monkeypatch.setattr(health_db, "check_database_health", _h)
    assert (await checker._check_redis())["reason"] == "check_exception"


@pytest.fixture
def secmon(monkeypatch):
    st = {"beat": {"age_sec": 5.0, "active_threats": 1, "blocked_ips": 2}, "status": {}}

    async def _beat():
        return st["beat"]

    async def _status():
        if isinstance(st["status"], BaseException):
            raise st["status"]
        return st["status"]

    sm = security_monitor_mod.security_monitor
    monkeypatch.setattr(sm, "get_heartbeat", _beat)
    monkeypatch.setattr(sm, "get_security_status", _status)
    return st


async def test_security_monitor_healthy(checker, secmon):
    r = await checker._check_security_monitor()
    assert r == {
        "status": "healthy",
        "heartbeat_age_sec": 5.0,
        "active_threats": 1,
        "blocked_ips": 2,
    }


async def test_security_monitor_status_query_failed(checker, secmon):
    secmon["status"] = {"error": "redis timeout"}
    r = await checker._check_security_monitor()
    assert r["reason"] == "status_query_failed" and r["error"] == "redis timeout"


async def test_security_monitor_stale_or_missing_heartbeat(checker, secmon):
    secmon["beat"] = {"age_sec": 10_000}
    assert (await checker._check_security_monitor())["reason"] == "monitor_not_running"
    secmon["beat"] = None
    secmon["status"] = {"active_threats": 9}
    r = await checker._check_security_monitor()
    assert r["reason"] == "monitor_not_running" and r["active_threats"] == 9


async def test_security_monitor_exception(checker, secmon):
    secmon["status"] = RuntimeError("x")
    r = await checker._check_security_monitor()
    assert r["status"] == "degraded" and r["reason"] == "check_exception"


@pytest.fixture
def wlan(monkeypatch, sysfs, checker):
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "WLAN_INTERFACE", "wlan7")
    running = {"hostapd": True}

    async def _running(name):
        return running.get(name, False)

    monkeypatch.setattr(checker, "_is_process_running", _running)
    return running


async def test_wifi_missing_interface(checker, wlan):
    r = await checker._check_wifi()
    assert r["status"] == "not_available" and r["interface"] == "wlan7"


async def test_wifi_states(checker, wlan, sysfs, monkeypatch):
    sysfs.add("wlan7", "up")
    assert (await checker._check_wifi())["status"] == "healthy"
    sysfs.add("wlan7", "unknown")
    assert (await checker._check_wifi())["status"] == "healthy"
    wlan["hostapd"] = False
    assert (await checker._check_wifi())["reason"] == "hostapd_not_running"
    sysfs.add("wlan7", "dormant")
    r = await checker._check_wifi()
    assert r["status"] == "down" and r["details"]["operstate"] == "dormant"
    monkeypatch.setattr(dh, "AIOFILES_AVAILABLE", False)
    sysfs.add("wlan7", "up")
    assert (await checker._check_wifi())["status"] == "healthy"


async def test_wifi_operstate_unreadable_and_crash(checker, wlan, sysfs):
    sysfs.add("wlan7")
    r = await checker._check_wifi()
    assert r["reason"] == "operstate_unreadable"
    sysfs.files["/sys/class/net/wlan7/operstate"] = None
    r = await checker._check_wifi()
    assert r["status"] == "unknown" and r["reason"] == "check_exception"


@pytest.fixture
def procs(monkeypatch, checker):
    st = {"proc": FakeProc(0), "raise": None, "running": set(), "calls": []}

    async def _exec(*cmd, **_kw):
        st["calls"].append(cmd)
        if st["raise"]:
            raise st["raise"]
        return st["proc"]

    async def _running(name):
        return name in st["running"]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _exec)
    monkeypatch.setattr(checker, "_is_process_running", _running)
    return st


async def test_unbound_states(checker, procs):
    assert (await checker._check_unbound())["status"] == "healthy"
    procs["proc"] = FakeProc(1)
    assert (await checker._check_unbound())["reason"] == "unbound_not_running"
    procs["running"].add("unbound")
    assert (await checker._check_unbound())["reason"] == "control_unavailable"
    procs["proc"] = FakeProc(raise_timeout=True)
    r = await checker._check_unbound()
    assert r["reason"] == "control_timeout" and procs["proc"].killed


@pytest.mark.parametrize("method", ["_check_unbound", "_check_unbound_resolver"])
async def test_unbound_timeout_without_signal_permission(
    checker, procs, monkeypatch, method
):
    proc = FakeProc(raise_timeout=True)
    procs["proc"] = proc
    monkeypatch.setattr(dh.os.path, "isfile", lambda path: True)

    def denied():
        raise PermissionError(1, "Operation not permitted")

    drains = []

    def capture(coro, *args, **kwargs):
        drains.append(True)
        coro.close()

    monkeypatch.setattr(proc, "kill", denied)
    monkeypatch.setattr(dh, "spawn_bg", capture)
    result = await getattr(checker, method)()
    assert result["reason"] == "control_timeout"
    assert drains == [True]


async def test_unbound_control_missing(checker, procs):
    procs["raise"] = FileNotFoundError()
    assert (await checker._check_unbound())["reason"] == "not_installed"
    procs["running"].add("unbound")
    assert (await checker._check_unbound())["reason"] == "control_binary_missing"
    procs["raise"] = PermissionError("doas")
    assert (await checker._check_unbound())["reason"] == "check_exception"


async def test_unbound_resolver_states(checker, procs, monkeypatch, tmp_path):
    conf = tmp_path / "unbound-resolver.conf"
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "UNBOUND_RESOLVER_CONF", str(conf))
    r = await checker._check_unbound_resolver()
    assert r["status"] == "not_available"
    conf.write_text("server:\n")
    assert (await checker._check_unbound_resolver())["status"] == "healthy"
    assert str(conf) in procs["calls"][-1]
    procs["proc"] = FakeProc(3)
    assert (await checker._check_unbound_resolver())["reason"] == "resolver_not_running"
    procs["proc"] = FakeProc(raise_timeout=True)
    assert (await checker._check_unbound_resolver())["reason"] == "control_timeout"
    procs["raise"] = FileNotFoundError()
    assert (await checker._check_unbound_resolver())["reason"] == "not_installed"
    procs["raise"] = RuntimeError("x")
    assert (await checker._check_unbound_resolver())["reason"] == "check_exception"


async def test_dnsmasq(checker, procs, monkeypatch):
    assert (await checker._check_dnsmasq())["reason"] == "dnsmasq_not_running"
    procs["running"].add("dnsmasq")
    assert (await checker._check_dnsmasq())["status"] == "healthy"

    async def boom(_n):
        raise RuntimeError("x")

    monkeypatch.setattr(checker, "_is_process_running", boom)
    assert (await checker._check_dnsmasq())["reason"] == "check_exception"


def test_scan_proc_for_process(monkeypatch):
    monkeypatch.setattr(dh.os.path, "isdir", lambda p: p == "/proc")
    monkeypatch.setattr(dh.os, "listdir", lambda p: ["self", "1", "2", "3"])
    monkeypatch.setattr(
        dh,
        "open",
        fake_open_factory(
            {"/proc/1/comm": PermissionError("x"), "/proc/2/comm": "dnsmasq\n"}
        ),
        raising=False,
    )
    assert dh.DashboardHealthChecker._scan_proc_for_process("dnsmasq") is True
    assert dh.DashboardHealthChecker._scan_proc_for_process("hostapd") is False
    monkeypatch.setattr(dh.os.path, "isdir", lambda p: False)
    assert dh.DashboardHealthChecker._scan_proc_for_process("dnsmasq") is False


async def test_is_process_running_wraps_scan(monkeypatch):
    c = dh.DashboardHealthChecker()
    monkeypatch.setattr(
        dh.DashboardHealthChecker,
        "_scan_proc_for_process",
        staticmethod(lambda n: True),
    )
    assert await c._is_process_running("x") is True

    def boom(n):
        raise RuntimeError("x")

    monkeypatch.setattr(
        dh.DashboardHealthChecker, "_scan_proc_for_process", staticmethod(boom)
    )
    assert await c._is_process_running("x") is False
