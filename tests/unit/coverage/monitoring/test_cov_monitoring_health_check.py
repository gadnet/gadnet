from __future__ import annotations

import asyncio
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_monitoring_helpers import FakeKV
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.network as network_pkg
from api.core import config as core_config
from api.core import database as core_database
from api.core.exceptions import HTTPServiceUnavailableError
from api.core.health import database as health_db
from api.infrastructure import error_handling
from api.monitoring import health_check as hc
from api.security import alerting as alerting_mod
from api.security import monitor as security_monitor_mod

@pytest.fixture
def kv(monkeypatch):
    store = FakeKV()
    monkeypatch.setattr(core_database, "db", store)
    return store


@pytest.fixture
def sent_alerts(monkeypatch, tmp_path):
    monkeypatch.setattr(
        hc.get_config().database, "BACKUP_DIR", str(tmp_path / "backups")
    )
    sent: list[dict] = []

    async def _send(**kw):
        sent.append(kw)

    monkeypatch.setattr(
        alerting_mod.security_alerting, "send_security_alert", _send, raising=False
    )
    return sent


@pytest.fixture
def subsystems(monkeypatch, kv, sent_alerts, tmp_path):
    monkeypatch.chdir(tmp_path)
    state = {
        "db": {"status": "healthy", "latency_ms": 1.0, "circuit_breaker": "closed"},
        "security": {"active_threats": 2, "blocked_ips": 3},
        "errors": {
            "total_errors": 1,
            "recovery_rate_percent": 90,
            "critical_errors": 0,
        },
    }

    async def _db_health():
        if isinstance(state["db"], BaseException):
            raise state["db"]
        return dict(state["db"])

    async def _sec_status():
        if isinstance(state["security"], BaseException):
            raise state["security"]
        return state["security"]

    async def _err_stats():
        if isinstance(state["errors"], BaseException):
            raise state["errors"]
        return state["errors"]

    monkeypatch.setattr(health_db, "check_database_health", _db_health)
    monkeypatch.setattr(
        security_monitor_mod.security_monitor, "get_security_status", _sec_status
    )
    monkeypatch.setattr(
        error_handling.error_handler, "get_error_statistics", _err_stats
    )

    class _Task:
        def __init__(self, done):
            self._done = done

        def done(self):
            return self._done

    async def _router_status():
        raise AssertionError("/health must not run the router-status probe")

    nm = SimpleNamespace(
        _monitoring_task=_Task(False),
        get_router_status=_router_status,
        last_router_status=SimpleNamespace(status="online"),
        last_router_status_at=None,
    )
    fw = SimpleNamespace(enabled=True, last_init_error=None)
    zm = SimpleNamespace(_initialized=True, last_init_error=None)
    monkeypatch.setattr(network_pkg, "network_monitor", nm)
    monkeypatch.setattr(network_pkg, "firewall_manager", fw)
    monkeypatch.setattr(network_pkg, "zone_manager", zm)
    state.update(nm=nm, fw=fw, zm=zm, Task=_Task)
    return state


def _client(peer: str = "127.0.0.1"):
    app = FastAPI()
    app.include_router(hc.health_router)
    return TestClient(app, raise_server_exceptions=False, client=(peer, 50000))


def test_livez():
    r = _client().get("/livez")
    assert r.status_code == 200
    assert r.json() == {"status": "alive", "version": hc.BACKEND_VERSION}


def test_readyz_ready_and_not_ready(kv):
    assert _client().get("/readyz").json() == {"status": "ready"}
    kv.fail = True
    r = _client().get("/readyz")
    assert r.status_code == 503
    assert r.json() == {"status": "not_ready", "reason": "database unavailable"}


def test_health_healthy(subsystems):
    r = _client().get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "healthy"
    assert body["degraded_subsystems"] == []
    assert body["services"]["network_monitor"]["router_status"] == "online"
    assert body["system"]["error_handling"]["recovery_rate"] == 90
    assert body["security"]["blocked_ips"] == 3
    assert body["services"]["backups"]["status"] == "no_backups"


def test_health_degraded_sets_header(subsystems):
    subsystems["nm"]._monitoring_task = subsystems["Task"](True)
    r = _client().get("/health")
    assert r.status_code == 200
    assert r.headers["X-Health-Status"] == "degraded"
    assert r.json()["degraded_subsystems"] == ["network_monitor=stopped"]


def test_health_unhealthy_is_503(subsystems):
    subsystems["db"] = RuntimeError("redis gone")
    r = _client().get("/health")
    assert r.status_code == 503
    body = r.json()
    assert body["services"]["database"]["error"] == "redis gone"
    assert "database=unhealthy" in body["degraded_subsystems"]


def test_health_internal_failure_is_503(subsystems, monkeypatch):
    def boom(_):
        raise RuntimeError("logic")

    monkeypatch.setattr(hc, "_determine_overall_status", boom)
    r = _client().get("/health")
    assert r.status_code == 503
    assert r.json()["error"] == "Health check system failure"


async def test_database_check_keeps_error_and_triggers_side_checks(subsystems):
    subsystems["db"] = {
        "status": "degraded",
        "circuit_breaker": "open",
        "error": "x" * 300,
    }
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_database_health(data)
    assert data["services"]["database"]["status"] == "degraded"
    assert len(data["services"]["database"]["error"]) == 100


async def test_security_check_degraded_on_error(subsystems):
    subsystems["security"] = RuntimeError("no monitor")
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_security_health(data)
    assert data["security"] == {"monitor_status": "degraded", "error": "no monitor"}


async def test_error_handler_check_swallows(subsystems):
    subsystems["errors"] = RuntimeError("x")
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_error_handler_health(data)
    assert data["system"] == {}


async def test_network_check_error_and_missing_router_status(subsystems):
    subsystems["nm"].last_router_status = None
    subsystems["nm"]._monitoring_task = None
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_network_health(data)
    assert data["services"]["network_monitor"]["status"] == "stopped"
    assert data["services"]["network_monitor"]["router_status"] == "unknown"
    assert data["services"]["network_monitor"]["status_age_seconds"] is None

    class _BrokenTask:
        def done(self):
            raise RuntimeError("nm down")

    subsystems["nm"]._monitoring_task = _BrokenTask()
    await hc._check_network_health(data)
    assert data["services"]["network_monitor"] == {
        "status": "degraded",
        "error": "nm down",
    }


async def test_network_check_reads_the_loop_result_without_probing(
    subsystems, monkeypatch
):
    monkeypatch.setattr(hc.time, "monotonic", lambda: 100.0)
    subsystems["nm"].last_router_status = SimpleNamespace(status="warning")
    subsystems["nm"].last_router_status_at = 58.0
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_network_health(data)
    entry = data["services"]["network_monitor"]
    assert entry["router_status"] == "warning"
    assert entry["status_age_seconds"] == 42.0
    assert entry["status"] == "healthy"


def test_health_remote_caller_gets_only_status_and_pid(subsystems):
    r = _client(peer="192.168.1.6").get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "healthy", "startup_pid": hc.STARTUP_PID}


def test_health_remote_caller_degraded_and_unhealthy_stay_minimal(subsystems):
    subsystems["nm"]._monitoring_task = subsystems["Task"](True)
    r = _client(peer="192.168.1.6").get("/health")
    assert r.status_code == 200
    assert r.headers["X-Health-Status"] == "degraded"
    assert r.json() == {"status": "degraded", "startup_pid": hc.STARTUP_PID}

    subsystems["db"] = RuntimeError("redis gone")
    r = _client(peer="192.168.1.6").get("/health")
    assert r.status_code == 503
    assert r.json() == {"status": "unhealthy", "startup_pid": hc.STARTUP_PID}


def test_health_remote_caller_internal_failure_is_bare(subsystems, monkeypatch):
    def boom(_):
        raise RuntimeError("logic")

    monkeypatch.setattr(hc, "_determine_overall_status", boom)
    r = _client(peer="192.168.1.6").get("/health")
    assert r.status_code == 503
    assert r.json() == {"status": "unhealthy"}


def test_health_ipv6_loopback_gets_detail(subsystems):
    body = _client(peer="::1").get("/health").json()
    assert body["services"]["firewall"]["status"] == "healthy"


def test_health_reports_topology_recovery_without_exposing_details_remotely(subsystems):
    subsystems["zm"].topology_recovery_required = True

    with _client() as client:
        response = client.get("/health")
        body = response.json()
        assert response.status_code == 200
        assert body["status"] == "degraded"
        assert "zone_manager=degraded" in body["degraded_subsystems"]
        assert body["services"]["zone_manager"] == {
            "status": "degraded",
            "initialized": True,
            "topology_recovery_required": True,
        }

        subsystems["zm"].topology_recovery_required = False
        recovered = client.get("/health").json()
        assert recovered["status"] == "healthy"
        assert "topology_recovery_required" not in recovered["services"]["zone_manager"]

    subsystems["zm"].topology_recovery_required = True
    with _client(peer="192.168.1.6") as client:
        public = client.get("/health").json()
    assert public["status"] == "degraded"
    assert "services" not in public


@pytest.mark.parametrize(
    ("fw", "zm", "fw_status", "zm_status"),
    [
        (None, None, "unknown", "unknown"),
        (
            SimpleNamespace(enabled=False, last_init_error=None),
            SimpleNamespace(_initialized=False, last_init_error=None),
            "disabled",
            "not_initialized",
        ),
        (
            SimpleNamespace(enabled=True, last_init_error="chain missing"),
            SimpleNamespace(_initialized=True, last_init_error="zones broke"),
            "degraded",
            "degraded",
        ),
    ],
)
async def test_firewall_check_states(
    subsystems, monkeypatch, fw, zm, fw_status, zm_status
):
    monkeypatch.setattr(network_pkg, "firewall_manager", fw)
    monkeypatch.setattr(network_pkg, "zone_manager", zm)
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_firewall_health(data)
    assert data["services"]["firewall"]["status"] == fw_status
    assert data["services"]["zone_manager"]["status"] == zm_status
    if fw_status == "degraded":
        assert data["services"]["firewall"]["init_error"] == "chain missing"
        assert data["services"]["zone_manager"]["init_error"] == "zones broke"


async def test_firewall_check_attribute_error_is_unknown(subsystems, monkeypatch):
    monkeypatch.setattr(network_pkg, "firewall_manager", SimpleNamespace())
    data = {"services": {}, "security": {}, "system": {}}
    await hc._check_firewall_health(data)
    assert data["services"]["firewall"] == {"status": "unknown"}
    assert data["services"]["zone_manager"] == {"status": "unknown"}


def test_determine_overall_status():
    def mk(**s):
        return {
            "services": {k: {"status": v} for k, v in s.items() if k != "security"},
            "security": {"monitor_status": s.get("security", "healthy")},
        }

    base = {
        "database": "healthy",
        "network_monitor": "healthy",
        "firewall": "healthy",
        "zone_manager": "healthy",
    }
    assert hc._determine_overall_status(mk(**base)) == "healthy"
    assert (
        hc._determine_overall_status(mk(**{**base, "zone_manager": "not_initialized"}))
        == "degraded"
    )
    assert hc._determine_overall_status(mk(**{**base, "firewall": "disabled"})) == (
        "degraded"
    )
    assert hc._determine_overall_status(mk(**{**base, "security": "unhealthy"})) == (
        "unhealthy"
    )


async def test_collect_snapshot_without_network(subsystems):
    snap = await hc.collect_health_snapshot(include_network=False)
    assert snap["services"]["network_monitor"] == {"status": "healthy"}
    assert snap["status"] == "healthy"


async def test_health_status_detail_and_level(subsystems, monkeypatch):
    assert await hc._get_health_status_level() == "healthy"

    async def boom(**_kw):
        raise RuntimeError("x")

    monkeypatch.setattr(hc, "collect_health_snapshot", boom)
    assert await hc._get_health_status_detail() == (
        "unhealthy",
        ["health_probe=exception"],
    )


async def test_get_health_status(kv):
    assert (await hc.get_health_status())["database"] == "unknown"
    kv.data["health_test_key"] = "1"
    assert (await hc.get_health_status())["database"] == "healthy"
    kv.fail = True
    out = await hc.get_health_status()
    assert out["status"] == "degraded" and out["error"] == "storage down"


async def test_redis_ping_and_restart_flags(kv):
    assert await hc._check_redis_ping() is True
    assert await hc._read_restart_in_progress() is False
    kv.data["restart:heartbeat"] = "1"
    assert await hc._read_restart_in_progress() is True
    kv.data = {"restart:in_progress": "1"}
    assert await hc._read_restart_in_progress() is True
    kv.fail = True
    assert await hc._check_redis_ping() is False


@pytest.mark.parametrize(
    ("new", "severity"),
    [("open", "high"), ("half_open", "medium"), ("closed", "low"), ("weird", "low")],
)
async def test_circuit_breaker_alerts_only_on_change(kv, sent_alerts, new, severity):
    await hc._check_circuit_breaker_status({"circuit_breaker": "first"})
    assert sent_alerts == []
    await hc._check_circuit_breaker_status({"circuit_breaker": new})
    assert sent_alerts[0]["severity"] == severity
    assert sent_alerts[0]["details"]["previous_status"] == "first"
    await hc._check_circuit_breaker_status({"circuit_breaker": new})
    assert len(sent_alerts) == 1
    assert kv.sets[-1] == ("circuit_breaker_last_status", new, 3600)


async def test_circuit_breaker_swallows_storage_error(kv, sent_alerts):
    kv.fail = True
    await hc._check_circuit_breaker_status({"circuit_breaker": "open"})
    assert sent_alerts == []


async def test_backup_integrity_states(monkeypatch, tmp_path, sent_alerts):
    monkeypatch.chdir(tmp_path)
    data = {"services": {}}
    await hc._check_backup_integrity(data)
    assert data["services"]["backups"]["status"] == "no_backups"

    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "notes.txt").write_text("x")
    await hc._check_backup_integrity(data)
    assert data["services"]["backups"] == {"status": "no_backups", "count": 0}

    (tmp_path / "backups" / "b1.enc").write_bytes(b"data")
    (tmp_path / "backups" / "b2.enc").write_bytes(b"data")
    await hc._check_backup_integrity(data)
    assert data["services"]["backups"]["status"] == "readable"
    assert data["services"]["backups"]["readable"] == 2
    assert data["services"]["backups"]["verified"] == 0
    assert data["services"]["backups"]["verification_scope"] == "readability_only"
    assert data["services"]["backups"]["integrity_verified"] is False
    assert data["services"]["backups"]["restore_verified"] is False
    assert data["services"]["backups"]["freshness_checked"] is False
    assert sent_alerts == []


async def test_readable_header_never_claims_a_damaged_backup_is_verified(
    monkeypatch, tmp_path, sent_alerts
):
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "latest.enc").write_bytes(
        b"x" * 100 + b"damaged encrypted payload"
    )
    data = {"services": {}}
    await hc._check_backup_integrity(data)
    result = data["services"]["backups"]
    assert result["readable"] == result["checked"] == 1
    assert result["verified"] == 0
    assert result["integrity_verified"] is False
    assert result["restore_verified"] is False
    assert result["status"] != "healthy"


async def test_backup_integrity_reports_corruption(monkeypatch, tmp_path, sent_alerts):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "a.enc").write_bytes(b"")
    data = {"services": {}}
    await hc._check_backup_integrity(data)
    assert data["services"]["backups"]["status"] == "degraded"
    assert data["services"]["backups"]["corrupted"] == 1
    assert sent_alerts[0]["details"]["corrupted_files"] == ["a.enc"]


async def test_backup_alert_names_the_corrupted_file(
    monkeypatch, tmp_path, sent_alerts
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "2026-10-01.enc").write_bytes(b"")
    (tmp_path / "backups" / "2026-10-02.enc").write_bytes(b"ok")
    (tmp_path / "backups" / "2026-10-03.enc").write_bytes(b"ok")
    await hc._check_backup_integrity({"services": {}})
    assert sent_alerts[0]["details"]["corrupted_files"] == ["2026-10-01.enc"]


async def test_backup_integrity_unreadable_file_and_crash(
    monkeypatch, tmp_path, sent_alerts
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "x.enc").write_bytes(b"abc")
    real_getsize = hc.os.path.getsize

    def _getsize(p):
        if p.endswith("x.enc"):
            raise OSError("io error")
        return real_getsize(p)

    monkeypatch.setattr(hc.os.path, "getsize", _getsize)
    data = {"services": {}}
    await hc._check_backup_integrity(data)
    assert data["services"]["backups"]["corrupted"] == 1

    def _listdir(_):
        raise PermissionError("denied")

    monkeypatch.setattr(hc.os, "listdir", _listdir)
    await hc._check_backup_integrity(data)
    assert data["services"]["backups"]["status"] == "check_failed"


def _fake_subprocess(monkeypatch, handler):
    calls = []

    def _run(cmd, **_kw):
        calls.append(cmd)
        return handler(cmd)

    monkeypatch.setattr(
        hc,
        "subprocess",
        SimpleNamespace(run=_run, TimeoutExpired=subprocess.TimeoutExpired),
    )
    return calls


def _res(rc=0, out=b"", err=b""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


async def test_dns_nslookup_success_and_port_flag(monkeypatch):
    calls = _fake_subprocess(
        monkeypatch, lambda c: _res(0, b"Name: a.lan\nAddress: 1.2.3.4")
    )
    assert await hc._check_dns_resolution("a.lan", "10.0.0.1", 5353) is True
    assert calls[0] == ["nslookup", "-port=5353", "a.lan", "10.0.0.1"]


async def test_dns_busybox_nxdomain_falls_to_dig(monkeypatch):
    def handler(cmd):
        if cmd[0] == "nslookup":
            return _res(0, b"** server can't find a.lan: NXDOMAIN")
        return _res(0, b"1.2.3.4\n")

    calls = _fake_subprocess(monkeypatch, handler)
    assert await hc._check_dns_resolution("a.lan") is True
    assert calls[1][0] == "dig"


async def test_dns_all_tools_fail(monkeypatch):
    def handler(cmd):
        if cmd[0] == "nslookup":
            raise FileNotFoundError
        return _res(0, b"   ")

    _fake_subprocess(monkeypatch, handler)
    assert await hc._check_dns_resolution("a.lan") is False


async def test_dns_success_exit_with_only_server_header_is_not_a_record(monkeypatch):
    def handler(cmd):
        if cmd[0] == "nslookup":
            return _res(0, b"Server: 127.0.0.1\nAddress: 127.0.0.1#5354\nSERVFAIL")
        return _res(0, b"alias.example.\n")

    calls = _fake_subprocess(monkeypatch, handler)
    assert await hc._check_dns_resolution("a.lan") is False
    assert calls[1][1] == "-r"

    def timeouts(cmd):
        raise subprocess.TimeoutExpired(cmd, 5)

    _fake_subprocess(monkeypatch, timeouts)
    assert await hc._check_dns_resolution("a.lan") is False

    _fake_subprocess(monkeypatch, lambda c: _res(1))
    assert await hc._check_dns_resolution("a.lan") is False


async def test_dns_executor_failure_is_false(monkeypatch):
    class _Loop:
        def run_in_executor(self, *_a):
            raise RuntimeError("no executor")

    monkeypatch.setattr(hc.asyncio, "get_event_loop", lambda: _Loop())
    assert await hc._check_dns_resolution("a.lan") is False


@pytest.fixture
def device_mode(monkeypatch):
    monkeypatch.setattr(core_config, "IS_WINDOWS", False)
    monkeypatch.setattr(core_config, "IS_DEVELOPMENT", False)

    flags = {"nft": False}

    return flags


async def test_egress_dev_host_is_true(monkeypatch):
    monkeypatch.setattr(core_config, "IS_WINDOWS", True)
    assert await hc._check_internet_egress() is True


async def test_egress_no_default_route_is_false(device_mode, monkeypatch):
    _fake_subprocess(monkeypatch, lambda c: _res(0, b""))
    assert await hc._check_internet_egress() is False


async def test_egress_route_probe_unavailable_continues(device_mode, monkeypatch):
    def handler(cmd):
        raise FileNotFoundError

    _fake_subprocess(monkeypatch, handler)
    from api.monitoring import nft_state

    monkeypatch.setattr(nft_state, "read_table", AsyncMock())
    monkeypatch.setattr(nft_state, "has_masquerade", lambda _table: True)
    assert await hc._check_internet_egress() is True
    _fake_subprocess(monkeypatch, lambda c: _res(2))
    assert await hc._check_internet_egress() is True

    class _Loop:
        def run_in_executor(self, *_a):
            raise RuntimeError("no executor")

    monkeypatch.setattr(hc.asyncio, "get_event_loop", lambda: _Loop())
    assert await hc._check_internet_egress() is True


async def test_egress_nftables_paths(device_mode, monkeypatch):
    from api.monitoring import nft_state

    device_mode["nft"] = True
    _fake_subprocess(monkeypatch, lambda c: _res(0, b"default via 1.1.1.1"))

    async def _table(**_kw):
        return nft_state.TableView(chains=[], rules=[])

    monkeypatch.setattr(nft_state, "read_table", _table)
    assert await hc._check_internet_egress() is False

    async def _fail(**_kw):
        raise RuntimeError("priv wrapper refused")

    monkeypatch.setattr(nft_state, "read_table", _fail)
    assert await hc._check_internet_egress() is True


def test_certificate_files(monkeypatch, tmp_path):
    cert, key = tmp_path / "s.pem", tmp_path / "s.key"
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "SERVER_CERT_PATH", str(cert))
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "SERVER_KEY_PATH", str(key))
    assert hc._check_certificate_files() is False
    cert.write_text("c")
    key.write_text("k")
    assert hc._check_certificate_files() is True


SEP = "=" * 46


def test_read_last_restart_verdict(tmp_path):
    log = tmp_path / "restart.log"
    assert hc.read_last_restart_verdict(str(log)) is None
    log.write_text("")
    assert hc.read_last_restart_verdict(str(log)) is None
    log.write_text(f"{SEP}\nold\n{SEP}\nRESTART COMPLETED SUCCESSFULLY\n{SEP}\n")
    assert hc.read_last_restart_verdict(str(log)) == {
        "completed": True,
        "with_issues": False,
        "failed_checks": [],
    }
    log.write_text(
        f"{SEP}\nRESTART COMPLETED WITH ISSUES\n"
        "port=1 health=0 dns=?\ngadnet_start_rc=3 zones=1\n"
        f"{SEP}\n"
    )
    v = hc.read_last_restart_verdict(str(log))
    assert v["with_issues"] and not v["completed"]
    assert v["failed_checks"] == ["health", "dns", "gadnet_start_rc=3"]


@pytest.fixture
def restart_env(monkeypatch, tmp_path, kv):
    log = tmp_path / "restart.log"
    monkeypatch.setattr(hc, "RESTART_LOG_PATH", str(log))
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "GADNET_HOSTNAME", "gadnet.lan")
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "ROUTER_IP", "10.9.0.1")
    st = {
        "dns": True,
        "redis": True,
        "certs": True,
        "health": ("healthy", []),
        "egress": True,
        "restart": False,
    }

    async def _dns(domain, ip):
        st["dns_args"] = (domain, ip)
        return st["dns"]

    async def _redis():
        return st["redis"]

    async def _health():
        return st["health"]

    async def _egress():
        return st["egress"]

    async def _restart():
        return st["restart"]

    monkeypatch.setattr(hc, "_check_dns_resolution", _dns)
    monkeypatch.setattr(hc, "_check_redis_ping", _redis)
    monkeypatch.setattr(hc, "_check_certificate_files", lambda: st["certs"])
    monkeypatch.setattr(hc, "_get_health_status_detail", _health)
    monkeypatch.setattr(hc, "_check_internet_egress", _egress)
    monkeypatch.setattr(hc, "_read_restart_in_progress", _restart)
    st["log"] = log
    return st


async def test_restart_status_missing_log_is_503(restart_env):
    with pytest.raises(HTTPServiceUnavailableError):
        await hc.get_restart_status()


async def test_restart_status_unreadable_log_is_503(restart_env):
    restart_env["log"].mkdir()
    with pytest.raises(HTTPServiceUnavailableError):
        await hc.get_restart_status()


async def test_restart_status_all_green(restart_env):
    restart_env["log"].write_text(
        f"{SEP}\nlistening\nSERVICES_READY: yes\nRESTART COMPLETED SUCCESSFULLY\n{SEP}\n"
    )
    r = await hc.get_restart_status()
    assert r.success and r.redirect_ready and r.handover_ready
    assert r.services_ready_in_log
    assert r.admin_domain == "admin.gadnet.lan" and r.router_ip == "10.9.0.1"
    assert restart_env["dns_args"] == ("admin.gadnet.lan", "10.9.0.1")
    assert r.message.startswith("All services ready")


async def test_restart_status_lock_held_blocks_handover(restart_env):
    restart_env["log"].write_text("RESTART COMPLETED SUCCESSFULLY")
    restart_env["restart"] = True
    r = await hc.get_restart_status()
    assert r.redirect_ready and not r.handover_ready
    assert r.message.startswith("Restart still in progress")


async def test_restart_status_settling(restart_env):
    restart_env["log"].write_text("listening")
    restart_env["health"] = ("degraded", ["firewall=degraded"])
    restart_env["egress"] = False
    r = await hc.get_restart_status()
    assert r.redirect_ready and not r.success
    assert "still settling: firewall=degraded, internet" in r.message
    restart_env["health"] = ("healthy", [])
    restart_env["egress"] = True
    r = await hc.get_restart_status()
    assert r.message == "Admin panel ready — redirecting to admin panel"


async def test_restart_status_names_what_is_missing(restart_env):
    restart_env["log"].write_text("starting")
    restart_env.update(
        dns=False, redis=False, certs=False, health=("unhealthy", ["database=x"])
    )
    r = await hc.get_restart_status()
    assert not r.redirect_ready
    assert r.message == (
        "Service not yet ready, waiting for: DNS, Redis, certificates, "
        "health (unhealthy: database=x)"
    )
    restart_env.update(dns=True, redis=True, certs=True, health=("unhealthy", []))
    r = await hc.get_restart_status()
    assert r.message.endswith("health (unhealthy)")


def test_restart_status_route_serialises(restart_env):
    restart_env["log"].write_text("RESTART COMPLETED SUCCESSFULLY")
    r = _client().get("/api/restart-status")
    assert r.status_code == 200
    assert r.json()["startup_pid"] == hc.STARTUP_PID


async def test_health_route_runs_checks_concurrently(subsystems, monkeypatch):
    started: list[str] = []
    gate = asyncio.Event()

    async def slow(data):
        started.append("db")
        await gate.wait()
        data["services"]["database"] = {"status": "healthy"}

    async def fast(data):
        started.append("sec")
        gate.set()
        data["security"] = {"monitor_status": "healthy"}

    monkeypatch.setattr(hc, "_check_database_health", slow)
    monkeypatch.setattr(hc, "_check_security_health", fast)
    out = await asyncio.wait_for(hc.health_check(), timeout=2)
    assert out["status"] == "healthy"
    assert json.dumps(started) and set(started) == {"db", "sec"}
