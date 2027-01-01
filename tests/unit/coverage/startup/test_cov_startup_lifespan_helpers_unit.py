from __future__ import annotations

import asyncio
import ssl
import types

import pytest
from _cov_startup_lifespan_helpers import (
    AsyncioProxy,
    Events,
    OsProxy,
    afn,
    install_module,
    obj,
    patch_pkg,
)

from api.core.lifespan_context import LifespanContext
from api.startup import lifespan as lf

def test_stepwise_turns_cumulative_marks_into_durations():
    marks = {"a": 1.0, "b": 3.5, "c": 4.0}
    assert list(lf._stepwise(marks)) == [("a", 1.0), ("b", 2.5), ("c", 0.5)]


def test_record_phase_stores_error_repr_and_plain_string(monkeypatch):
    monkeypatch.setattr(lf, "STARTUP_PHASES", {})
    lf._record_phase("x", "failed", duration_ms=5, error=ValueError("bad"))
    lf._record_phase("y", "failed", error="text reason")
    lf._record_phase("z", "ok")
    assert lf.STARTUP_PHASES["x"] == {
        "status": "failed",
        "duration_ms": 5,
        "error": "ValueError('bad')",
    }
    assert lf.STARTUP_PHASES["y"]["error"] == "text reason"
    assert lf.STARTUP_PHASES["z"]["error"] is None


def test_read_shell_env_value(tmp_path):
    f = tmp_path / "conf"
    f.write_text(
        "# AUDIT_BACKUP_DESTINATION=commented\n\nOTHER=1\n"
        "export AUDIT_BACKUP_DESTINATION=\"host:/backup\"\nAUDIT_BACKUP_S3_REMOTE='s3:b'\n",
        encoding="utf-8",
    )
    assert (
        lf._read_shell_env_value(str(f), "AUDIT_BACKUP_DESTINATION") == "host:/backup"
    )
    assert lf._read_shell_env_value(str(f), "AUDIT_BACKUP_S3_REMOTE") == "s3:b"
    assert lf._read_shell_env_value(str(f), "MISSING") == ""
    assert lf._read_shell_env_value(str(tmp_path / "nope"), "X") == ""


class _Bus:
    def __init__(self):
        self.emitted = []

    async def emit(self, name, payload):
        self.emitted.append(name)


async def test_redis_already_ready_emits_event(monkeypatch):
    from api.core import database

    bus = _Bus()
    monkeypatch.setattr(database, "is_db_initialized", lambda: True)
    monkeypatch.setattr(database, "db", obj(ping=afn(Events(), "ping", True)))
    started = []
    monkeypatch.setattr(lf, "_start_redis_service", afn(started, "start"))
    assert await lf._check_redis_connectivity(LifespanContext(), bus, 3) is True
    assert bus.emitted == ["service.redis.ready"]
    assert started == []


@pytest.mark.parametrize("exc", [ConnectionError("down"), KeyError("weird")])
async def test_redis_ping_failure_falls_back_to_service_start(monkeypatch, exc):
    from api.core import database

    monkeypatch.setattr(database, "is_db_initialized", lambda: True)
    monkeypatch.setattr(database, "db", obj(ping=afn(Events(), "ping", exc=exc)))
    started = Events()
    monkeypatch.setattr(lf, "_start_redis_service", afn(started, "start", False))
    assert await lf._check_redis_connectivity(LifespanContext(), _Bus(), 3) is False
    assert started == ["start"]


class _Proc:
    def __init__(self, out=b"", rc=0):
        self.out = out
        self.returncode = rc

    async def communicate(self):
        return self.out, b""


async def test_start_redis_service_starts_stopped_redis_and_polls(monkeypatch):
    from api.core import database

    calls = []
    procs = [_Proc(b" * status: stopped\n", 3), _Proc(b"", 1)]

    async def fake_exec(*argv, **kw):
        calls.append(argv)
        return procs.pop(0)

    proxy = AsyncioProxy(sleep_script=[None, None])
    proxy.create_subprocess_exec = fake_exec
    monkeypatch.setattr(lf, "asyncio", proxy)
    pings = [ConnectionError("x"), RuntimeError("y"), True]

    async def ping():
        r = pings.pop(0)
        if isinstance(r, BaseException):
            raise r
        return r

    monkeypatch.setattr(database, "db", obj(ping=ping))
    bus = _Bus()
    assert await lf._start_redis_service(bus, 1) is True
    assert [c[3] for c in calls] == ["status", "start"]
    assert bus.emitted == ["service.redis.ready"]
    assert proxy.sleeps == [0.1, 0.1]


async def test_start_redis_service_times_out_when_never_ready(monkeypatch):
    from api.core import database

    async def fake_exec(*argv, **kw):
        raise OSError("no doas")

    proxy = AsyncioProxy(sleep_script=[None] * 10)
    proxy.create_subprocess_exec = fake_exec
    monkeypatch.setattr(lf, "asyncio", proxy)
    monkeypatch.setattr(database, "db", obj(ping=afn(Events(), "ping", False)))
    assert await lf._start_redis_service(_Bus(), 1) is False
    assert len(proxy.sleeps) == 10


async def test_start_redis_service_running_redis_is_not_restarted(monkeypatch):
    from api.core import database

    calls = []

    async def fake_exec(*argv, **kw):
        calls.append(argv[3])
        return _Proc(b"status: started", 0)

    proxy = AsyncioProxy()
    proxy.create_subprocess_exec = fake_exec
    monkeypatch.setattr(lf, "asyncio", proxy)
    monkeypatch.setattr(database, "db", obj(ping=afn(Events(), "ping", True)))
    assert await lf._start_redis_service(_Bus(), 1) is True
    assert calls == ["status"]


class _KVDB:
    def __init__(self, data, index):
        self.data = dict(data)
        self.index = set(index)

    async def smembers(self, key):
        return {k.encode() for k in self.index}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value):
        self.data[key] = value

    async def sadd(self, key, member):
        self.index.add(member)

    async def delete(self, key):
        self.data.pop(key, None)

    async def srem(self, key, member):
        self.index.discard(member)


async def test_reconcile_device_info_key_case_merges_twins():
    canon_a = "device_info:aa:bb:cc:dd:ee:01"
    twin_a = "device_info:AA:BB:CC:DD:EE:01"
    canon_b = "device_info:aa:bb:cc:dd:ee:02"
    twin_b = "device_info:AA-BB-CC-DD-EE-02"
    twin_c = "device_info:AA:BB:CC:DD:EE:03"
    canon_d = "device_info:aa:bb:cc:dd:ee:04"
    twin_d = "device_info:AA:BB:CC:DD:EE:04"
    twin_e = "device_info:AA:BB:CC:DD:EE:05"
    data = {
        canon_a: {"name": "phone", "position": {"x": 0, "y": 0}},
        twin_a: {
            "name": "old",
            "vendor": "acme",
            "position": {"x": 5, "y": 9},
            "position_locked": True,
        },
        twin_b: {"name": "laptop"},
        twin_c: "garbage",
        canon_d: {"position": {"x": 1, "y": 2}},
        twin_d: {"position": {"x": 7, "y": 7}, "extra": 1},
    }
    index = [
        canon_a,
        twin_a,
        twin_b,
        twin_c,
        canon_d,
        twin_d,
        twin_e,
        "device_info:ip:10.0.0.5",
        "device_info:not-a-mac",
        "other:key",
    ]
    database = types.SimpleNamespace(db=_KVDB(data, index))
    merged = await lf._reconcile_device_info_key_case(database)
    db = database.db
    assert merged == 5
    assert db.data[canon_a]["name"] == "phone"
    assert db.data[canon_a]["vendor"] == "acme"
    assert db.data[canon_a]["position"] == {"x": 5, "y": 9}
    assert db.data[canon_a]["position_locked"] is True
    assert db.data[canon_b] == {"name": "laptop", "mac_address": "aa:bb:cc:dd:ee:02"}
    assert (
        db.data[canon_d]["position"] == {"x": 1, "y": 2}
        and db.data[canon_d]["extra"] == 1
    )
    for twin in (twin_a, twin_b, twin_c, twin_d, twin_e):
        assert twin not in db.data and twin not in db.index
    assert {canon_a, canon_b, canon_d} <= db.index
    assert "device_info:ip:10.0.0.5" in db.index
    assert await lf._reconcile_device_info_key_case(database) == 0


async def test_reconcile_device_info_failure_never_raises():
    class Broken:
        async def smembers(self, key):
            raise ConnectionError("redis")

    assert (
        await lf._reconcile_device_info_key_case(types.SimpleNamespace(db=Broken()))
        == 0
    )


class _ScanClient:
    def __init__(self, keys, ping_exc=None):
        self.keys = list(keys)
        self.deleted = []
        self.ping_exc = ping_exc

    async def ping(self):
        if self.ping_exc:
            raise self.ping_exc
        return True

    async def scan_iter(self, match=None, count=None):
        prefix = match.rstrip("*")
        for k in list(self.keys):
            if k.startswith(prefix):
                yield k

    async def delete(self, *keys):
        self.deleted.extend(keys)
        self.keys = [k for k in self.keys if k not in keys]


async def test_cleanup_stale_cache_keys_deletes_both_prefixes():
    client = _ScanClient(["cache_meta:a", "cache:b", "cache:c", "session:x"])
    database = obj(db=obj(redis_backend=obj(client=client, pool=None)))
    await lf._cleanup_stale_cache_keys(database)
    assert sorted(client.deleted) == ["cache:b", "cache:c", "cache_meta:a"]
    assert client.keys == ["session:x"]
    await lf._cleanup_stale_cache_keys(database)
    assert len(client.deleted) == 3


async def test_cleanup_stale_cache_uses_fresh_connection_when_client_stale(monkeypatch):
    import redis.asyncio as aioredis

    fresh = _ScanClient(["cache:z"])
    made = []

    def ctor(connection_pool=None):
        made.append(connection_pool)
        return fresh

    monkeypatch.setattr(aioredis, "Redis", ctor)
    stale = _ScanClient([], ping_exc=RuntimeError("loop closed"))
    database = obj(db=obj(redis_backend=obj(client=stale, pool="POOL")))
    await lf._cleanup_stale_cache_keys(database)
    assert made == ["POOL"] and fresh.deleted == ["cache:z"]


async def test_cleanup_stale_cache_without_usable_client(monkeypatch):
    import redis.asyncio as aioredis

    def ctor(connection_pool=None):
        raise ConnectionError("refused")

    monkeypatch.setattr(aioredis, "Redis", ctor)
    stale = _ScanClient([], ping_exc=RuntimeError("x"))
    await lf._cleanup_stale_cache_keys(
        obj(db=obj(redis_backend=obj(client=stale, pool="P")))
    )
    await lf._cleanup_stale_cache_keys(obj(db=None))

    class Boom:
        @property
        def db(self):
            raise RuntimeError("module broken")

    await lf._cleanup_stale_cache_keys(Boom())


def _audit(monkeypatch, events=None, exc=None):
    events = events if events is not None else []

    async def log_security_event(**kw):
        events.append(kw)
        if exc:
            raise exc

    install_module(
        monkeypatch,
        "api.infrastructure.logging.audit_logger",
        audit_logger=obj(log_security_event=log_security_event),
    )
    return events


async def test_observability_flags(monkeypatch):
    import api.core.config as cfg

    events = _audit(monkeypatch)
    sec = obj(STRUCTURED_LOGGING_ENABLED=True, REAL_TIME_ALERTING_ENABLED=True)
    monkeypatch.setattr(cfg, "get_config", lambda: obj(security=sec))
    await lf._check_observability_flags()
    assert events == []
    sec.STRUCTURED_LOGGING_ENABLED = False
    sec.REAL_TIME_ALERTING_ENABLED = False
    await lf._check_observability_flags()
    assert events[0]["event_type"] == "observability_flag_disabled_at_startup"
    assert events[0]["details"]["disabled_flags"] == [
        "STRUCTURED_LOGGING_ENABLED",
        "REAL_TIME_ALERTING_ENABLED",
    ]


@pytest.mark.parametrize(
    "version,ok", [((3, 3, 1, 0, 0), False), ((3, 5, 0, 0, 0), True)]
)
async def test_openssl_pqc_posture(monkeypatch, version, ok):
    events = _audit(monkeypatch)
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", version)
    monkeypatch.setattr(lf, "_OPENSSL_PQC_OK", not ok)
    await lf._check_openssl_pqc_posture()
    assert lf.is_openssl_pqc_available() is ok
    assert bool(events) is (not ok)
    if events:
        assert events[0]["severity"] == "high"
        assert events[0]["details"]["openssl_version"] == "3.3.1"


def _ssl_manager(monkeypatch, **attrs):
    base = {
        "get_pq_ssl_build_error": lambda: None,
        "get_pq_ssl_context": lambda: None,
        "probe_configured_pq_listener": lambda: None,
        "HAS_SECP384R1_MLKEM1024": True,
    }
    base.update(attrs)
    install_module(monkeypatch, "api.certificates.ssl_manager", **base)


async def test_pq_listener_misconfig_branches(monkeypatch):
    import api.core.config as cfg

    events = _audit(monkeypatch)
    sec = obj(
        PQ_LISTENER_ENABLED=False,
        CA_PQ_SERVER_CERT_PATH="/c",
        CA_PQ_SERVER_KEY_PATH="/k",
        CA_PQ_SERVER_HOSTNAME="admin-pq.gadnet",
    )
    monkeypatch.setattr(cfg, "get_config", lambda: obj(security=sec))
    _ssl_manager(monkeypatch)
    await lf._check_pq_listener_misconfig()
    sec.PQ_LISTENER_ENABLED = True
    _ssl_manager(monkeypatch, get_pq_ssl_context=lambda: object())
    await lf._check_pq_listener_misconfig()
    _ssl_manager(monkeypatch)
    await lf._check_pq_listener_misconfig()
    assert events == []
    _ssl_manager(
        monkeypatch, probe_configured_pq_listener=lambda: "passphrase mismatch"
    )
    await lf._check_pq_listener_misconfig()
    _ssl_manager(monkeypatch, get_pq_ssl_build_error=lambda: "leaf missing")
    await lf._check_pq_listener_misconfig()
    assert [e["details"]["reason"] for e in events] == [
        "passphrase mismatch",
        "leaf missing",
    ]
    assert all(e["event_type"] == "pq_listener_misconfigured" for e in events)


async def test_p384_hybrid_availability(monkeypatch):
    events = _audit(monkeypatch)
    _ssl_manager(monkeypatch, HAS_SECP384R1_MLKEM1024=True)
    await lf._check_p384_hybrid_availability()
    assert events == []
    _ssl_manager(monkeypatch, HAS_SECP384R1_MLKEM1024=False)
    await lf._check_p384_hybrid_availability()
    assert events[0]["event_type"] == "pqc_p384_hybrid_unavailable"
    assert events[0]["severity"] == "low"


async def test_backup_offsite_check(monkeypatch, tmp_path):
    events = _audit(monkeypatch)
    monkeypatch.delenv("AUDIT_BACKUP_DESTINATION", raising=False)
    monkeypatch.delenv("AUDIT_BACKUP_S3_REMOTE", raising=False)
    conf = tmp_path / "s.conf"
    conf.write_text(
        "AUDIT_BACKUP_DESTINATION=host:/x\nAUDIT_BACKUP_S3_REMOTE=r\n", encoding="utf-8"
    )
    calls = []
    real = lf._read_shell_env_value

    def reader(path, key):
        calls.append(path)
        return real(str(conf), key) if path.endswith("system.conf") else ""

    monkeypatch.setattr(lf, "_read_shell_env_value", reader)
    await lf._check_backup_offsite_configured()
    assert events == []
    assert set(calls) == {"/etc/gadnet/system.conf"}

    monkeypatch.setattr(lf, "_read_shell_env_value", lambda p, k: "")
    await lf._check_backup_offsite_configured()
    assert events[0]["event_type"] == "backup_offsite_not_configured"
    assert events[0]["severity"] == "high"

    monkeypatch.setenv("AUDIT_BACKUP_S3_REMOTE", "s3:bucket")
    await lf._check_backup_offsite_configured()
    assert len(events) == 1


async def test_emit_pqc_crl_refresh_failed(monkeypatch):
    events = _audit(monkeypatch)
    await lf._emit_pqc_crl_refresh_failed(["root: expired"])
    await lf._emit_pqc_crl_refresh_failed(None)
    assert [e["details"]["errors"] for e in events] == ["['root: expired']", "unknown"]
    _audit(monkeypatch, exc=RuntimeError("audit down"))
    await lf._emit_pqc_crl_refresh_failed("x")


@pytest.fixture
def commit_paths(monkeypatch, tmp_path):
    req = tmp_path / "run" / "update-commit-request"
    res = tmp_path / "run" / "update-commit-result"
    monkeypatch.setattr(lf, "UPDATE_COMMIT_REQUEST_PATH", str(req))
    monkeypatch.setattr(lf, "UPDATE_COMMIT_RESULT_PATH", str(res))
    return req, res


async def test_update_commit_request_absent_is_noop(monkeypatch, commit_paths):
    calls = Events()
    install_module(
        monkeypatch,
        "api.infrastructure.system.lbu_debounce",
        flush_lbu_commit_until=afn(calls, "flush"),
    )
    await lf._handle_update_commit_request()
    assert calls == [] and not commit_paths[1].exists()


@pytest.mark.parametrize(
    "flush_ret,flush_exc,expected,event",
    [
        (True, None, "ok", "update_applied"),
        (False, None, "failed", "update_commit_failed"),
        (None, RuntimeError("lbu"), "failed", "update_commit_failed"),
    ],
)
async def test_update_commit_request_answered(
    monkeypatch, commit_paths, flush_ret, flush_exc, expected, event
):
    req, res = commit_paths
    req.parent.mkdir(parents=True)
    req.write_text("1", encoding="utf-8")
    calls = Events()
    install_module(
        monkeypatch,
        "api.infrastructure.system.lbu_debounce",
        flush_lbu_commit_until=afn(calls, "flush", flush_ret, exc=flush_exc),
    )
    events = _audit(monkeypatch)
    await lf._handle_update_commit_request()
    assert res.read_text(encoding="utf-8") == expected
    assert not req.exists()
    assert events[0]["event_type"] == event


async def test_update_commit_result_unwritable_and_audit_failure(
    monkeypatch, commit_paths
):
    req, res = commit_paths
    req.parent.mkdir(parents=True)
    req.write_text("1", encoding="utf-8")
    res.mkdir()
    install_module(
        monkeypatch,
        "api.infrastructure.system.lbu_debounce",
        flush_lbu_commit_until=afn(Events(), "f", True),
    )
    _audit(monkeypatch, exc=RuntimeError("audit"))
    flushes = Events()
    install_module(
        monkeypatch,
        "api.infrastructure.system.lbu_debounce",
        flush_lbu_commit_until=afn(flushes, "f", True),
    )
    await lf._handle_update_commit_request()
    assert not req.exists()
    await lf._handle_update_commit_request()
    assert flushes == ["f"]


def test_update_commit_deadline_runs_from_the_request(monkeypatch, commit_paths):
    import os
    import time

    from api.core import config as core_config
    from api.infrastructure.system import privileged

    req, _ = commit_paths
    req.parent.mkdir(parents=True)
    req.write_text("1", encoding="utf-8")
    old = time.time() - 40
    os.utime(req, (old, old))
    monkeypatch.setattr(privileged, "lbu_commit_timeout_seconds", lambda: 120)
    monkeypatch.setattr(core_config, "_get_system_value", lambda key, default: "180")
    left = lf._update_commit_deadline(str(req)) - time.monotonic()
    assert 120 <= left <= 126

    monkeypatch.setattr(core_config, "_get_system_value", lambda key, default: "bad")
    left = lf._update_commit_deadline(str(req) + ".missing") - time.monotonic()
    assert 160 <= left <= 166

    monkeypatch.setattr(privileged, "lbu_commit_timeout_seconds", lambda: 240)
    monkeypatch.setattr(core_config, "_get_system_value", lambda key, default: "180")
    left = lf._update_commit_deadline(str(req)) - time.monotonic()
    assert 240 <= left <= 246


async def test_update_commit_watcher_survives_bad_iteration(monkeypatch, commit_paths):
    req, _ = commit_paths
    req.parent.mkdir(parents=True)
    req.write_text("1", encoding="utf-8")
    proxy = AsyncioProxy(sleep_script=[None, None])
    monkeypatch.setattr(lf, "asyncio", proxy)
    handled = Events()
    monkeypatch.setattr(
        lf,
        "_handle_update_commit_request",
        afn(handled, "handle", exc=RuntimeError("bad")),
    )
    with pytest.raises(asyncio.CancelledError):
        await lf._watch_update_commit_requests()
    assert handled == ["handle", "handle"]
    assert proxy.sleeps == [lf._UPDATE_COMMIT_POLL_SECONDS] * 3


class _Capture:
    def __init__(self, running=False, start_ret=True, start_exc=None, stop_exc=None):
        self.is_running = running
        self.start_ret = start_ret
        self.start_exc = start_exc
        self.stop_exc = stop_exc
        self.calls = []

    async def start(self):
        self.calls.append("start")
        if self.start_exc:
            raise self.start_exc
        return self.start_ret

    async def stop(self):
        self.calls.append("stop")
        if self.stop_exc:
            raise self.stop_exc


class _Enforcer:
    def __init__(self, init_ret=True, shutdown_exc=None):
        self.init_ret = init_ret
        self.shutdown_exc = shutdown_exc
        self.calls = []

    async def initialize(self):
        self.calls.append("init")
        return self.init_ret

    async def shutdown(self):
        self.calls.append("shutdown")
        if self.shutdown_exc:
            raise self.shutdown_exc


def _sni_env(
    monkeypatch, mode, fraud=False, capture=None, enforcer=None, run_loop=None
):
    monkeypatch.setattr(lf, "IS_WINDOWS", False)
    monkeypatch.setattr(
        lf,
        "get_config",
        lambda: obj(security=obj(SNI_MODE=mode, FRAUD_SNI_DETECTION_ENABLED=fraud)),
    )
    capture = capture or _Capture()
    enforcer = enforcer or _Enforcer()
    install_module(
        monkeypatch, "api.network.tls_fingerprint.capture", tls_capture_backend=capture
    )
    install_module(
        monkeypatch, "api.network.tls_fingerprint.enforcer", tls_enforcer=enforcer
    )
    ran = Events()

    async def _loop():
        ran.append("verifier")
        await asyncio.Event().wait()

    install_module(
        monkeypatch,
        "api.network.dns_filter.echconfig_verifier",
        run_loop=run_loop or _loop,
    )
    return capture, enforcer, ran


async def test_sni_skipped_on_windows(monkeypatch):
    monkeypatch.setattr(lf, "IS_WINDOWS", True)
    ctx = LifespanContext()
    await lf._start_sni_pipeline(ctx)
    assert ctx.sni_capture_active is False


async def test_sni_monitor_starts_enforcer_then_capture(monkeypatch):
    capture, enforcer, _ = _sni_env(
        monkeypatch, "monitor", enforcer=_Enforcer(init_ret=False)
    )
    ctx = LifespanContext()
    await lf._start_sni_pipeline(ctx)
    assert enforcer.calls == ["init"] and capture.calls == ["start"]
    assert ctx.sni_capture_active is True
    assert ctx.sni_verifier_task is None


async def test_sni_fraud_only_with_capture_already_running(monkeypatch):
    capture, enforcer, _ = _sni_env(
        monkeypatch, "off", fraud=True, capture=_Capture(running=True)
    )
    ctx = LifespanContext()
    await lf._start_sni_pipeline(ctx)
    assert capture.calls == [] and ctx.sni_capture_active is True


async def test_sni_hide_replaces_verifier_and_stops_capture(monkeypatch):
    capture, enforcer, ran = _sni_env(
        monkeypatch,
        "hide",
        capture=_Capture(stop_exc=RuntimeError("stop")),
        enforcer=_Enforcer(shutdown_exc=RuntimeError("chain")),
    )
    ctx = LifespanContext()
    ctx.sni_capture_active = True
    old = asyncio.create_task(asyncio.Event().wait())
    ctx.sni_verifier_task = old
    await lf._start_sni_pipeline(ctx)
    await asyncio.sleep(0)
    assert old.cancelled()
    assert capture.calls == ["stop"] and enforcer.calls == ["shutdown"]
    assert ctx.sni_capture_active is False
    assert ran == ["verifier"]
    ctx.sni_verifier_task.cancel()


async def test_sni_off_is_passive_and_start_failures_are_swallowed(monkeypatch):
    _sni_env(monkeypatch, "off")
    ctx = LifespanContext()
    await lf._start_sni_pipeline(ctx)
    assert ctx.sni_capture_active is False and ctx.sni_verifier_task is None

    capture, _, _ = _sni_env(
        monkeypatch, "monitor", capture=_Capture(start_exc=OSError("pcap"))
    )
    await lf._start_sni_pipeline(ctx)
    assert ctx.sni_capture_active is False

    def bad_loop():
        raise RuntimeError("verifier import")

    _sni_env(monkeypatch, "hide", run_loop=bad_loop)
    await lf._start_sni_pipeline(ctx)
    assert ctx.sni_verifier_task is None


async def test_sni_pubsub_listener_reconnects_and_reapplies(monkeypatch):
    from redis.exceptions import TimeoutError as RedisTimeoutError

    from api.core import database

    applied = Events()
    monkeypatch.setattr(lf, "_start_sni_pipeline", afn(applied, "apply"))

    class PubSub:
        def __init__(self, behaviour):
            self.behaviour = behaviour
            self.unsubscribed = False

        async def subscribe(self, channel):
            assert channel == lf.SNI_MODE_PUBSUB_CHANNEL
            if isinstance(self.behaviour, BaseException):
                raise self.behaviour

        async def unsubscribe(self, channel):
            self.unsubscribed = True
            if self.behaviour == "unsub-fails":
                raise ConnectionError("gone")

        async def aclose(self):
            pass

    behaviours = ["ok", "unsub-fails", RedisTimeoutError("idle"), ValueError("bad")]
    made = []

    class Client:
        def pubsub(self):
            p = PubSub(behaviours.pop(0))
            made.append(p)
            return p

    client_obj = Client()
    reads = []

    class Backend:
        @property
        def client(self):
            reads.append(1)
            return None if len(reads) == 1 else client_obj

    monkeypatch.setattr(database, "db", obj(redis_backend=Backend()))

    async def iter_msgs(pubsub):
        yield {"data": "changed"}

    install_module(monkeypatch, "api.core.pubsub_utils", iter_pubsub_messages=iter_msgs)
    proxy = AsyncioProxy(sleep_script=[None, None, None])
    monkeypatch.setattr(lf, "asyncio", proxy)
    with pytest.raises(asyncio.CancelledError):
        await lf._sni_mode_pubsub_listener(LifespanContext())
    assert applied == ["apply", "apply"]
    assert made[0].unsubscribed and made[1].unsubscribed
    assert proxy.sleeps == [5.0, 10.0, 10.0, 10.0]


class _Signal:
    SIGHUP = 1
    SIGTERM = 15

    def __init__(self):
        self.handlers = {}

    def signal(self, sig, handler):
        self.handlers[sig] = handler


@pytest.mark.parametrize(
    "status,killed",
    [
        ({"renewed": True}, True),
        ({"valid": True, "expires": "x"}, False),
        ({"reason": "expired"}, False),
        (None, False),
    ],
)
async def test_sighup_reload(monkeypatch, status, killed):
    sig = _Signal()
    monkeypatch.setattr(lf, "signal", sig)
    osp = OsProxy()
    monkeypatch.setattr(lf, "os", osp)

    async def get_active_certificate():
        if status is None:
            raise RuntimeError("ssl manager broken")
        return status

    made = []

    def get_ssl_manager():
        made.append(1)
        return obj(get_active_certificate=get_active_certificate)

    patch_pkg(monkeypatch, "api.certificates", get_ssl_manager=get_ssl_manager)
    lf._setup_sighup_handler()
    handler = sig.handlers[sig.SIGHUP]
    handler(1, None)
    handler(1, None)
    for _ in range(5):
        await asyncio.sleep(0)
    assert bool(osp.killed) is killed
    if killed:
        assert osp.killed[0][1] == sig.SIGTERM
    assert len(made) == 1


def test_sighup_without_running_loop_only_warns(monkeypatch):
    sig = _Signal()
    monkeypatch.setattr(lf, "signal", sig)
    lf._setup_sighup_handler()
    sig.handlers[sig.SIGHUP](1, None)


def test_sighup_not_registered_without_sighup(monkeypatch):
    monkeypatch.setattr(lf, "signal", obj(signal=lambda *a: pytest.fail("registered")))
    lf._setup_sighup_handler()


def test_log_startup_metrics_appends_csv_line(monkeypatch, tmp_path):
    logdir = tmp_path / "gadnet"
    logdir.mkdir()

    osp = OsProxy({"/var/log/gadnet"})
    real_join = osp.path.join
    monkeypatch.setattr(
        type(osp.path),
        "join",
        lambda self, a, b: (
            str(logdir / b) if a == "/var/log/gadnet" else real_join(a, b)
        ),
        raising=False,
    )
    monkeypatch.setattr(lf, "os", osp)
    lf._log_startup_metrics(3.0, 1.0, 1.5, 0.5)
    lf._log_startup_metrics(9.0, 1.0, 1.5, 0.5)
    lines = (logdir / "startup_metrics.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert lines[0].endswith("total=3.00s,group2=1.00s,group3=1.50s,group4=0.50s")


@pytest.mark.parametrize("directory_exists", [True, False])
def test_log_startup_metrics_respects_configured_ram_directory(
    monkeypatch, tmp_path, directory_exists
):
    from api.core import config

    logdir = tmp_path / "custom-ram-logs"
    if directory_exists:
        logdir.mkdir()
    monkeypatch.setitem(config.SYSTEM_CONFIG, "GADNET_RAM_LOG_DIR", str(logdir))
    lf._log_startup_metrics(3.0, 1.0, 1.5, 0.5)
    if directory_exists:
        line = (logdir / "startup_metrics.log").read_text(encoding="utf-8")
        assert line.endswith("total=3.00s,group2=1.00s,group3=1.50s,group4=0.50s\n")
    else:
        assert not logdir.exists()


def test_log_startup_metrics_write_failure_is_swallowed(monkeypatch, tmp_path):
    osp = OsProxy({"/var/log/gadnet"})
    monkeypatch.setattr(
        type(osp.path),
        "join",
        lambda self, a, b: str(tmp_path / "missing" / b),
        raising=False,
    )
    monkeypatch.setattr(lf, "os", osp)
    lf._log_startup_metrics(1.0, 0, 0, 0)
    assert not (tmp_path / "missing").exists()
