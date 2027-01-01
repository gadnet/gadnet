from __future__ import annotations

import importlib
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.scheduling import scheduler as S

pytestmark = pytest.mark.asyncio


def _sysval(overrides: dict):
    def _get(key, default=None, value_type=str):
        if key in overrides:
            v = overrides[key]
            return value_type(v) if value_type is not None else v
        return default

    return _get


class _FakeCA:
    root = True
    inter = True
    result: dict = {
        "success": True,
        "root_crl_path": "/r",
        "intermediate_crl_path": "/i",
    }
    raise_on_generate = False
    generated = 0

    async def _root_ca_exists(self):
        return type(self).root

    async def _intermediate_ca_exists(self):
        return type(self).inter

    async def generate_all_crls(self):
        type(self).generated += 1
        if type(self).raise_on_generate:
            raise RuntimeError("disk full")
        return type(self).result


@pytest.fixture
def fake_ca(monkeypatch):
    from api.certificates import internal_ca

    cls = type("CA", (_FakeCA,), {"generated": 0})
    monkeypatch.setattr(internal_ca, "InternalCAManager", cls)
    return cls


async def test_regenerate_crls_success(fake_ca, sched_log):
    await S.regenerate_crls()
    assert fake_ca.generated == 1
    assert sched_log.any("info", "Root CRL: /r")


async def test_regenerate_crls_skips_without_root(fake_ca, sched_log):
    fake_ca.root = False
    await S.regenerate_crls()
    assert fake_ca.generated == 0
    assert sched_log.any("warning", "Root CA not found")


async def test_regenerate_crls_skips_without_intermediate(fake_ca, sched_log):
    fake_ca.inter = False
    await S.regenerate_crls()
    assert fake_ca.generated == 0
    assert sched_log.any("warning", "Intermediate CA not found")


async def test_regenerate_crls_failure_result_logged(fake_ca, sched_log):
    fake_ca.result = {"success": False, "errors": ["sign failed"]}
    await S.regenerate_crls()
    assert sched_log.any("error", "sign failed")


async def test_regenerate_crls_exception_swallowed(fake_ca, sched_log):
    fake_ca.raise_on_generate = True
    await S.regenerate_crls()
    assert sched_log.any("error", "disk full")


async def test_device_discovery_writes_marker(monkeypatch, fake_db, sched_log):
    from api.devices import manager

    monkeypatch.setattr(
        manager.device_manager, "discover_devices", AsyncMock(return_value=[1, 2])
    )
    await S.periodic_device_discovery()
    marker = fake_db.store["device_discovery:last_ts"]
    assert isinstance(marker, dict) and "ts" in marker
    assert fake_db.expiries["device_discovery:last_ts"] == 3600
    assert sched_log.any("debug", "found 2 devices")


async def test_device_discovery_marker_failure_is_not_fatal(
    monkeypatch, fake_db, sched_log
):
    from api.devices import manager

    monkeypatch.setattr(
        manager.device_manager, "discover_devices", AsyncMock(return_value=[])
    )
    fake_db.fail["set"] = ConnectionError("redis gone")
    await S.periodic_device_discovery()
    assert sched_log.any("debug", "last_ts write skipped")
    assert not sched_log.at("error")


async def test_device_discovery_error_swallowed(monkeypatch, sched_log):
    from api.devices import manager

    monkeypatch.setattr(
        manager.device_manager,
        "discover_devices",
        AsyncMock(side_effect=OSError("ip neigh")),
    )
    await S.periodic_device_discovery()
    assert sched_log.any("error", "ip neigh")


@pytest.fixture
def cert_stubs(monkeypatch):
    from api.certificates import expiration_monitor, local_issuer

    mon = SimpleNamespace(run_check_once=AsyncMock())
    issuer = SimpleNamespace(
        auto_renew_due=AsyncMock(
            return_value={"renewed": [], "flagged_needs_renew": [], "failed": []}
        )
    )
    monkeypatch.setattr(expiration_monitor, "cert_expiration_monitor", mon)
    monkeypatch.setattr(local_issuer, "get_local_cert_issuer", lambda: issuer)
    return mon, issuer


async def test_cert_expiration_clean_run(cert_stubs, sched_log):
    mon, issuer = cert_stubs
    await S.check_certificate_expiration()
    mon.run_check_once.assert_awaited_once()
    issuer.auto_renew_due.assert_awaited_once_with(actor="scheduler")
    assert sched_log.any("debug", "no issues")
    assert not sched_log.at("warning")


async def test_cert_expiration_renewed_flagged_failed(cert_stubs, sched_log):
    _mon, issuer = cert_stubs
    issuer.auto_renew_due.return_value = {
        "renewed": ["nas.lan"],
        "flagged_needs_renew": ["tv.lan"],
        "failed": ["cam.lan"],
    }
    await S.check_certificate_expiration()
    warnings = sched_log.at("warning")
    assert any("nas.lan was renewed" in w for w in warnings)
    assert any("tv.lan is in the renewal window" in w for w in warnings)
    assert sched_log.any("error", "cam.lan")


async def test_cert_expiration_steps_isolated(cert_stubs, sched_log):
    mon, issuer = cert_stubs
    mon.run_check_once.side_effect = RuntimeError("monitor down")
    issuer.auto_renew_due.side_effect = RuntimeError("issuer down")
    await S.check_certificate_expiration()
    issuer.auto_renew_due.assert_awaited_once()
    assert sched_log.any("error", "monitor down")
    assert sched_log.any("error", "issuer down")


async def test_cert_expiration_outer_exception(monkeypatch, cert_stubs, sched_log):
    def boom(_name):
        raise RuntimeError("logger broken")

    calls = {"n": 0}
    rec = sched_log

    def flaky(name):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("first log failed")
        return rec

    monkeypatch.setattr(S, "get_module_logger", flaky)
    await S.check_certificate_expiration()
    assert rec.any("error", "first log failed")


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (-5, "0 seconds"),
        (119, "119 seconds"),
        (120, "2 minutes"),
        (7200, "2 hours"),
        (172800, "2 days"),
        (3 * 86400 + 5, "3 days"),
    ],
)
def test_format_remaining(seconds, expected):
    assert S._format_remaining(seconds) == expected


@pytest.fixture
def passkey_env(monkeypatch, fake_db):
    from api.core import config
    from api.infrastructure.logging import audit_logger as al_mod
    from api.infrastructure.notifications import notification_system as ns_mod

    state = {"max_age": 100 * 86400}
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(WEBAUTHN_MAX_CREDENTIAL_AGE=state["max_age"])
        ),
    )
    audit = SimpleNamespace(log_security_event=AsyncMock())
    notify = SimpleNamespace(send_admin_security_alert=AsyncMock())
    monkeypatch.setattr(al_mod, "audit_logger", audit)
    monkeypatch.setattr(ns_mod, "notification_system", notify)
    return SimpleNamespace(state=state, db=fake_db, audit=audit, notify=notify)


def _cred(cid, age_days, **kw):
    created = datetime.now(UTC) - timedelta(days=age_days)
    base = {"credential_id": cid, "created_at": created.isoformat(), "name": "key"}
    base.update(kw)
    return base


async def test_passkey_disabled_when_max_age_zero(passkey_env):
    passkey_env.state["max_age"] = 0
    passkey_env.db.store["user_webauthn_creds:a"] = [_cred("c1", 99)]
    await S.check_passkey_expiration()
    passkey_env.audit.log_security_event.assert_not_awaited()
    assert ("keys", "user_webauthn_creds:*") not in passkey_env.db.calls


async def test_passkey_no_keys_and_scan_failure(passkey_env, sched_log):
    await S.check_passkey_expiration()
    passkey_env.audit.log_security_event.assert_not_awaited()
    passkey_env.db.fail["keys"] = ConnectionError("scan")
    await S.check_passkey_expiration()
    assert sched_log.any("warning", "Redis SCAN failed")


async def test_passkey_thresholds_and_dedupe(passkey_env):
    db = passkey_env.db
    db.store["user_webauthn_creds:admin"] = [
        _cred("young", 10),
        _cred("half", 60, user_id="admin"),
        _cred("crit", 97, created_at=None) | {"created_at": None},
        _cred("crit2", 97),
        _cred("dead", 150),
        _cred("off", 96, is_active=False),
        _cred("bad", 96, created_at="not-a-date"),
        "garbage",
    ]
    db.store["user_webauthn_creds:empty"] = None
    await S.check_passkey_expiration()
    events = {
        c.kwargs["details"]["credential_id"]: c.kwargs["severity"]
        for c in passkey_env.audit.log_security_event.await_args_list
    }
    assert events == {"half": "low", "crit2": "critical"}
    assert passkey_env.notify.send_admin_security_alert.await_count == 1
    assert "last_alert:passkey:crit2:95" in db.store
    assert db.expiries["last_alert:passkey:crit2:95"] == S._PASSKEY_ALERT_RESEND_SECONDS

    passkey_env.audit.log_security_event.reset_mock()
    await S.check_passkey_expiration()
    passkey_env.audit.log_security_event.assert_not_awaited()


async def test_passkey_naive_timestamps_and_stale_dedupe(passkey_env):
    db = passkey_env.db
    naive_created = (datetime.now(UTC) - timedelta(days=92)).replace(tzinfo=None)
    db.store["user_webauthn_creds:x"] = [
        {"credential_id": "n1", "created_at": naive_created.isoformat()}
    ]
    old = (datetime.now(UTC) - timedelta(days=2)).replace(tzinfo=None)
    db.store["last_alert:passkey:n1:90"] = old.isoformat()
    await S.check_passkey_expiration()
    call = passkey_env.audit.log_security_event.await_args
    assert call.kwargs["severity"] == "high"
    assert call.kwargs["username"] == "admin"
    assert call.kwargs["details"]["credential_name"] == "passkey"


async def test_passkey_side_channel_failures_do_not_suppress(passkey_env, sched_log):
    db = passkey_env.db
    db.store["user_webauthn_creds:x"] = [_cred("z1", 96)]
    db.fail["get"] = ConnectionError("dedupe read")
    db.fail["set"] = ConnectionError("dedupe write")
    passkey_env.audit.log_security_event.side_effect = RuntimeError("audit down")
    passkey_env.notify.send_admin_security_alert.side_effect = RuntimeError("push")
    await S.check_passkey_expiration()
    assert sched_log.any("warning", "passkey_expiring_soon emit failed")
    assert sched_log.any("warning", "admin notification failed")


async def test_passkey_outer_failure(monkeypatch, passkey_env, sched_log):
    from api.core import config

    def boom():
        raise RuntimeError("config")

    monkeypatch.setattr(config, "get_config", boom)
    await S.check_passkey_expiration()
    assert sched_log.any("warning", "Passkey expiration check failed")


class _RedisClient:
    def __init__(self, slowlog, latency):
        self.slowlog = slowlog
        self.latency = latency
        self.commands: list[tuple] = []

    async def execute_command(self, *args):
        self.commands.append(args)
        if args[:2] == ("SLOWLOG", "GET"):
            return self.slowlog
        if args[:2] == ("LATENCY", "LATEST"):
            return self.latency
        raise AssertionError(args)


@pytest.fixture
def redis_env(monkeypatch):
    from api.core import database
    from api.monitoring import redis_memory

    holder = {}

    def _install(client):
        holder["client"] = client
        monkeypatch.setattr(
            database,
            "get_db",
            lambda: SimpleNamespace(redis_backend=SimpleNamespace(client=client)),
        )

    mem = AsyncMock()
    monkeypatch.setattr(S, "_redis_slowlog_seen", set())
    monkeypatch.setattr(redis_memory, "check_redis_memory", mem)
    holder["mem"] = mem
    holder["install"] = _install
    return holder


async def test_scrape_projects_slowlog_and_latency(redis_env):
    from api.monitoring.metrics import (
        redis_latency_event_seconds,
        redis_slowlog_entries_total,
        redis_slowlog_max_duration_seconds,
    )

    before = redis_slowlog_entries_total.labels(command="HGETALL")._value.get()
    client = _RedisClient(
        slowlog=[
            [1, 0, 25000, [b"hgetall", b"k"], b"", b""],
            [2, 0, 5000, ["set", "k"], b"", b""],
            [3, 0, "x", [b"get"]],
            [4],
        ],
        latency=[[b"command", 0, 42, 50], ["fork", 0, 7, 7], [None]],
    )
    redis_env["install"](client)
    await S.scrape_redis_observability()
    assert (
        redis_slowlog_entries_total.labels(command="HGETALL")._value.get() == before + 1
    )
    assert redis_slowlog_max_duration_seconds._value.get() == pytest.approx(0.025)
    assert redis_latency_event_seconds.labels(event="command")._value.get() == 0.042
    assert client.commands == [("SLOWLOG", "GET", 128), ("LATENCY", "LATEST")]
    redis_env["mem"].assert_awaited_once_with(client)

    await S.scrape_redis_observability()
    assert (
        redis_slowlog_entries_total.labels(command="HGETALL")._value.get() == before + 1
    )
    assert redis_slowlog_max_duration_seconds._value.get() == 0


async def test_scrape_without_client_is_noop(monkeypatch, redis_env):
    from api.core import database

    monkeypatch.setattr(database, "get_db", lambda: SimpleNamespace(redis_backend=None))
    await S.scrape_redis_observability()
    redis_env["mem"].assert_not_awaited()


async def test_scrape_failure_is_swallowed(redis_env, sched_log):
    class Broken(_RedisClient):
        async def execute_command(self, *args):
            raise ConnectionError("down")

    redis_env["install"](Broken([], []))
    await S.scrape_redis_observability()
    assert sched_log.any("warning", "Redis observability scrape failed")


async def test_scrape_keeps_memory_check_when_diagnostics_are_restricted(redis_env):
    from redis.exceptions import NoPermissionError

    client = SimpleNamespace(
        execute_command=AsyncMock(side_effect=NoPermissionError("unsupported by ACL"))
    )
    redis_env["install"](client)
    await S.scrape_redis_observability()
    redis_env["mem"].assert_awaited_once_with(client)
    assert client.execute_command.await_count == 2


async def test_ipv6_sweeper_logs_removed_and_failure(monkeypatch, sched_log):
    from api.auth.services.zone_assigner import ZoneAssigner

    monkeypatch.setattr(
        ZoneAssigner, "sweep_stale_ipv6_cross_bridge_rules", AsyncMock(return_value=3)
    )
    await S.sweep_ipv6_cross_bridge_rules()
    assert sched_log.any("info", "removed 3 stale")
    monkeypatch.setattr(
        ZoneAssigner,
        "sweep_stale_ipv6_cross_bridge_rules",
        AsyncMock(side_effect=RuntimeError("ip6tables")),
    )
    await S.sweep_ipv6_cross_bridge_rules()
    assert sched_log.any("warning", "ip6tables")


async def test_captive_portal_cleanup(monkeypatch, sched_log):
    from api.network.captive_portal import portal

    m = AsyncMock()
    monkeypatch.setattr(portal.captive_portal_manager, "cleanup_expired_devices", m)
    await S.cleanup_captive_portal_pending()
    m.assert_awaited_once()
    m.side_effect = RuntimeError("redis")
    await S.cleanup_captive_portal_pending()
    assert sched_log.any("warning", "Captive-portal pending cleanup failed")


async def test_ips_reconcile(monkeypatch, sched_log):
    from api.detection import enforcement_gate

    m = AsyncMock(return_value={})
    monkeypatch.setattr(enforcement_gate, "reconcile_ips_enforcement", m)
    await S.reconcile_ips_isolation()
    m.assert_awaited_once()
    m.side_effect = RuntimeError("x")
    await S.reconcile_ips_isolation()
    assert sched_log.any("warning", "IPS isolation reconcile failed")


async def test_firewall_expired_cleanup(monkeypatch, sched_log):
    from api.network import firewall

    m = AsyncMock()
    monkeypatch.setattr(firewall.firewall_manager, "cleanup_expired_rules", m)
    await S.cleanup_expired_firewall_rules()
    m.assert_awaited_once()
    m.side_effect = RuntimeError("iptables")
    await S.cleanup_expired_firewall_rules()
    assert sched_log.any("warning", "Expired firewall-rule cleanup failed")


async def test_cleanup_old_keys_and_stale_devices(monkeypatch, sched_log):
    from api.devices import manager

    km = importlib.import_module("api.security.key_manager")

    ck = AsyncMock(return_value={"cleaned_keys": [{}, {}]})
    monkeypatch.setattr(km.key_manager, "cleanup_old_keys", ck)
    await S.cleanup_old_keys()
    assert sched_log.any("info", "2 keys removed")
    ck.return_value = {}
    await S.cleanup_old_keys()
    assert sched_log.any("debug", "no keys to remove")
    ck.side_effect = RuntimeError("k")
    await S.cleanup_old_keys()
    assert sched_log.any("error", "Old key cleanup failed")

    sd = AsyncMock(return_value=4)
    monkeypatch.setattr(manager.device_manager, "cleanup_stale_devices", sd)
    await S.cleanup_stale_devices()
    sd.assert_awaited_with(max_age_days=30)
    assert sched_log.any("info", "4 devices removed")
    sd.return_value = 0
    await S.cleanup_stale_devices()
    assert sched_log.any("debug", "no stale devices")
    sd.side_effect = RuntimeError("d")
    await S.cleanup_stale_devices()
    assert sched_log.any("error", "Stale device cleanup failed")


async def test_ip_reconciler_and_lbu(monkeypatch, sched_log):
    from api.auth.services import ip_reconciler
    from api.infrastructure.system import lbu_debounce

    runs = []

    class FakeRec:
        async def run_once(self):
            runs.append(1)

    monkeypatch.setattr(ip_reconciler, "IPReconciler", FakeRec)
    await S.run_ip_reconciler()
    assert runs == [1]

    class BadRec:
        async def run_once(self):
            raise RuntimeError("dnsmasq")

    monkeypatch.setattr(ip_reconciler, "IPReconciler", BadRec)
    await S.run_ip_reconciler()
    assert sched_log.any("error", "IP zone reconciler failed")

    commit = AsyncMock(return_value=True)
    monkeypatch.setattr(lbu_debounce, "commit_lbu_if_dirty", commit)
    await S.run_lbu_commit_if_dirty()
    commit.assert_awaited_once_with(reason="periodic safety-net")
    commit.side_effect = RuntimeError("lbu")
    await S.run_lbu_commit_if_dirty()
    assert sched_log.any("error", "Periodic lbu commit failed")


async def test_key_rotation_lock_and_master_warning(monkeypatch, fake_db, sched_log):
    km = importlib.import_module("api.security.key_manager")

    rot = AsyncMock(
        return_value={
            "rotated_keys": [{"key_name": "encryption_master"}, {"key_name": "jwt"}],
            "failed_rotations": [{"key_name": "x"}],
        }
    )
    monkeypatch.setattr(km.key_manager, "auto_rotate_expired_keys", rot)
    await S.auto_rotate_expired_keys()
    rot.assert_awaited_once()
    assert sched_log.any("critical", "CRY-H-03")
    assert sched_log.any("info", "2 keys rotated")
    assert "scheduler:key_rotation_lock" not in fake_db.store


async def test_key_rotation_skips_when_lock_held(monkeypatch, fake_db, sched_log):
    km = importlib.import_module("api.security.key_manager")

    rot = AsyncMock()
    monkeypatch.setattr(km.key_manager, "auto_rotate_expired_keys", rot)
    fake_db.store["scheduler:key_rotation_lock"] = "locked"
    await S.auto_rotate_expired_keys()
    rot.assert_not_awaited()
    assert fake_db.store["scheduler:key_rotation_lock"] == "locked"


async def test_key_rotation_failure_releases_lock(monkeypatch, fake_db, sched_log):
    km = importlib.import_module("api.security.key_manager")

    monkeypatch.setattr(
        km.key_manager,
        "auto_rotate_expired_keys",
        AsyncMock(side_effect=RuntimeError("hsm")),
    )
    await S.auto_rotate_expired_keys()
    assert "scheduler:key_rotation_lock" not in fake_db.store
    assert sched_log.any("error", "Scheduled key rotation failed")


@pytest.fixture
def audit_stub(monkeypatch):
    from api.infrastructure.logging import audit_logger as al_mod

    audit = SimpleNamespace(log_security_event=AsyncMock())
    monkeypatch.setattr(al_mod, "audit_logger", audit)
    return audit


def _iso(days_ago):
    return (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()


async def test_dsar_warns_only_for_overdue_open_requests(fake_db, audit_stub):
    s = fake_db.store
    s["gdpr_request:old"] = {"status": "pending", "timestamp": _iso(27)}
    s["gdpr_request:alt"] = {"requested_at": _iso(40).replace("+00:00", "Z")}
    s["gdpr_request:done"] = {"status": "completed", "timestamp": _iso(40)}
    s["gdpr_request:new"] = {"status": "pending", "timestamp": _iso(3)}
    s["gdpr_request:nots"] = {"status": "pending"}
    s["gdpr_request:bad"] = {"status": "pending", "request_ts": "yesterday"}
    s["gdpr_request:junk"] = "not-a-dict"
    await S.scan_dsar_sla_warnings()
    got = {
        c.kwargs["details"]["request_key"]: c.kwargs["details"]
        for c in audit_stub.log_security_event.await_args_list
    }
    assert set(got) == {"gdpr_request:old", "gdpr_request:alt"}
    assert got["gdpr_request:alt"]["status"] == "unknown"
    assert got["gdpr_request:old"]["age_days"] == 27


async def test_dsar_empty_and_scan_failure(fake_db, audit_stub, sched_log):
    await S.scan_dsar_sla_warnings()
    audit_stub.log_security_event.assert_not_awaited()
    fake_db.fail["keys"] = ConnectionError("scan")
    await S.scan_dsar_sla_warnings()
    assert sched_log.any("warning", "DSAR SLA scan: Redis SCAN failed")


async def test_dsar_audit_failure_continues(fake_db, audit_stub, sched_log):
    fake_db.store["gdpr_request:a"] = {"timestamp": _iso(30)}
    fake_db.store["gdpr_request:b"] = {"timestamp": _iso(31)}
    audit_stub.log_security_event.side_effect = RuntimeError("audit")
    await S.scan_dsar_sla_warnings()
    assert audit_stub.log_security_event.await_count == 2
    assert sched_log.any("warning", "DSAR SLA warning emission failed")


async def test_dsar_naive_timestamp_does_not_abort_the_scan(fake_db, audit_stub):
    naive = (datetime.now(UTC) - timedelta(days=40)).replace(tzinfo=None)
    fake_db.store["gdpr_request:a_naive"] = {"timestamp": naive.isoformat()}
    fake_db.store["gdpr_request:b_aware"] = {"timestamp": _iso(40)}
    await S.scan_dsar_sla_warnings()
    keys = {
        c.kwargs["details"]["request_key"]
        for c in audit_stub.log_security_event.await_args_list
    }
    assert "gdpr_request:b_aware" in keys


async def test_audit_anchor_written(monkeypatch, fake_db, tmp_path):
    from api.core import config

    anchor_dir = tmp_path / "anchors"
    monkeypatch.setattr(
        config,
        "_get_system_value",
        _sysval({"AUDIT_CHAIN_ANCHOR_DIR": str(anchor_dir)}),
    )
    fake_db.store["audit_chain:head"] = "ab" * 32
    await S.snapshot_audit_chain_anchor()
    files = list(anchor_dir.glob("chain-head-*.txt"))
    assert len(files) == 1
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    assert files[0].name == f"chain-head-{today}.txt"
    head, ts = files[0].read_text(encoding="utf-8").splitlines()
    assert head == "ab" * 32
    assert datetime.fromisoformat(ts).tzinfo is not None


async def test_audit_anchor_empty_head_and_custom_key(
    monkeypatch, fake_db, tmp_path, sched_log
):
    from api.core import config

    monkeypatch.setattr(
        config,
        "_get_system_value",
        _sysval({"AUDIT_CHAIN_ANCHOR_DIR": str(tmp_path), "AUDIT_CHAIN_HEAD_KEY": "h"}),
    )
    await S.snapshot_audit_chain_anchor()
    assert ("get", "h") in fake_db.calls
    assert not list(tmp_path.iterdir())
    assert sched_log.any("warning", "chain head empty")


async def test_audit_anchor_write_failure_swallowed(
    monkeypatch, fake_db, tmp_path, sched_log
):
    from api.core import config

    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(
        config,
        "_get_system_value",
        _sysval({"AUDIT_CHAIN_ANCHOR_DIR": str(blocker / "sub")}),
    )
    fake_db.store["audit_chain:head"] = "cd" * 32
    await S.snapshot_audit_chain_anchor()
    assert sched_log.any("warning", "Audit chain daily anchor failed")


async def test_retrain_persists_only_when_retrained(monkeypatch, sched_log):
    import api.detection as det

    ad = SimpleNamespace(
        retrain_model=AsyncMock(return_value=False), persist_model=AsyncMock()
    )
    monkeypatch.setattr(det, "anomaly_detector", ad)
    await S.retrain_persist_anomaly_model()
    ad.persist_model.assert_not_awaited()
    ad.retrain_model.return_value = True
    await S.retrain_persist_anomaly_model()
    ad.persist_model.assert_awaited_once()
    ad.retrain_model.side_effect = RuntimeError("sklearn")
    await S.retrain_persist_anomaly_model()
    assert sched_log.any("warning", "retrain/persist failed")


@pytest.fixture
def vapid_env(monkeypatch, fake_db):
    from api.core import config
    from api.infrastructure.crypto import vapid

    rot = AsyncMock()
    monkeypatch.setattr(vapid, "rotate_keypair", rot)
    vals = {}
    monkeypatch.setattr(config, "_get_system_value", _sysval(vals))
    return SimpleNamespace(rot=rot, db=fake_db, vals=vals, key=vapid.VAPID_KEYPAIR_KEY)


async def test_vapid_no_record_no_rotation(vapid_env):
    await S.rotate_vapid_keypair_if_due()
    vapid_env.rot.assert_not_awaited()


async def test_vapid_young_key_kept_old_key_rotated(vapid_env):
    vapid_env.db.store[vapid_env.key] = {"created_at": _iso(10)}
    await S.rotate_vapid_keypair_if_due()
    vapid_env.rot.assert_not_awaited()
    vapid_env.vals["VAPID_ROTATION_DAYS"] = "5"
    await S.rotate_vapid_keypair_if_due()
    vapid_env.rot.assert_awaited_once()


async def test_vapid_legacy_or_garbage_created_at_rotates(vapid_env):
    vapid_env.db.store[vapid_env.key] = {}
    await S.rotate_vapid_keypair_if_due()
    vapid_env.db.store[vapid_env.key] = {"created_at": "yesterday-ish"}
    vapid_env.vals["VAPID_ROTATION_DAYS"] = "not-an-int"
    await S.rotate_vapid_keypair_if_due()
    assert vapid_env.rot.await_count == 2


async def test_vapid_rotation_failure_swallowed(vapid_env, sched_log):
    vapid_env.db.store[vapid_env.key] = {}
    vapid_env.rot.side_effect = RuntimeError("redis")
    await S.rotate_vapid_keypair_if_due()
    assert sched_log.any("warning", "VAPID rotation check failed")


@pytest.fixture
def metrics_env(monkeypatch):
    import api.detection as det

    ac_mod = importlib.import_module("api.cache.advanced_cache")
    from api.monitoring import metrics_history, system_info
    from api.network.dns_filter import dns_stats

    recorded: dict[str, list] = {}

    async def record(series, value, **_kw):
        recorded.setdefault(series, []).append(value)

    monkeypatch.setattr(metrics_history, "record", record)
    sysinfo = AsyncMock(
        return_value={
            "cpu": {"usage_percent": 12.5},
            "memory": {"usage_percent": 40.0},
            "cpu_temperature": {"celsius": 55.0},
        }
    )
    monkeypatch.setattr(system_info.system_info_collector, "get_system_info", sysinfo)
    agg = dns_stats.dns_stats_aggregator
    snap = AsyncMock(return_value={"qps": 3.0, "blocked_per_min": 9})
    local = AsyncMock(return_value={"qps": 1.0, "blocked_per_min": 2})
    monkeypatch.setattr(agg, "read_snapshot_from_redis", snap)
    monkeypatch.setattr(agg, "get_stats", local)
    empty = {"v": True}
    monkeypatch.setattr(agg, "is_empty", lambda: empty["v"])
    ad = SimpleNamespace(
        get_detection_stats=AsyncMock(return_value={"active_alerts": 2})
    )
    monkeypatch.setattr(det, "anomaly_detector", ad)
    cache_get = AsyncMock(return_value={"failed_auth_24h": 7})
    monkeypatch.setattr(ac_mod.advanced_cache, "get", cache_get)
    return SimpleNamespace(
        recorded=recorded,
        sysinfo=sysinfo,
        snap=snap,
        local=local,
        empty=empty,
        ad=ad,
        cache_get=cache_get,
    )


async def test_metrics_history_records_every_series(metrics_env):
    await S.sample_metrics_history()
    r = metrics_env.recorded
    assert r == {
        "cpu_percent": [12.5],
        "ram_percent": [40.0],
        "cpu_temp": [55.0],
        "dns_qps": [3.0],
        "dns_blocked_per_min": [9],
        "threats_blocked": [2],
        "failed_auth": [7],
    }
    metrics_env.local.assert_not_awaited()


async def test_metrics_history_local_dns_fallback_and_gaps(metrics_env):
    metrics_env.sysinfo.return_value = {"cpu": None, "memory": {}}
    metrics_env.snap.return_value = None
    metrics_env.empty["v"] = False
    metrics_env.cache_get.return_value = {"failed_auth_24h": "n/a"}
    await S.sample_metrics_history()
    r = metrics_env.recorded
    assert r["dns_qps"] == [1.0]
    assert "cpu_percent" not in r and "cpu_temp" not in r and "failed_auth" not in r


async def test_metrics_history_no_dns_owner_is_a_gap(metrics_env):
    metrics_env.snap.return_value = None
    metrics_env.cache_get.return_value = None
    await S.sample_metrics_history()
    assert "dns_qps" not in metrics_env.recorded
    assert "failed_auth" not in metrics_env.recorded


async def test_metrics_history_sources_fail_independently(metrics_env):
    metrics_env.sysinfo.side_effect = RuntimeError("psutil")
    metrics_env.snap.side_effect = RuntimeError("redis")
    metrics_env.cache_get.side_effect = RuntimeError("cache")
    await S.sample_metrics_history()
    assert metrics_env.recorded == {"threats_blocked": [2]}
    metrics_env.ad.get_detection_stats.side_effect = RuntimeError("ml")
    metrics_env.recorded.clear()
    metrics_env.sysinfo.side_effect = None
    await S.sample_metrics_history()
    assert "threats_blocked" not in metrics_env.recorded
    assert metrics_env.recorded["cpu_percent"] == [12.5]


def test_job_listener_logs_error_and_success(sched_log):
    S.job_listener(SimpleNamespace(exception=ValueError("x"), job_id="j1"))
    S.job_listener(SimpleNamespace(exception=None, job_id="j2"))
    assert sched_log.any("error", "Scheduled job j1 failed: x")
    assert sched_log.any("debug", "j2 completed successfully")


def test_job_listener_cancellation_is_not_an_error(sched_log):
    import asyncio

    S.job_listener(SimpleNamespace(exception=asyncio.CancelledError(), job_id="j3"))
    assert sched_log.any("info", "j3 cancelled (shutdown)")
    assert not sched_log.any("error", "j3")


def test_no_temp_leak():
    assert not os.path.exists("chain-head-")
