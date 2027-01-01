from __future__ import annotations

import asyncio
import importlib
from datetime import timedelta
from types import SimpleNamespace

import pytest
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from tests.unit.coverage.scheduling._cov_scheduling_helpers import RecordingScheduler

from api.scheduling import scheduler as S

for _mod in (
    "api.admin.snapshots",
    "api.admin.dashboard_prewarm",
    "api.admin.dashboard_panel_refresher",
    "api.browser.filter_lists",
    "api.browser.heartbeat",
    "api.certificates.household_cert",
    "api.devices.manager",
    "api.devices.policies",
    "api.infrastructure.notifications.alert_watch",
    "api.network.printing.job_retention",
    "api.network.traffic_accounting",
    "api.updates.checker",
    "api.updates.post_update_reboot",
):
    importlib.import_module(_mod)


def _sysval(overrides: dict):
    def _get(key, default=None, value_type=str):
        if key in overrides:
            return value_type(overrides[key]) if value_type else overrides[key]
        return default

    return _get


def _cfg(**over):
    cfg = SimpleNamespace(
        security=SimpleNamespace(WEBAUTHN_MAX_CREDENTIAL_AGE=0),
        updates=SimpleNamespace(ENABLED=False, CHECK_INTERVAL_HOURS=6),
        network=SimpleNamespace(
            IP_RECONCILER_INTERVAL_MINUTES=7, LBU_COMMIT_INTERVAL_MINUTES=20
        ),
        monitoring=SimpleNamespace(
            ANOMALY_DETECTION_ENABLED=True,
            ML_ANOMALY_RETRAIN_INTERVAL_MINUTES=90,
            TRAFFIC_ACCT_POLL_INTERVAL_SECONDS=17,
            TRAFFIC_ACCT_MODE="off",
            METRICS_HISTORY_ENABLED=True,
            METRICS_HISTORY_SAMPLE_SEC=33,
        ),
    )
    for path, value in over.items():
        section, attr = path.split("__")
        setattr(getattr(cfg, section), attr, value)
    return cfg


@pytest.fixture
def setup_env(monkeypatch, sched_log):
    import api.detection as det
    from api.core import config, worker_mode

    rec = RecordingScheduler(running=False)
    monkeypatch.setattr(S, "scheduler", rec)
    state = {"cfg": _cfg(), "sys": {}, "worker": False}
    monkeypatch.setattr(config, "get_config", lambda: state["cfg"])
    monkeypatch.setattr(config, "_get_system_value", _sysval(state["sys"]))
    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: state["worker"])
    monkeypatch.setattr(det, "ML_TIER2_AVAILABLE", True)
    return SimpleNamespace(rec=rec, state=state, log=sched_log)


WEB_ONLY = {
    "household_cert_renewal",
    "post_update_reboot",
    "lbu_commit_if_dirty",
    "dashboard_prewarm",
    "admin_datasets_prewarm",
    "key_rotation",
    "old_key_cleanup",
    "browser_filter_lists_refresh",
}

ALWAYS = {
    "crl_regeneration",
    "cert_expiration_check",
    "device_discovery",
    "browser_silent_check",
    "admin_alert_watch",
    "redis_observability_scrape",
    "printer_job_retention_sweep",
    "device_policy_retention_sweep",
    "ip_zone_reconciler",
    "stale_device_cleanup",
    "dsar_sla_scan",
    "ipv6_xbridge_sweeper",
    "firewall_expired_rule_cleanup",
    "ips_isolation_reconcile",
    "captive_portal_pending_cleanup",
    "arp_conflict_scan",
    "vapid_keypair_rotation",
    "anomaly_model_retrain",
    "traffic_accounting_poll",
    "audit_chain_daily_anchor",
    "admin_snapshot_worker",
    "dashboard_panel_refresh",
    "metrics_history_sample",
}


def _interval(rec, job_id) -> timedelta:
    trig = rec.jobs[job_id]["kwargs"]["trigger"]
    assert isinstance(trig, IntervalTrigger)
    return trig.interval


def test_setup_registers_full_job_set_and_starts(setup_env):
    S.setup_scheduler()
    rec = setup_env.rec
    assert set(rec.jobs) >= ALWAYS | WEB_ONLY
    assert "passkey_expiration_check" not in rec.jobs
    assert "update_check" not in rec.jobs
    assert rec.started == 1
    assert rec.listeners and rec.listeners[0][0] is S.job_listener
    assert all(j["kwargs"].get("replace_existing") for j in rec.jobs.values())
    assert rec.jobs["crl_regeneration"]["func"] is S.regenerate_crls
    assert rec.jobs["arp_conflict_scan"]["func"] is S.run_arp_conflict_scan
    assert isinstance(rec.jobs["crl_regeneration"]["kwargs"]["trigger"], CronTrigger)


def test_setup_reads_intervals_from_config_and_system_conf(setup_env):
    setup_env.state["sys"].update(
        {
            "FIREWALL_EXPIRED_RULE_CLEANUP_SEC": 10,
            "IPS_RECONCILE_INTERVAL_SEC": 5,
            "CAPTIVE_PORTAL_CLEANUP_SEC": 600,
        }
    )
    S.setup_scheduler()
    rec = setup_env.rec
    assert _interval(rec, "ip_zone_reconciler") == timedelta(minutes=7)
    assert _interval(rec, "lbu_commit_if_dirty") == timedelta(minutes=20)
    assert _interval(rec, "anomaly_model_retrain") == timedelta(minutes=90)
    assert _interval(rec, "traffic_accounting_poll") == timedelta(seconds=17)
    assert _interval(rec, "metrics_history_sample") == timedelta(seconds=33)
    assert _interval(rec, "firewall_expired_rule_cleanup") == timedelta(seconds=30)
    assert _interval(rec, "ips_isolation_reconcile") == timedelta(seconds=15)
    assert _interval(rec, "captive_portal_pending_cleanup") == timedelta(seconds=600)
    assert rec.jobs["ips_isolation_reconcile"]["kwargs"]["next_run_time"] is not None
    assert rec.jobs["captive_portal_pending_cleanup"]["kwargs"]["next_run_time"]


def test_setup_captive_cleanup_floor_and_ips_disabled(setup_env):
    setup_env.state["sys"].update(
        {"CAPTIVE_PORTAL_CLEANUP_SEC": 5, "IPS_RECONCILE_INTERVAL_SEC": 0}
    )
    S.setup_scheduler()
    rec = setup_env.rec
    assert _interval(rec, "captive_portal_pending_cleanup") == timedelta(seconds=60)
    assert "ips_isolation_reconcile" not in rec.jobs
    assert setup_env.log.any("warning", "IPS_RECONCILE_INTERVAL_SEC=0")


def test_worker_mode_skips_web_only_jobs(setup_env):
    setup_env.state["worker"] = True
    setup_env.state["cfg"] = _cfg(updates__ENABLED=True)
    S.setup_scheduler()
    web_only = WEB_ONLY | {"update_check", "update_window_apply"}
    assert not (web_only & set(setup_env.rec.jobs))
    assert set(setup_env.rec.jobs) >= ALWAYS


def test_optional_jobs_follow_their_switches(setup_env):
    st = setup_env.state
    st["cfg"] = _cfg(
        security__WEBAUTHN_MAX_CREDENTIAL_AGE=86400,
        updates__ENABLED=True,
        updates__CHECK_INTERVAL_HOURS=12,
        monitoring__ANOMALY_DETECTION_ENABLED=False,
        monitoring__METRICS_HISTORY_ENABLED=False,
    )
    S.setup_scheduler()
    rec = setup_env.rec
    assert rec.jobs["passkey_expiration_check"]["func"] is S.check_passkey_expiration
    assert _interval(rec, "update_check") == timedelta(hours=12)
    assert rec.jobs["update_window_apply"]["func"] is S.maybe_apply_scheduled_update
    assert "anomaly_model_retrain" not in rec.jobs
    assert "metrics_history_sample" not in rec.jobs


def test_config_failure_falls_back_to_defaults(setup_env, monkeypatch):
    from api.core import config

    def boom():
        raise RuntimeError("config unreadable")

    monkeypatch.setattr(config, "get_config", boom)
    S.setup_scheduler()
    rec = setup_env.rec
    assert _interval(rec, "ip_zone_reconciler") == timedelta(minutes=3)
    assert _interval(rec, "lbu_commit_if_dirty") == timedelta(minutes=15)
    for missing in (
        "update_check",
        "anomaly_model_retrain",
        "traffic_accounting_poll",
        "metrics_history_sample",
        "passkey_expiration_check",
    ):
        assert missing not in rec.jobs
    assert "arp_conflict_scan" in rec.jobs and rec.started == 1
    log = setup_env.log
    assert log.any("warning", "Could not schedule passkey expiration reminder")
    assert log.any("warning", "Could not schedule traffic accounting poll")


def test_one_failing_registration_does_not_block_the_others(setup_env, monkeypatch):
    snapshots = importlib.import_module("api.admin.snapshots")
    prewarm = importlib.import_module("api.admin.dashboard_prewarm")
    refresher = importlib.import_module("api.admin.dashboard_panel_refresher")
    filters = importlib.import_module("api.browser.filter_lists")

    def boom(*_a, **_k):
        raise RuntimeError("registration failed")

    monkeypatch.setattr(snapshots, "register_snapshot_jobs", boom)
    monkeypatch.setattr(prewarm, "prewarm_interval_seconds", boom)
    monkeypatch.setattr(prewarm, "admin_prewarm_keepwarm_interval_seconds", boom)
    monkeypatch.setattr(refresher, "refresh_interval_seconds", boom)
    monkeypatch.delattr(filters, "refresh_filter_lists")
    S.setup_scheduler()
    jobs = set(setup_env.rec.jobs)
    for gone in (
        "admin_snapshot_worker",
        "dashboard_prewarm",
        "admin_datasets_prewarm",
        "dashboard_panel_refresh",
        "browser_filter_lists_refresh",
    ):
        assert gone not in jobs
    assert {"audit_chain_daily_anchor", "metrics_history_sample"} <= jobs
    assert setup_env.rec.started == 1
    log = setup_env.log
    assert log.any("warning", "Admin snapshot worker registration failed")
    assert log.any("warning", "Dashboard prewarm registration failed")
    assert log.any("warning", "Admin-datasets keep-warm registration failed")
    assert log.any("warning", "heavy-panel refresher registration failed")
    assert log.any("warning", "Could not schedule browser filter list refresh")


def test_setup_on_running_scheduler_does_not_restart(setup_env):
    setup_env.rec.running = True
    S.setup_scheduler()
    assert setup_env.rec.started == 0


def test_setup_outer_failure_is_logged(setup_env):
    def boom(*_a):
        raise RuntimeError("listener")

    setup_env.rec.add_listener = boom
    S.setup_scheduler()
    assert setup_env.log.any("error", "Failed to setup scheduler: listener")
    assert setup_env.rec.started == 0


async def test_nested_job_wrappers_delegate(setup_env, monkeypatch):
    from unittest.mock import AsyncMock

    heartbeat = importlib.import_module("api.browser.heartbeat")
    alert_watch = importlib.import_module(
        "api.infrastructure.notifications.alert_watch"
    )
    reboot = importlib.import_module("api.updates.post_update_reboot")
    checker = importlib.import_module("api.updates.checker")
    policies = importlib.import_module("api.devices.policies")

    silent = AsyncMock()
    watch = AsyncMock()
    rb = AsyncMock()
    check = AsyncMock()
    monkeypatch.setattr(heartbeat, "check_silent_browsers", silent)
    monkeypatch.setattr(alert_watch, "run_alert_watch", watch)
    monkeypatch.setattr(reboot, "run_job", rb)
    monkeypatch.setattr(checker, "run_update_check", check)
    cleanup = AsyncMock(
        return_value={"cleaned": 1, "success": True, "total_checked": 4}
    )
    monkeypatch.setattr(policies.policy_manager, "cleanup_expired_policies", cleanup)

    setup_env.state["cfg"] = _cfg(updates__ENABLED=True)
    S.setup_scheduler()
    jobs = setup_env.rec.jobs
    await jobs["browser_silent_check"]["func"]()
    await jobs["admin_alert_watch"]["func"]()
    await jobs["post_update_reboot"]["func"]()
    await jobs["update_check"]["func"]()
    await jobs["device_policy_retention_sweep"]["func"]()
    silent.assert_awaited_once()
    watch.assert_awaited_once()
    rb.assert_awaited_once()
    check.assert_awaited_once_with(triggered_by="scheduler")
    cleanup.assert_awaited_once_with(
        inactive_days=90, grace_period_days=7, dry_run=False
    )
    assert setup_env.log.any("info", "cleaned=1")

    cleanup.side_effect = RuntimeError("policy store")
    await jobs["device_policy_retention_sweep"]["func"]()
    assert setup_env.log.any("warning", "device policy retention sweep failed")


async def test_printer_retention_sweep_wrapper(setup_env, monkeypatch):
    from unittest.mock import AsyncMock

    from api.core import database

    retention = importlib.import_module("api.network.printing.job_retention")
    sweep = AsyncMock(return_value=(2, 0))
    monkeypatch.setattr(retention, "sweep_expired", sweep)
    S.setup_scheduler()
    job = setup_env.rec.jobs["printer_job_retention_sweep"]["func"]

    client = object()
    db = SimpleNamespace(use_redis=True, redis_backend=SimpleNamespace(client=client))
    monkeypatch.setattr(database, "get_db", lambda: db)
    await job()
    sweep.assert_awaited_once_with(redis_client=client)
    assert setup_env.log.any("info", "purged=2")

    db.use_redis = False
    await job()
    assert sweep.await_count == 1

    db.use_redis = True
    sweep.side_effect = RuntimeError("scan")
    await job()
    assert setup_env.log.any("warning", "printer retention sweep failed")


def test_get_scheduler_builds_traced_singleton(monkeypatch):
    monkeypatch.setattr(S, "scheduler", None)
    s = S.get_scheduler()
    assert s is S.get_scheduler()
    assert s.running is False

    async def my_job():
        return 41 + 1

    job = s.add_job(my_job, trigger=IntervalTrigger(hours=1), id="traced")
    assert job.func is not my_job
    assert job.func.__wrapped__ is my_job
    assert asyncio.run(job.func()) == 42

    def sync_job():
        return "sync"

    j2 = s.add_job(sync_job, trigger=IntervalTrigger(hours=1))
    assert asyncio.run(j2.func()) == "sync"
    monkeypatch.setattr(S, "scheduler", None)


def test_unavailable_apscheduler_paths(monkeypatch, sched_log):
    monkeypatch.setattr(S, "APSCHEDULER_AVAILABLE", False)
    monkeypatch.setattr(S, "scheduler", None)
    assert S.get_scheduler() is None
    assert S.ensure_scheduler_started() is None
    assert sched_log.any("warning", "APScheduler unavailable")
    assert S.warn_if_scheduler_idle("ctx") is False
    S.setup_scheduler()
    assert sched_log.any("warning", "scheduled tasks disabled")
    S.shutdown_scheduler()


def test_ensure_started_and_idle_warning(monkeypatch, sched_log):
    rec = RecordingScheduler(running=False)
    monkeypatch.setattr(S, "scheduler", rec)
    assert S.warn_if_scheduler_idle("dns filter") is False
    assert sched_log.any("error", "dns filter registered jobs on a scheduler")
    assert S.ensure_scheduler_started() is rec
    assert rec.started == 1
    assert S.ensure_scheduler_started() is rec
    assert rec.started == 1
    assert S.warn_if_scheduler_idle("dns filter") is True


def test_shutdown_only_when_running(monkeypatch, sched_log):
    rec = RecordingScheduler(running=False)
    monkeypatch.setattr(S, "scheduler", rec)
    S.shutdown_scheduler()
    assert rec.shutdowns == []
    rec.running = True
    S.shutdown_scheduler()
    assert rec.shutdowns == [True]
    assert sched_log.any("info", "Scheduler shutdown completed")


async def test_failing_job_does_not_stop_other_jobs(monkeypatch):
    from datetime import UTC, datetime

    from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED
    from apscheduler.schedulers.asyncio import AsyncIOScheduler

    s = AsyncIOScheduler(timezone="UTC")
    S._install_tick_tracing(s)
    seen: list[tuple[str, bool]] = []
    done = asyncio.Event()

    def listener(event):
        seen.append((event.job_id, event.exception is not None))
        S.job_listener(event)
        if len(seen) == 2:
            done.set()

    s.add_listener(listener, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)
    ran: list[str] = []

    async def bad():
        raise RuntimeError("bad job")

    async def good():
        ran.append("good")

    now = datetime.now(UTC)
    s.add_job(bad, trigger=IntervalTrigger(hours=1), id="bad", next_run_time=now)
    s.add_job(good, trigger=IntervalTrigger(hours=1), id="good", next_run_time=now)
    s.start()
    try:
        await asyncio.wait_for(done.wait(), timeout=5)
    finally:
        s.shutdown(wait=False)
    assert ran == ["good"]
    assert dict(seen) == {"bad": True, "good": False}
