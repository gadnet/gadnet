from __future__ import annotations

import inspect
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

_REPO = Path(__file__).resolve().parents[3]


class _RecordingScheduler:

    def __init__(self, running: bool = True):
        self.running = running
        self.jobs: dict[str, dict] = {}

    def add_job(self, func, *args, **kwargs):
        self.jobs[kwargs.get("id")] = {"func": func, "kwargs": kwargs}
        return self.jobs[kwargs.get("id")]

    def get_jobs(self):
        return []

    def remove_job(self, job_id):
        self.jobs.pop(job_id, None)

    def add_listener(self, *a, **kw):
        pass

    def start(self):
        self.running = True

    def shutdown(self, wait: bool = True):
        self.running = False


def _dns_config():
    from api.core.config import DNSConfig

    class _Cfg:
        dns = DNSConfig()

    return _Cfg()


def _security_config():
    from api.core.config import SecurityConfig

    class _Cfg:
        security = SecurityConfig()

    return _Cfg()


def test_warn_if_scheduler_idle_flags_a_constructed_but_unstarted_scheduler():
    from api.scheduling import scheduler as sched_mod

    idle = _RecordingScheduler(running=False)
    with patch.object(sched_mod, "get_scheduler", return_value=idle):
        assert sched_mod.warn_if_scheduler_idle("unit-test") is False

    idle.running = True
    with patch.object(sched_mod, "get_scheduler", return_value=idle):
        assert sched_mod.warn_if_scheduler_idle("unit-test") is True


def test_ensure_scheduler_started_starts_an_idle_singleton():
    from api.scheduling import scheduler as sched_mod

    idle = _RecordingScheduler(running=False)
    with patch.object(sched_mod, "get_scheduler", return_value=idle):
        returned = sched_mod.ensure_scheduler_started()

    assert returned is idle
    assert idle.running is True, "registration would land on a dead scheduler"


@pytest.mark.asyncio
async def test_dns_filter_registers_its_jobs_on_a_started_scheduler():
    from api.network.dns_filter import scheduler_tasks as st
    from api.network.dns_filter.manager import dns_filter_manager
    from api.scheduling import scheduler as sched_mod

    fake = _RecordingScheduler(running=True)

    with (
        patch.object(dns_filter_manager, "initialize", AsyncMock(return_value=True)),
        patch.object(st, "sync_all_source_jobs", AsyncMock(return_value=0)),
        patch.object(sched_mod, "ensure_scheduler_started", return_value=fake),
        patch.object(sched_mod, "warn_if_scheduler_idle", return_value=True),
        patch("api.core.config.get_config", return_value=_dns_config()),
    ):
        await st.setup_dns_filter_scheduler()

    assert "dns_schedule_evaluator" in fake.jobs
    assert "dns_filter_rpz_regeneration" in fake.jobs
    assert "dns_trust_anchor_refresh" in fake.jobs
    assert "dns_filter_source_sync" in fake.jobs, (
        "source CRUD is served by the web process while the refresh jobs live in "
        "the enforcement owner; without a periodic re-sync a newly added "
        "blocklist never refreshes"
    )


@pytest.mark.asyncio
async def test_schedule_evaluator_ticks_once_at_startup():
    from api.network.dns_filter import scheduler_tasks as st
    from api.network.dns_filter.manager import dns_filter_manager
    from api.scheduling import scheduler as sched_mod

    fake = _RecordingScheduler(running=True)

    with (
        patch.object(dns_filter_manager, "initialize", AsyncMock(return_value=True)),
        patch.object(st, "sync_all_source_jobs", AsyncMock(return_value=0)),
        patch.object(sched_mod, "ensure_scheduler_started", return_value=fake),
        patch.object(sched_mod, "warn_if_scheduler_idle", return_value=True),
        patch("api.core.config.get_config", return_value=_dns_config()),
    ):
        await st.setup_dns_filter_scheduler()

    evaluator = fake.jobs["dns_schedule_evaluator"]
    assert evaluator["kwargs"].get("next_run_time") is not None


@pytest.mark.asyncio
async def test_tls_fp_scheduler_registers_only_the_redis_only_jobs():
    import api.scheduling as sched_pkg
    from api.network.tls_fingerprint import scheduler_tasks as tst
    from api.scheduling import scheduler as sched_mod

    fake = _RecordingScheduler(running=True)

    with (
        patch.object(sched_pkg, "get_scheduler", return_value=fake),
        patch.object(sched_mod, "warn_if_scheduler_idle", return_value=True),
    ):
        await tst.setup_tls_fingerprint_scheduler()

    assert set(fake.jobs) == {
        "tls_fp_feed_refresh",
        "tls_fp_entry_cleanup",
        "tls_fp_connection_geography",
    }
    assert "tls_fp_rule_cleanup" not in fake.jobs
    assert "tls_fp_flush_observed" not in fake.jobs


@pytest.mark.asyncio
async def test_tls_fp_web_loops_cover_both_in_memory_jobs():
    from api.network.tls_fingerprint import scheduler_tasks as tst

    with patch("api.core.config.get_config", return_value=_security_config()):
        tst.start_tls_fingerprint_web_jobs()
        try:
            names = {t.get_name() for t in tst._web_job_tasks}
            assert names == {
                "gadnet_tlsfp_flush_observed",
                "gadnet_tlsfp_rule_cleanup",
            }
            assert all(not t.done() for t in tst._web_job_tasks)

            tst.start_tls_fingerprint_web_jobs()
            assert len(tst._web_job_tasks) == 2
        finally:
            await tst.stop_tls_fingerprint_web_jobs()

    assert tst._web_job_tasks == []


def test_rule_cleanup_loop_sweeps_before_its_first_sleep():
    from api.network.tls_fingerprint import scheduler_tasks as tst

    src = inspect.getsource(tst.start_tls_fingerprint_web_jobs)
    assert "run_first=True" in src, (
        "the rule-cleanup loop must sweep before sleeping, or a block left by the "
        "previous process survives a further full interval"
    )


def test_web_registers_dns_filter_jobs_only_behind_the_enforcement_gate():
    src = (_REPO / "router/api" / "admin" / "startup.py").read_text(encoding="utf-8")

    gate = src.index("if enforce_here:")
    registration = src.index("await setup_dns_filter_scheduler()")
    assert gate < registration, (
        "DNS-filter jobs write RPZ and reload Unbound; registering them outside "
        "the enforcement gate puts them in a process that does not own those files"
    )

    assert "scheduler_runs_in_web()" in src
    assert "start_tls_fingerprint_web_jobs()" in src


def test_enforcer_registers_the_dns_filter_job_set():
    import api.enforcer as enforcer_module

    src = inspect.getsource(enforcer_module._run)
    assert "setup_dns_filter_scheduler" in src, (
        "gadnet-enforcer owns RPZ/Unbound/netfilter, so it owns every job that "
        "writes them"
    )


def test_worker_registers_the_redis_only_tls_fp_jobs():
    import api.worker as worker_module

    assert "await _start_scheduled_jobs()" in inspect.getsource(worker_module._run)
    src = inspect.getsource(worker_module._start_scheduled_jobs)
    assert src.index("setup_scheduler()") < src.index(
        "await setup_tls_fingerprint_scheduler()"
    )
