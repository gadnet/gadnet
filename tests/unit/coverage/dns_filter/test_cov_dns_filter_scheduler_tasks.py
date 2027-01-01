import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

st = importlib.import_module("api.network.dns_filter.scheduler_tasks")


class FakeJob:
    def __init__(self, job_id, trigger, next_run_time=None, name=""):
        self.id = job_id
        self.trigger = trigger
        self.next_run_time = next_run_time
        self.name = name

    def modify(self, **kw):
        self.next_run_time = kw["next_run_time"]


class FakeScheduler:
    def __init__(self):
        self.jobs: dict = {}
        self.fail_remove: set = set()

    def get_job(self, job_id):
        return self.jobs.get(job_id)

    def get_jobs(self):
        return list(self.jobs.values())

    def add_job(self, func, trigger=None, id=None, name=None, next_run_time=None, **kw):
        self.jobs[id] = FakeJob(id, trigger, next_run_time, name)
        self.jobs[id].func = func
        self.jobs[id].args = kw.get("args")

    def remove_job(self, job_id):
        if job_id in self.fail_remove:
            raise KeyError(job_id)
        del self.jobs[job_id]


@pytest.fixture
def sched(monkeypatch):
    s = FakeScheduler()
    monkeypatch.setattr(st, "get_scheduler", lambda: s)
    return s


def _src(source_id, enabled=True, last=None, minutes=60, hours=24):
    return SimpleNamespace(
        source_id=source_id,
        enabled=enabled,
        last_refresh=last,
        refresh_interval_minutes=minutes,
        refresh_hours=hours,
    )


@pytest.fixture
def dfm(monkeypatch):
    mm = importlib.import_module("api.network.dns_filter.manager")
    fake = SimpleNamespace(
        _initialized=False,
        initialize=AsyncMock(return_value=True),
        refresh_source_and_apply=AsyncMock(),
        regenerate_all_zones_if_changed=AsyncMock(return_value=True),
        list_sources=AsyncMock(return_value=[]),
        refresh_source_detailed=AsyncMock(),
        apply_all_zones=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(mm, "dns_filter_manager", fake)
    return fake


@pytest.fixture
def catm(monkeypatch):
    cm = importlib.import_module("api.network.dns_filter.category_manager")
    fake = SimpleNamespace(
        _initialized=False,
        initialize=AsyncMock(return_value=True),
        refresh_category_source_and_apply=AsyncMock(return_value=(True, "ok")),
        _trigger_reapply=AsyncMock(return_value=(True, "ok")),
        list_category_sources=AsyncMock(return_value=[]),
        refresh_category_source=AsyncMock(return_value=(True, "ok")),
    )
    monkeypatch.setattr(cm, "category_manager", fake)
    return fake


def test_ensure_interval_job_clock(sched):
    interval = timedelta(hours=1)
    last = datetime.now(UTC) - timedelta(minutes=10)
    assert st._ensure_interval_job(sched, "j", print, [], interval, last, 0, "n", 5)
    nxt = sched.jobs["j"].next_run_time
    assert abs((nxt - (last + interval)).total_seconds()) < 1
    sched.jobs["j"].trigger = SimpleNamespace(interval=interval)
    assert not st._ensure_interval_job(sched, "j", print, [], interval, None, 0, "n", 5)
    old = datetime.now(UTC) - timedelta(days=2)
    assert st._ensure_interval_job(sched, "k", print, [], interval, old, 2, "n", 5)
    delay = (sched.jobs["k"].next_run_time - datetime.now(UTC)).total_seconds()
    assert 55 < delay <= 60


def test_retry_failed_job_soon(sched, monkeypatch):
    st._retry_failed_job_soon("missing")
    sched.jobs["j"] = FakeJob("j", SimpleNamespace(interval=timedelta(minutes=10)))
    st._retry_failed_job_soon("j")
    delay = (sched.jobs["j"].next_run_time - datetime.now(UTC)).total_seconds()
    assert 590 < delay <= 600
    sched.jobs["k"] = FakeJob("k", SimpleNamespace(interval=timedelta(days=1)))
    st._retry_failed_job_soon("k")
    delay = (sched.jobs["k"].next_run_time - datetime.now(UTC)).total_seconds()
    assert 3590 < delay <= 3600
    monkeypatch.setattr(
        st, "get_scheduler", lambda: (_ for _ in ()).throw(RuntimeError())
    )
    st._retry_failed_job_soon("j")


async def test_refresh_source_task(dfm, sched):
    sched.jobs[st.get_job_id("s")] = FakeJob(
        st.get_job_id("s"), SimpleNamespace(interval=timedelta(minutes=5))
    )
    dfm.refresh_source_and_apply.return_value = SimpleNamespace(
        success=True, message="ok", error_code=None
    )
    await st.refresh_source_task("s")
    dfm.initialize.assert_awaited_once()
    assert sched.jobs[st.get_job_id("s")].next_run_time is None
    dfm.refresh_source_and_apply.return_value = SimpleNamespace(
        success=False, message="busy", error_code="busy"
    )
    await st.refresh_source_task("s")
    assert sched.jobs[st.get_job_id("s")].next_run_time is None
    dfm.refresh_source_and_apply.return_value = SimpleNamespace(
        success=False, message="x", error_code="fetch"
    )
    await st.refresh_source_task("s")
    assert sched.jobs[st.get_job_id("s")].next_run_time is not None
    dfm.refresh_source_and_apply.side_effect = RuntimeError("boom")
    await st.refresh_source_task("s")
    assert dfm.refresh_source_and_apply.await_count == 4


async def test_regenerate_all_rpz_task(dfm):
    await st.regenerate_all_rpz_task()
    dfm.regenerate_all_zones_if_changed.assert_awaited_once()
    dfm.regenerate_all_zones_if_changed.side_effect = RuntimeError
    await st.regenerate_all_rpz_task()
    assert dfm.initialize.await_count == 2


async def test_schedule_and_unschedule(sched, dfm, monkeypatch):
    assert await st.schedule_source_refresh("a", 30) is True
    job = sched.jobs[st.get_job_id("a")]
    assert job.args == ["a"] and job.trigger.interval == timedelta(minutes=30)
    assert await st.unschedule_source_refresh("a") is True
    assert await st.unschedule_source_refresh("a") is False
    assert await st.schedule_category_source_refresh("c", 6) is True
    assert sched.jobs[st.get_category_job_id("c")].trigger.interval == timedelta(
        hours=6
    )
    assert await st.unschedule_category_source_refresh("c") is True
    assert await st.unschedule_category_source_refresh("c") is False
    monkeypatch.setattr(st, "get_scheduler", lambda: None)
    assert await st.schedule_source_refresh("a", 30) is False
    assert await st.unschedule_source_refresh("a") is False
    assert await st.schedule_category_source_refresh("c", 6) is False
    assert await st.unschedule_category_source_refresh("c") is False
    assert await st.get_scheduled_jobs() == {}
    assert await st.sync_scheduler_jobs() == 0
    broken = SimpleNamespace(get_job=lambda j: (_ for _ in ()).throw(RuntimeError()))
    assert await st.schedule_source_refresh("a", 30, scheduler=broken) is False
    assert await st.schedule_category_source_refresh("c", 6, scheduler=broken) is False


async def test_apscheduler_unavailable(monkeypatch):
    monkeypatch.setattr(st, "APSCHEDULER_AVAILABLE", False)
    assert await st.schedule_source_refresh("a", 30) is False
    assert await st.unschedule_source_refresh("a") is False
    assert await st.sync_scheduler_jobs() == 0
    assert await st.get_scheduled_jobs() == {}
    assert await st.schedule_category_source_refresh("a", 1) is False
    assert await st.unschedule_category_source_refresh("a") is False
    assert await st.sync_category_scheduler_jobs() == 0
    assert await st.setup_dns_filter_scheduler() is None
    assert await st.setup_category_scheduler() is None


async def test_sync_scheduler_jobs(sched, dfm):
    stale = st.get_job_id("gone")
    stale2 = st.get_job_id("gone2")
    sched.jobs[stale] = FakeJob(stale, SimpleNamespace(interval=timedelta(minutes=1)))
    sched.jobs[stale2] = FakeJob(stale2, SimpleNamespace(interval=timedelta(minutes=1)))
    sched.fail_remove.add(stale2)
    sched.jobs["other"] = FakeJob("other", None)
    dfm.list_sources.return_value = [_src("a"), _src("b", enabled=False), _src("c")]
    assert await st.sync_scheduler_jobs() == 2
    assert stale not in sched.jobs and st.get_job_id("a") in sched.jobs
    assert st.get_job_id("b") not in sched.jobs
    jobs = await st.get_scheduled_jobs()
    assert set(jobs) == {st.get_job_id("a"), st.get_job_id("c"), stale2}
    assert jobs[st.get_job_id("a")]["source_id"] == "a"
    assert jobs[st.get_job_id("a")]["next_run"] is not None
    dfm.list_sources.side_effect = RuntimeError("redis")
    assert await st.sync_scheduler_jobs() == 0


async def test_get_scheduled_jobs_error(monkeypatch):
    monkeypatch.setattr(
        st, "get_scheduler", lambda: SimpleNamespace(get_jobs=lambda: 1 / 0)
    )
    assert await st.get_scheduled_jobs() == {}


async def test_sync_category_jobs_and_all(sched, dfm, catm):
    stale = st.get_category_job_id("gone")
    sched.jobs[stale] = FakeJob(stale, None)
    sched.jobs[st.get_category_job_id("bad")] = FakeJob("x", None)
    catm.list_category_sources.return_value = [_src("c1"), _src("c2", enabled=False)]
    dfm.list_sources.return_value = [_src("a")]
    assert await st.sync_all_source_jobs() == 2
    assert stale not in sched.jobs
    assert st.get_category_job_id("c1") in sched.jobs
    catm.list_category_sources.side_effect = RuntimeError
    assert await st.sync_category_scheduler_jobs() == 0
    catm.initialize.side_effect = RuntimeError("init")
    catm._initialized = False
    assert await st.sync_all_source_jobs() == 1


async def test_restored_sources_advance_both_existing_jobs_without_refreshing_disabled(
    sched, dfm, catm
):
    now = datetime.now(UTC)
    await st.schedule_source_refresh("list", 60, last_refresh=now)
    await st.schedule_category_source_refresh("category", 24, last_refresh=now)
    await st.schedule_source_refresh("disabled", 60, last_refresh=now)
    await st.schedule_category_source_refresh("disabled", 24, last_refresh=now)
    dfm.list_sources.return_value = [_src("list"), _src("disabled", enabled=False)]
    catm.list_category_sources.return_value = [
        _src("category"),
        _src("disabled", enabled=False),
    ]

    assert await st.sync_all_source_jobs() == 2
    assert set(sched.jobs) == {
        st.get_job_id("list"),
        st.get_category_job_id("category"),
    }
    cutoff = datetime.now(UTC) + timedelta(seconds=2)
    assert all(job.next_run_time < cutoff for job in sched.jobs.values())


async def test_trust_anchor_task(monkeypatch):
    dpm = importlib.import_module("api.network.dns_filter.dns_protocol_manager")
    fake = SimpleNamespace(
        _initialized=False,
        initialize=AsyncMock(),
        update_trust_anchor=AsyncMock(return_value=(True, "updated")),
    )
    monkeypatch.setattr(dpm, "dns_protocol_manager", fake)
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    events: list = []

    async def _log(**kw):
        events.append(kw["event_type"])

    monkeypatch.setattr(al, "audit_logger", SimpleNamespace(log_security_event=_log))
    await st.trust_anchor_refresh_task()
    fake.update_trust_anchor.return_value = (False, "failed")
    await st.trust_anchor_refresh_task()
    assert events == ["dns_trust_anchor_refreshed", "dns_trust_anchor_refresh_failed"]

    async def _fail(**kw):
        raise RuntimeError("sink")

    monkeypatch.setattr(al, "audit_logger", SimpleNamespace(log_security_event=_fail))
    await st.trust_anchor_refresh_task()
    fake.update_trust_anchor.return_value = (True, "ok")
    await st.trust_anchor_refresh_task()
    fake.update_trust_anchor.side_effect = RuntimeError("x")
    await st.trust_anchor_refresh_task()
    assert fake.update_trust_anchor.await_count == 5


async def test_schedule_evaluator_task(monkeypatch):
    se = importlib.import_module("api.network.dns_filter.schedule_evaluator")
    tick = AsyncMock()
    monkeypatch.setattr(se, "schedule_evaluator", SimpleNamespace(tick=tick))
    await st.schedule_evaluator_task()
    tick.assert_awaited_once()
    tick.side_effect = RuntimeError
    await st.schedule_evaluator_task()
    assert tick.await_count == 2


async def test_setup_dns_filter_scheduler(sched, dfm, catm, monkeypatch):
    sch = importlib.import_module("api.scheduling.scheduler")
    monkeypatch.setattr(sch, "ensure_scheduler_started", lambda: sched)
    warned: list = []
    monkeypatch.setattr(sch, "warn_if_scheduler_idle", warned.append)
    await st.setup_dns_filter_scheduler()
    assert {
        "dns_filter_rpz_regeneration",
        "dns_trust_anchor_refresh",
        "dns_schedule_evaluator",
    } <= set(sched.jobs)
    assert warned == ["setup_dns_filter_scheduler"]
    dfm.initialize.side_effect = RuntimeError("boom")
    sched.jobs.clear()
    await st.setup_dns_filter_scheduler()
    assert sched.jobs == {}


async def test_setup_category_scheduler(sched, catm):
    catm.list_category_sources.return_value = [_src("c")]
    await st.setup_category_scheduler()
    assert st.get_category_job_id("c") in sched.jobs
    catm.initialize.side_effect = RuntimeError
    await st.setup_category_scheduler()
    assert catm.initialize.await_count == 3


async def test_refresh_sources_due(dfm):
    now = datetime.now(UTC)
    dfm.list_sources.return_value = [
        _src("due", last=now - timedelta(hours=2)),
        _src("fresh", last=now),
        _src("never"),
        _src("off", enabled=False),
    ]

    async def _refresh(source_id):
        return SimpleNamespace(success=True, changed=source_id == "due")

    dfm.refresh_source_detailed.side_effect = _refresh
    assert await st.refresh_sources_due() == 1
    assert [c.args[0] for c in dfm.refresh_source_detailed.await_args_list] == [
        "due",
        "never",
    ]
    dfm.apply_all_zones.assert_awaited_once()
    dfm.list_sources.side_effect = RuntimeError
    assert await st.refresh_sources_due() == 0


async def test_category_tasks(sched, catm):
    await st.refresh_category_source_task("c")
    catm.refresh_category_source_and_apply.assert_awaited_once_with("c")
    sched.jobs[st.get_category_job_id("c")] = FakeJob(
        st.get_category_job_id("c"), SimpleNamespace(interval=timedelta(hours=24))
    )
    catm.refresh_category_source_and_apply.return_value = (False, "x")
    await st.refresh_category_source_task("c")
    assert sched.jobs[st.get_category_job_id("c")].next_run_time is not None
    catm.refresh_category_source_and_apply.side_effect = RuntimeError
    await st.refresh_category_source_task("c")
    await st.regenerate_category_rpz_task()
    catm._trigger_reapply.assert_awaited_once()
    catm._trigger_reapply.side_effect = RuntimeError
    await st.regenerate_category_rpz_task()
    now = datetime.now(UTC)
    catm.list_category_sources.return_value = [
        _src("due", last=now - timedelta(days=2)),
        _src("fresh", last=now),
        _src("off", enabled=False),
    ]
    assert await st.refresh_category_sources_due() == 1
    catm.list_category_sources.side_effect = RuntimeError
    assert await st.refresh_category_sources_due() == 0


async def test_conditional_monitor_start_stop(monkeypatch):
    cond = importlib.import_module("api.network.dns_filter.conditional_manager")
    dqm = importlib.import_module("api.network.dns_filter.dns_query_monitor")
    fake_cond = SimpleNamespace(
        start_reconciler=lambda: (_ for _ in ()).throw(RuntimeError("x")),
        cleanup_timers=AsyncMock(),
    )
    fake_mon = SimpleNamespace(start=AsyncMock(), stop=AsyncMock())
    monkeypatch.setattr(cond, "conditional_block_manager", fake_cond)
    monkeypatch.setattr(dqm, "dns_query_monitor", fake_mon)
    await st.start_conditional_monitor()
    fake_mon.start.assert_awaited_once()
    fake_mon.start.side_effect = RuntimeError
    await st.start_conditional_monitor()
    await st.stop_conditional_monitor()
    fake_cond.cleanup_timers.assert_awaited_once()
    fake_mon.stop.side_effect = RuntimeError
    await st.stop_conditional_monitor()
    assert fake_mon.stop.await_count == 2


async def test_catalogue_changes_advance_jobs_without_postponing_earlier_runs(
    sched, dfm
):
    later = datetime.now(UTC) + timedelta(hours=24)
    await st.schedule_source_refresh("a", 1440, last_refresh=datetime.now(UTC))
    job = sched.jobs[st.get_job_id("a")]
    job.next_run_time = later
    await st.schedule_source_refresh("a", 1440, catalog_changed=True)
    assert job.next_run_time < datetime.now(UTC) + timedelta(seconds=2)
    original = job.next_run_time
    await st.schedule_source_refresh("a", 1440, catalog_changed=True)
    assert job.next_run_time == original


async def test_uninitialized_updater_cannot_start_dns_refresh(sched, dfm):
    assert await st.schedule_catalogue_refreshes(["a"]) == 0
    dfm.initialize.assert_not_awaited()
    assert not sched.jobs


async def test_initialized_owner_queues_deduplicated_enabled_sources(sched, dfm):
    dfm._initialized = True
    dfm.get_source = AsyncMock(
        return_value=SimpleNamespace(
            source_id="a",
            enabled=True,
            refresh_interval_minutes=1440,
            last_refresh=datetime.now(UTC),
        )
    )
    assert await st.schedule_catalogue_refreshes(["a", "a"]) == 1
    assert sched.jobs[st.get_job_id("a")].func == st.refresh_source_task


async def test_catalogue_mismatch_recovered_by_scheduler_without_pubsub(sched, dfm):
    dfm._initialized = True
    src = SimpleNamespace(
        source_id="a",
        enabled=True,
        refresh_interval_minutes=1440,
        last_refresh=datetime.now(UTC),
        origin="gadnet",
        expected_sha256="new",
        content_sha256="old",
        status="active",
    )
    dfm.list_sources.return_value = [src]
    await st.sync_scheduler_jobs()
    assert sched.jobs[st.get_job_id("a")].next_run_time < datetime.now(UTC) + timedelta(
        seconds=2
    )
