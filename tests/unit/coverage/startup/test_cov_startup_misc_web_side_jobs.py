from __future__ import annotations

import asyncio
import types

import pytest

from api.startup import web_side_jobs as wsj


class _Sleeper:

    def __init__(self, n: int) -> None:
        self.n = n
        self.calls: list[float] = []

    async def __call__(self, seconds):
        self.calls.append(seconds)
        if len(self.calls) > self.n:
            raise asyncio.CancelledError


def _patch_sleep(monkeypatch, n):
    s = _Sleeper(n)
    monkeypatch.setattr(wsj.asyncio, "sleep", s)
    return s


class _Job:
    def __init__(self, fail_first=False):
        self.calls = 0
        self.fail_first = fail_first

    async def __call__(self, *a, **k):
        self.calls += 1
        self.kwargs = k
        if self.fail_first and self.calls == 1:
            raise RuntimeError("transient")


async def test_lbu_loop_commits_each_tick_and_survives_errors(monkeypatch):
    from api.infrastructure.system import lbu_debounce

    job = _Job(fail_first=True)
    monkeypatch.setattr(lbu_debounce, "commit_lbu_if_dirty", job)
    sleep = _patch_sleep(monkeypatch, 3)
    await wsj._lbu_commit_loop(900)
    assert job.calls == 3
    assert job.kwargs == {"reason": "periodic (web-side)"}
    assert sleep.calls == [900] * 4


async def test_post_update_reboot_loop(monkeypatch):
    from api.updates import post_update_reboot

    job = _Job()
    monkeypatch.setattr(post_update_reboot, "run_job", job)
    _patch_sleep(monkeypatch, 2)
    await wsj._post_update_reboot_loop(60)
    assert job.calls == 2


async def test_dns_mirror_loop(monkeypatch):
    from api.network.dns_filter import dns_stats

    job = _Job(fail_first=True)
    monkeypatch.setattr(
        dns_stats,
        "dns_stats_aggregator",
        types.SimpleNamespace(mirror_snapshot_to_redis=job),
    )
    _patch_sleep(monkeypatch, 2)
    await wsj._dns_stats_mirror_loop(30)
    assert job.calls == 2


async def test_household_cert_loop(monkeypatch):
    from api.certificates import household_cert

    job = _Job(fail_first=True)
    monkeypatch.setattr(household_cert, "renew_household_certificate_job", job)
    _patch_sleep(monkeypatch, 2)
    await wsj._household_cert_loop(6 * 3600)
    assert job.calls == 2


async def test_key_rotation_loop_runs_at_start_with_cleanup_first(monkeypatch):
    from api.scheduling import scheduler
    from api.security.key_manager import key_manager

    order: list[str] = []

    async def cleanup():
        order.append("cleanup")
        if order.count("cleanup") == 1:
            raise RuntimeError("transient")

    async def rotate():
        order.append("rotate")

    monkeypatch.setattr(scheduler, "cleanup_old_keys", cleanup)
    monkeypatch.setattr(scheduler, "auto_rotate_expired_keys", rotate)
    monkeypatch.setattr(key_manager, "get_or_create_key", order.append)
    sleep = _patch_sleep(monkeypatch, 1)
    await wsj._key_rotation_loop(21600)
    assert order == ["cleanup", "cleanup", "rotate", "audit_pii_hmac"]
    assert sleep.calls == [21600] * 2


async def test_update_check_loop(monkeypatch):
    from api.updates import checker

    job = _Job(fail_first=True)
    monkeypatch.setattr(checker, "run_update_check", job)
    sleep = _patch_sleep(monkeypatch, 2)
    await wsj._update_check_loop(6 * 3600)
    assert job.calls == 2
    assert job.kwargs == {"triggered_by": "scheduler"}
    assert sleep.calls == [6 * 3600] * 3


async def test_update_window_loop(monkeypatch):
    from api.scheduling import scheduler

    job = _Job(fail_first=True)
    monkeypatch.setattr(scheduler, "maybe_apply_scheduled_update", job)
    _patch_sleep(monkeypatch, 2)
    await wsj._update_window_loop(60)
    assert job.calls == 2


async def test_filter_lists_loop_starts_early_then_hourly(monkeypatch):
    from api.browser import filter_lists

    job = _Job(fail_first=True)
    monkeypatch.setattr(filter_lists, "refresh_filter_lists", job)
    sleep = _patch_sleep(monkeypatch, 2)
    await wsj._filter_lists_loop(120, 3600)
    assert job.calls == 2
    assert sleep.calls == [120, 3600, 3600]


async def test_prewarm_loop_resolves_named_coroutine(monkeypatch):
    from api.admin import dashboard_prewarm

    job = _Job(fail_first=True)
    monkeypatch.setattr(dashboard_prewarm, "prewarm_dashboard", job)
    _patch_sleep(monkeypatch, 2)
    await wsj._prewarm_loop(5, "dashboard-prewarm", "prewarm_dashboard")
    assert job.calls == 2


def _ctx():
    return types.SimpleNamespace(web_side_job_tasks=[])


async def _cancel_all(ctx):
    for t in ctx.web_side_job_tasks:
        t.cancel()
    await asyncio.gather(*ctx.web_side_job_tasks, return_exceptions=True)


async def test_in_process_mode_starts_nothing(monkeypatch):
    from api.core import worker_mode

    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: False)
    ctx = _ctx()
    wsj.start_web_side_jobs(ctx)
    assert ctx.web_side_job_tasks == []


@pytest.fixture
def separate(monkeypatch):
    from api.core import worker_mode

    monkeypatch.setattr(worker_mode, "is_separate_worker_mode", lambda: True)
    never = asyncio.Event()

    async def wait_forever(_s):
        await never.wait()

    monkeypatch.setattr(wsj.asyncio, "sleep", wait_forever)


async def test_separate_mode_with_inline_enforcement_starts_every_loop(
    separate, monkeypatch
):
    from api.core import config as cfg_mod
    from api.core import enforcer_mode

    cfg = types.SimpleNamespace(
        network=types.SimpleNamespace(LBU_COMMIT_INTERVAL_MINUTES=15),
        monitoring=types.SimpleNamespace(METRICS_HISTORY_SAMPLE_SEC=30),
        updates=types.SimpleNamespace(ENABLED=True, CHECK_INTERVAL_HOURS=6),
    )
    monkeypatch.setattr(cfg_mod, "get_config", lambda: cfg)

    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: True)
    ctx = _ctx()
    wsj.start_web_side_jobs(ctx)
    try:
        assert sorted(t.get_name() for t in ctx.web_side_job_tasks) == sorted(
            [
                "gadnet_web_lbu_commit",
                "gadnet_web_post_update_reboot",
                "gadnet_web_household_cert",
                "gadnet_web_key_rotation",
                "gadnet_web_update_check",
                "gadnet_web_update_window",
                "gadnet_web_filter_lists",
                "gadnet_web_wp_agent_offline",
                "gadnet_web_wp_agent_vulnerabilities",
                "gadnet_web_wp_agent_sites",
                "gadnet_web_dns_stats_mirror",
                "gadnet_web_dashboard_prewarm",
                "gadnet_web_admin_datasets_prewarm",
            ]
        )
    finally:
        await _cancel_all(ctx)


async def test_separate_enforcer_skips_dns_mirror_and_config_fallbacks(
    separate, monkeypatch
):
    from api.admin import dashboard_prewarm
    from api.core import config as cfg_mod
    from api.core import enforcer_mode

    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: False)

    def broken_config():
        raise RuntimeError("config not ready")

    monkeypatch.setattr(cfg_mod, "get_config", broken_config)

    def broken_interval():
        raise RuntimeError("bad interval")

    monkeypatch.setattr(dashboard_prewarm, "prewarm_interval_seconds", broken_interval)
    ctx = _ctx()
    wsj.start_web_side_jobs(ctx)
    try:
        names = [t.get_name() for t in ctx.web_side_job_tasks]
        assert names == [
            "gadnet_web_lbu_commit",
            "gadnet_web_post_update_reboot",
            "gadnet_web_household_cert",
            "gadnet_web_key_rotation",
            "gadnet_web_filter_lists",
            "gadnet_web_wp_agent_offline",
            "gadnet_web_wp_agent_vulnerabilities",
            "gadnet_web_wp_agent_sites",
        ]
    finally:
        await _cancel_all(ctx)


async def test_dns_mirror_interval_falls_back_when_config_breaks(separate, monkeypatch):
    from api.core import config as cfg_mod
    from api.core import enforcer_mode

    monkeypatch.setattr(enforcer_mode, "enforcement_runs_in_web", lambda: True)
    monkeypatch.setattr(
        cfg_mod, "get_config", lambda: (_ for _ in ()).throw(RuntimeError("x"))
    )
    seen = []
    real = wsj._dns_stats_mirror_loop

    def spy(sec):
        seen.append(sec)
        return real(sec)

    monkeypatch.setattr(wsj, "_dns_stats_mirror_loop", spy)
    ctx = _ctx()
    wsj.start_web_side_jobs(ctx)
    try:
        assert seen == [30]
    finally:
        await _cancel_all(ctx)
