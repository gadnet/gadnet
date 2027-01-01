from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.core import enforcer_mode, worker_mode
from api.startup import web_side_jobs


def _set_mode(monkeypatch, mode: str, enforcer: str = "in_process") -> None:
    def fake_get(key, default=None, value_type=str):
        return mode if key == "GADNET_WORKER_MODE" else default

    def fake_get_enforcer(key, default=None, value_type=str):
        return enforcer if key == "GADNET_ENFORCER_MODE" else default

    monkeypatch.setattr(worker_mode, "_get_system_value", fake_get)
    monkeypatch.setattr(enforcer_mode, "_get_system_value", fake_get_enforcer)


def _task_names(ctx) -> set[str]:
    return {task.get_name() for task in ctx.web_side_job_tasks}


@pytest.mark.asyncio
async def test_no_op_in_process(monkeypatch):
    _set_mode(monkeypatch, "in_process")
    ctx = SimpleNamespace(web_side_job_tasks=[])

    web_side_jobs.start_web_side_jobs(ctx)

    assert ctx.web_side_job_tasks == []


@pytest.mark.asyncio
async def test_spawns_loops_in_separate_process(monkeypatch):
    _set_mode(monkeypatch, "separate_process")
    ctx = SimpleNamespace(web_side_job_tasks=[])

    web_side_jobs.start_web_side_jobs(ctx)

    try:
        assert "gadnet_web_lbu_commit" in _task_names(ctx)
        assert "gadnet_web_dns_stats_mirror" in _task_names(ctx)
        assert "gadnet_web_wp_agent_offline" in _task_names(ctx)
    finally:
        for task in ctx.web_side_job_tasks:
            task.cancel()


@pytest.mark.asyncio
async def test_dns_stats_mirror_skipped_when_the_enforcer_owns_the_tail(monkeypatch):
    _set_mode(monkeypatch, "separate_process", enforcer="separate_process")
    ctx = SimpleNamespace(web_side_job_tasks=[])

    web_side_jobs.start_web_side_jobs(ctx)

    try:
        assert "gadnet_web_lbu_commit" in _task_names(ctx)
        assert "gadnet_web_dns_stats_mirror" not in _task_names(ctx)
    finally:
        for task in ctx.web_side_job_tasks:
            task.cancel()
