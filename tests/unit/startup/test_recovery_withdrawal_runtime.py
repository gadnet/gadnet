import asyncio

import pytest

from api.auth.recovery import withdrawal
from api.core.lifespan_context import LifespanContext
from api.startup import lifespan


@pytest.mark.parametrize("web_scheduler", [False, True])
async def test_recovery_retries_are_owned_and_cancelled(monkeypatch, web_scheduler):
    from api import scheduling
    from api.core import worker_mode
    from api.startup import web_side_jobs

    entered = asyncio.Event()
    stopped = asyncio.Event()

    async def retry_loop():
        entered.set()
        try:
            await asyncio.Future()
        finally:
            stopped.set()

    monkeypatch.setattr(withdrawal, "withdrawal_retry_loop", retry_loop)
    monkeypatch.setattr(worker_mode, "scheduler_runs_in_web", lambda: web_scheduler)
    monkeypatch.setattr(scheduling, "setup_scheduler", lambda: None)
    monkeypatch.setattr(web_side_jobs, "start_web_side_jobs", lambda ctx: None)
    ctx = LifespanContext()
    await lifespan._start_runtime_scheduler(ctx)
    await asyncio.wait_for(entered.wait(), 2)
    assert len(ctx.web_side_job_tasks) == 1
    task = ctx.web_side_job_tasks[0]
    try:
        assert task.get_name() == "gadnet_recovery_withdrawal"
    finally:
        await ctx._cancel_owned_background_tasks()
    assert stopped.is_set()
    assert task.cancelled()
