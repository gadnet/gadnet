from __future__ import annotations

import asyncio
import time

import pytest

from api.infrastructure.system import lbu_debounce


def _reset() -> None:
    lbu_debounce._lbu_commit_task = None
    lbu_debounce._dirty = False
    lbu_debounce._dirty_generation = 0
    lbu_debounce._first_pending_monotonic = None
    lbu_debounce._derived_dirty = False
    lbu_debounce._first_derived_monotonic = None
    lbu_debounce._derived_commit_task = None
    lbu_debounce._derived_generation = 0


@pytest.fixture(autouse=True)
def _state(monkeypatch: pytest.MonkeyPatch):
    _reset()
    conf = {"LBU_DERIVED_COMMIT_INTERVAL_SEC": "3600"}
    from api.core import config

    monkeypatch.setattr(
        config, "_get_system_value", lambda k, d=None, *a, **kw: conf.get(k, d)
    )
    monkeypatch.setattr(lbu_debounce, "update_commit_due", lambda: False)
    yield conf
    for task in (lbu_debounce._lbu_commit_task, lbu_debounce._derived_commit_task):
        if task is not None and not task.done():
            task.cancel()
    _reset()


@pytest.fixture
def commits(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    done: list[str] = []

    async def fake_commit() -> bool:
        done.append("commit")
        return True

    monkeypatch.setattr(lbu_debounce, "priv_lbu_commit_async", fake_commit)
    return done


@pytest.mark.asyncio
async def test_derived_request_does_not_start_the_quiet_window(commits) -> None:
    with lbu_debounce.derived_commits():
        lbu_debounce.schedule_lbu_commit_debounced("dns filter: apply_all_zones")
    await asyncio.sleep(0)

    assert lbu_debounce._dirty is False
    assert lbu_debounce._derived_dirty is True

    assert lbu_debounce._derived_commit_overdue() is False
    assert lbu_debounce._lbu_commit_task is None
    assert await lbu_debounce.commit_lbu_if_dirty() is None
    assert commits == []


@pytest.mark.asyncio
async def test_overdue_derived_state_is_committed_by_the_periodic_job(
    commits,
) -> None:
    with lbu_debounce.derived_commits():
        lbu_debounce.schedule_lbu_commit_debounced("DNS config write")
    lbu_debounce._first_derived_monotonic = time.monotonic() - 3601

    assert await lbu_debounce.commit_lbu_if_dirty() is True
    assert commits == ["commit"]
    assert lbu_debounce._derived_dirty is False
    assert lbu_debounce._first_derived_monotonic is None


@pytest.mark.asyncio
async def test_the_timer_commits_once_after_the_interval(
    commits, monkeypatch: pytest.MonkeyPatch
) -> None:
    slept: list[float] = []
    real_sleep = asyncio.sleep

    async def fast_sleep(seconds: float) -> None:
        slept.append(seconds)
        lbu_debounce._first_derived_monotonic -= seconds
        await real_sleep(0)

    monkeypatch.setattr(lbu_debounce.asyncio, "sleep", fast_sleep)
    with lbu_debounce.derived_commits():
        for _ in range(5):
            lbu_debounce.schedule_lbu_commit_debounced("DNS config write")
    await lbu_debounce._derived_commit_task

    assert commits == ["commit"]
    assert len(slept) == 1 and 3590 < slept[0] <= 3600
    assert lbu_debounce._derived_dirty is False


@pytest.mark.asyncio
async def test_an_ordinary_commit_carries_derived_state(commits) -> None:
    with lbu_debounce.derived_commits():
        lbu_debounce.schedule_lbu_commit_debounced("DNS config write")
    lbu_debounce._dirty = True

    assert await lbu_debounce._commit_and_clear("settings", force=False) is True
    assert commits == ["commit"]
    assert lbu_debounce._derived_dirty is False
    await asyncio.wait_for(lbu_debounce._derived_commit_after_interval(), 1)
    assert commits == ["commit"]


@pytest.mark.asyncio
async def test_a_derived_write_during_a_commit_stays_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def commit_while_a_refresh_lands() -> bool:
        with lbu_debounce.derived_commits():
            lbu_debounce.schedule_lbu_commit_debounced("DNS config write")
        return True

    monkeypatch.setattr(
        lbu_debounce, "priv_lbu_commit_async", commit_while_a_refresh_lands
    )
    lbu_debounce._dirty = True
    assert await lbu_debounce._commit_and_clear("settings", force=False) is True

    assert lbu_debounce._dirty is False
    assert lbu_debounce._derived_dirty is True


@pytest.mark.asyncio
async def test_an_admin_write_during_a_commit_needs_a_second_commit(monkeypatch):
    async def no_reschedule():
        pass

    monkeypatch.setattr(lbu_debounce, "_reschedule_lbu_commit", no_reschedule)

    async def commit_with_new_ssh_key():
        lbu_debounce.schedule_lbu_commit_debounced("ssh access")
        return True

    monkeypatch.setattr(lbu_debounce, "priv_lbu_commit_async", commit_with_new_ssh_key)
    lbu_debounce._dirty = True
    assert await lbu_debounce.commit_lbu_if_dirty() is True
    assert lbu_debounce.lbu_commit_pending() is True
    await asyncio.sleep(0)

    async def commit_latest():
        return True

    monkeypatch.setattr(lbu_debounce, "priv_lbu_commit_async", commit_latest)
    assert await lbu_debounce.commit_lbu_if_dirty() is True
    assert lbu_debounce.lbu_commit_pending() is False


@pytest.mark.asyncio
async def test_shutdown_flush_commits_derived_state(commits) -> None:
    with lbu_debounce.derived_commits():
        lbu_debounce.schedule_lbu_commit_debounced("DNS config write")

    assert await lbu_debounce.flush_lbu_commit_now("shutdown") is True
    assert commits == ["commit"]
    assert lbu_debounce._derived_dirty is False


@pytest.mark.asyncio
async def test_a_failed_derived_commit_starts_a_new_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def failing() -> bool:
        return False

    monkeypatch.setattr(lbu_debounce, "priv_lbu_commit_async", failing)
    with lbu_debounce.derived_commits():
        lbu_debounce.schedule_lbu_commit_debounced("DNS config write")
    lbu_debounce._first_derived_monotonic = time.monotonic() - 3601
    lbu_debounce._derived_commit_task.cancel()

    real_sleep = asyncio.sleep
    sleeps: list[float] = []

    async def stop_on_wait(seconds: float) -> None:
        sleeps.append(seconds)
        raise asyncio.CancelledError

    monkeypatch.setattr(lbu_debounce.asyncio, "sleep", stop_on_wait)
    await lbu_debounce._derived_commit_after_interval()
    monkeypatch.setattr(lbu_debounce.asyncio, "sleep", real_sleep)

    assert lbu_debounce._derived_dirty is True
    assert sleeps and sleeps[0] > 3500


@pytest.mark.asyncio
async def test_interval_zero_restores_the_ordinary_debounce(_state, commits) -> None:
    _state["LBU_DERIVED_COMMIT_INTERVAL_SEC"] = "0"
    with lbu_debounce.derived_commits():
        lbu_debounce.schedule_lbu_commit_debounced("DNS config write")
    await asyncio.sleep(0)

    assert lbu_debounce._dirty is True
    assert lbu_debounce._derived_dirty is False


def test_the_context_ends_with_the_block() -> None:
    with lbu_debounce.derived_commits():
        assert lbu_debounce._derived_context.get() is True
    assert lbu_debounce._derived_context.get() is False
    lbu_debounce.schedule_lbu_commit_debounced("settings")
    assert lbu_debounce._dirty is True and lbu_debounce._derived_dirty is False


@pytest.mark.asyncio
async def test_scheduled_source_refresh_runs_as_derived(
    monkeypatch: pytest.MonkeyPatch, commits
) -> None:
    from api.network.dns_filter import manager as manager_mod
    from api.network.dns_filter import scheduler_tasks

    seen: list[bool] = []

    class _Outcome:
        success = True
        message = "ok"
        error_code = None

    async def refresh(source_id: str):
        seen.append(lbu_debounce._derived_context.get())
        lbu_debounce.schedule_lbu_commit_debounced("dns filter: apply_all_zones")
        return _Outcome()

    monkeypatch.setattr(manager_mod.dns_filter_manager, "_initialized", True)
    monkeypatch.setattr(
        manager_mod.dns_filter_manager, "refresh_source_and_apply", refresh
    )
    await scheduler_tasks.refresh_source_task("src-1")

    assert seen == [True]
    assert lbu_debounce._dirty is False and lbu_debounce._derived_dirty is True
