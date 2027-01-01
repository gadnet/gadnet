from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

import pytest

from api.infrastructure.system import lbu_debounce


@pytest.fixture
def staging(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    conf = {
        "UPDATE_STAGING_DIR": str(tmp_path),
        "UPDATE_PROBE_ATTEMPTS": "12",
        "UPDATE_PROBE_INTERVAL_SEC": "5",
        "UPDATE_COMMIT_WAIT_SEC": "180",
    }
    from api.core import config

    monkeypatch.setattr(
        config, "_get_system_value", lambda k, d=None, *a, **kw: conf.get(k, d)
    )
    return tmp_path


def _phase(staging: Path, phase: str, age: float = 0.0) -> None:
    path = staging / "state.json"
    path.write_text(json.dumps({"phase": phase}), encoding="utf-8")
    if age:
        stamp = time.time() - age
        os.utime(path, (stamp, stamp))


@pytest.mark.parametrize("phase", ["restarting", "probing", "awaiting_commit"])
def test_update_commit_is_due_between_restart_and_commit(
    staging: Path, phase: str
) -> None:
    _phase(staging, phase)
    assert lbu_debounce.update_commit_due() is True


@pytest.mark.parametrize("phase", ["idle", "committed", "rolled_back", "scheduled"])
def test_no_hold_outside_the_restart_window(staging: Path, phase: str) -> None:
    _phase(staging, phase)
    assert lbu_debounce.update_commit_due() is False


def test_a_dead_applier_holds_nothing(staging: Path) -> None:
    _phase(staging, "awaiting_commit", age=3600)
    assert lbu_debounce.update_commit_due() is False


def test_missing_or_broken_state_holds_nothing(staging: Path) -> None:
    assert lbu_debounce.update_commit_due() is False
    (staging / "state.json").write_text("{not json", encoding="utf-8")
    assert lbu_debounce.update_commit_due() is False


@pytest.mark.asyncio
async def test_periodic_commit_waits_for_the_update(
    staging: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commits: list[str] = []

    async def fake_commit() -> bool:
        commits.append("commit")
        return True

    monkeypatch.setattr(lbu_debounce, "priv_lbu_commit_async", fake_commit)
    monkeypatch.setattr(lbu_debounce, "_dirty", True)
    _phase(staging, "probing")
    assert await lbu_debounce.commit_lbu_if_dirty() is None
    assert commits == [] and lbu_debounce._dirty is True
    _phase(staging, "idle")
    assert await lbu_debounce.commit_lbu_if_dirty() is True
    assert commits == ["commit"]


@pytest.mark.asyncio
async def test_debounced_commit_runs_once_the_update_committed(
    staging: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commits: list[str] = []
    polls: list[float] = []

    async def fake_commit() -> bool:
        commits.append("commit")
        return True

    real_sleep = asyncio.sleep

    async def fast_sleep(seconds: float) -> None:
        polls.append(seconds)
        if len(polls) == 3:
            _phase(staging, "committed")
        await real_sleep(0)

    monkeypatch.setattr(lbu_debounce, "priv_lbu_commit_async", fake_commit)
    monkeypatch.setattr(lbu_debounce.asyncio, "sleep", fast_sleep)
    monkeypatch.setattr(lbu_debounce, "_dirty", True)
    monkeypatch.setattr(lbu_debounce, "_first_pending_monotonic", time.monotonic())
    _phase(staging, "awaiting_commit")
    await lbu_debounce._lbu_commit_after_quiet()
    assert commits == ["commit"]
    assert polls[1:] == [lbu_debounce._UPDATE_HOLD_POLL_SECONDS] * 2


@pytest.mark.asyncio
async def test_shutdown_leaves_the_commit_to_the_update(
    staging: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from api.core.lifespan_context import LifespanContext

    flushed: list[str] = []

    async def fake_flush(reason: str = "pre-reboot", **_: object) -> bool:
        flushed.append(reason)
        return True

    monkeypatch.setattr(lbu_debounce, "flush_lbu_commit_now", fake_flush)
    ctx = LifespanContext.__new__(LifespanContext)
    _phase(staging, "restarting")
    await ctx._flush_overlay_on_shutdown()
    assert flushed == []
    _phase(staging, "idle")
    await ctx._flush_overlay_on_shutdown()
    assert flushed == ["shutdown"]
