from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from api.scheduling import scheduler as S
from api.updates import applier, planner, state
from api.updates.models import UpdatePhase

pytestmark = pytest.mark.asyncio


@pytest.fixture
def upd(monkeypatch, tmp_path):
    from api.core import config

    cfg = SimpleNamespace(
        ENABLED=True,
        STAGING_DIR=str(tmp_path),
        WINDOW_START="02:00",
        WINDOW_END="04:00",
    )
    monkeypatch.setattr(config, "get_config", lambda: SimpleNamespace(updates=cfg))
    window = {"open": True}
    monkeypatch.setattr(planner, "in_maintenance_window", lambda *_a: window["open"])
    calls: list[tuple] = []
    refusal: dict = {"exc": None}

    def preflight(staging):
        calls.append(("preflight", staging))
        if refusal["exc"] is not None:
            raise refusal["exc"]
        return "1.2.3"

    def spawn(staging, *, track="app", correlation_id=None):
        calls.append(("spawn", staging, track))

    monkeypatch.setattr(applier, "preflight", preflight)
    monkeypatch.setattr(applier, "spawn", spawn)

    def write(phase: UpdatePhase, **fields):
        state.set_phase(tmp_path, phase, **fields)

    return SimpleNamespace(
        cfg=cfg, window=window, calls=calls, refusal=refusal, write=write, dir=tmp_path
    )


def _iso(delta: timedelta, naive=False) -> str:
    t = datetime.now(UTC) + delta
    return (t.replace(tzinfo=None) if naive else t).isoformat()


async def test_disabled_updates_do_nothing(upd):
    upd.cfg.ENABLED = False
    upd.write(UpdatePhase.SCHEDULED)
    await S.maybe_apply_scheduled_update()
    assert upd.calls == []


async def test_scheduled_inside_window_spawns_app_track(upd):
    upd.write(UpdatePhase.SCHEDULED)
    await S.maybe_apply_scheduled_update()
    assert upd.calls == [
        ("preflight", str(upd.dir)),
        ("spawn", str(upd.dir), "app"),
    ]


async def test_scheduled_outside_window_waits(upd):
    upd.write(UpdatePhase.SCHEDULED)
    upd.window["open"] = False
    await S.maybe_apply_scheduled_update()
    assert upd.calls == []


async def test_idle_never_applies(upd):
    await S.maybe_apply_scheduled_update()
    assert upd.calls == []


async def test_admin_chosen_time_reached_installs_outside_window(upd):
    upd.window["open"] = False
    upd.write(
        UpdatePhase.PENDING_APPROVAL,
        available_version="2.0",
        scheduled_target="2.0",
        scheduled_apply_at=_iso(timedelta(minutes=-1), naive=True),
    )
    await S.maybe_apply_scheduled_update()
    assert [c[0] for c in upd.calls] == ["preflight", "spawn"]
    st = state.load(upd.dir)
    assert st.phase_enum is UpdatePhase.SCHEDULED
    assert st.scheduled_apply_at == "" and st.scheduled_target == ""
    assert st.last_apply_at and st.last_error == ""


async def test_replaced_release_is_never_installed(upd):
    upd.write(
        UpdatePhase.PENDING_APPROVAL,
        available_version="2.1",
        scheduled_target="2.0",
        scheduled_apply_at=_iso(timedelta(minutes=-5)),
    )
    await S.maybe_apply_scheduled_update()
    assert upd.calls == []
    st = state.load(upd.dir)
    assert st.phase_enum is UpdatePhase.PENDING_APPROVAL
    assert st.scheduled_apply_at == "" and st.scheduled_target == ""


@pytest.mark.parametrize("when", ["future", "garbage"])
async def test_admin_time_not_due_or_unreadable(upd, when):
    at = _iso(timedelta(hours=3)) if when == "future" else "tomorrow-ish"
    upd.write(
        UpdatePhase.PENDING_APPROVAL,
        available_version="2.0",
        scheduled_target="2.0",
        scheduled_apply_at=at,
    )
    await S.maybe_apply_scheduled_update()
    assert upd.calls == []
    assert state.load(upd.dir).phase_enum is UpdatePhase.PENDING_APPROVAL


@pytest.mark.parametrize(
    ("permanent", "phase"),
    [(True, UpdatePhase.PENDING_APPROVAL), (False, UpdatePhase.SCHEDULED)],
)
async def test_refusal_demotes_only_when_permanent(upd, sched_log, permanent, phase):
    upd.write(UpdatePhase.SCHEDULED)
    upd.refusal["exc"] = applier.ApplyRefused("bundle missing", permanent=permanent)
    await S.maybe_apply_scheduled_update()
    assert [c[0] for c in upd.calls] == ["preflight"]
    st = state.load(upd.dir)
    assert st.phase_enum is phase
    assert st.last_error == "bundle missing"
    assert sched_log.any("warning", "permanent" if permanent else "transient")


def test_scheduled_time_due_helper():
    pending = UpdatePhase.PENDING_APPROVAL.value

    def cur(raw, phase=pending):
        return state.UpdateState(phase=phase, scheduled_apply_at=raw)

    past = _iso(timedelta(minutes=-1))
    assert S._scheduled_time_due(cur(past)) == past
    assert S._scheduled_time_due(cur(past, UpdatePhase.SCHEDULED.value)) is None
    assert S._scheduled_time_due(cur("")) is None
    assert S._scheduled_time_due(cur(None)) is None
    assert S._scheduled_time_due(cur("nope")) is None
    assert S._scheduled_time_due(cur(_iso(timedelta(hours=1)))) is None
