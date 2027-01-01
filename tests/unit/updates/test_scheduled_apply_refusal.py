from __future__ import annotations

import hashlib
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from api.scheduling import scheduler as sched
from api.updates import applier, state
from api.updates.models import UpdatePhase
from api.updates.state import UpdateState

PAYLOAD = b"tarball"


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        updates=SimpleNamespace(
            ENABLED=True,
            STAGING_DIR=str(tmp_path),
            WINDOW_START="00:00",
            WINDOW_END="23:59",
        )
    )


def _scheduled(tmp_path: Path, *, staged: bool = True) -> None:
    state.save(
        tmp_path,
        UpdateState(phase=UpdatePhase.SCHEDULED.value, target_version="2.0.1"),
    )
    if staged:
        bundle = applier.bundle_path(tmp_path, "2.0.1")
        bundle.parent.mkdir(parents=True, exist_ok=True)
        bundle.write_bytes(PAYLOAD)
        applier.mark_verified(tmp_path, "2.0.1", hashlib.sha256(PAYLOAD).hexdigest())


def _wire(monkeypatch, tmp_path: Path, spawn) -> None:
    import api.core.config as config_module

    monkeypatch.setattr(config_module, "get_config", lambda: _cfg(tmp_path))
    monkeypatch.setattr(applier, "spawn", spawn)


@pytest.mark.asyncio
async def test_a_transient_refusal_keeps_the_release_scheduled(
    monkeypatch, tmp_path: Path
) -> None:

    def _spawn(*args: object, **kwargs: object) -> str:
        raise applier.ApplyRefused("The update applier did not detach within 15s.")

    _scheduled(tmp_path)
    _wire(monkeypatch, tmp_path, _spawn)

    await sched.maybe_apply_scheduled_update()

    saved = state.load(tmp_path)
    assert saved.phase_enum is UpdatePhase.SCHEDULED
    assert "did not detach" in (
        saved.last_error or ""
    ), "the reason must still be recorded, or the panel cannot explain the delay"


@pytest.mark.asyncio
async def test_a_permanent_refusal_demotes_to_pending_approval(
    monkeypatch, tmp_path: Path
) -> None:

    def _spawn(*args: object, **kwargs: object) -> str:
        raise applier.ApplyRefused(
            "The update applier was refused: doas denied.", permanent=True
        )

    _scheduled(tmp_path)
    _wire(monkeypatch, tmp_path, _spawn)

    await sched.maybe_apply_scheduled_update()

    saved = state.load(tmp_path)
    assert saved.phase_enum is UpdatePhase.PENDING_APPROVAL
    assert "doas denied" in (saved.last_error or "")


@pytest.mark.asyncio
async def test_a_missing_bundle_is_transient(monkeypatch, tmp_path: Path) -> None:
    _scheduled(tmp_path, staged=False)
    _wire(monkeypatch, tmp_path, lambda *a, **k: "never-called")

    await sched.maybe_apply_scheduled_update()

    saved = state.load(tmp_path)
    assert saved.phase_enum is UpdatePhase.SCHEDULED
    assert "not staged" in (saved.last_error or "")


@pytest.mark.asyncio
async def test_an_offline_only_release_is_permanent(
    monkeypatch, tmp_path: Path
) -> None:
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.SCHEDULED.value,
            target_version="3.0.0",
            requires_offline_update=True,
        ),
    )
    _wire(monkeypatch, tmp_path, lambda *a, **k: "never-called")

    await sched.maybe_apply_scheduled_update()

    assert state.load(tmp_path).phase_enum is UpdatePhase.PENDING_APPROVAL


@pytest.mark.asyncio
async def test_a_successful_spawn_leaves_the_phase_alone(
    monkeypatch, tmp_path: Path
) -> None:
    calls: list[str] = []

    def _spawn(staging: object, *, track: str = "app", **kwargs: object) -> str:
        calls.append(track)
        return "corr"

    _scheduled(tmp_path)
    _wire(monkeypatch, tmp_path, _spawn)

    await sched.maybe_apply_scheduled_update()

    assert calls == ["app"], "the doas permit covers the `app` track only"
    assert state.load(tmp_path).phase_enum is UpdatePhase.SCHEDULED


@pytest.mark.asyncio
async def test_nothing_happens_outside_the_window(monkeypatch, tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    now = datetime.now()
    closed = (now.hour + 2) % 24
    cfg.updates.WINDOW_START = f"{closed:02d}:00"
    cfg.updates.WINDOW_END = f"{closed:02d}:01"

    import api.core.config as config_module

    monkeypatch.setattr(config_module, "get_config", lambda: cfg)

    def _spawn(*args: object, **kwargs: object) -> str:
        raise AssertionError("spawn must not be reached outside the window")

    monkeypatch.setattr(applier, "spawn", _spawn)
    _scheduled(tmp_path)

    await sched.maybe_apply_scheduled_update()

    assert state.load(tmp_path).phase_enum is UpdatePhase.SCHEDULED
