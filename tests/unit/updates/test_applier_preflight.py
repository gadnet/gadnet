from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from api.updates import applier, state
from api.updates.models import UpdatePhase
from api.updates.state import UpdateState


def _stage(tmp_path: Path, version: str, *, verified: bool = True) -> None:
    bundle = applier.bundle_path(tmp_path, version)
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_bytes(b"tarball")
    if verified:
        applier.mark_verified(tmp_path, version, hashlib.sha256(b"tarball").hexdigest())


@pytest.fixture(autouse=True)
def isolated_apply_lock(tmp_path: Path, monkeypatch) -> Path:
    lock = tmp_path / "update.lock"
    monkeypatch.setattr(applier, "APPLY_LOCK_PATH", str(lock))
    return lock


def test_held_lock_refuses_without_changing_the_offered_update(
    tmp_path: Path, isolated_apply_lock: Path
) -> None:
    fcntl = pytest.importorskip("fcntl")
    offered = UpdateState(
        phase=UpdatePhase.PENDING_APPROVAL.value, target_version="2.0.1"
    )
    state.save(tmp_path, offered)
    _stage(tmp_path, "2.0.1")
    with isolated_apply_lock.open("wb") as owner:
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(applier.ApplyRefused, match="installation has not started"):
            applier.preflight(tmp_path)
        assert state.load(tmp_path).phase == UpdatePhase.PENDING_APPROVAL.value
    assert isolated_apply_lock.exists()
    assert applier.preflight(tmp_path) == "2.0.1"


def test_ready_state_returns_the_target(tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState(target_version="2.0.1"))
    _stage(tmp_path, "2.0.1")
    assert applier.preflight(tmp_path) == "2.0.1"


def test_refuses_while_an_apply_is_in_flight(tmp_path: Path) -> None:
    state.save(
        tmp_path,
        UpdateState(phase=UpdatePhase.RESTARTING.value, target_version="2.0.1"),
    )
    _stage(tmp_path, "2.0.1")

    with pytest.raises(applier.ApplyRefused, match="already in progress"):
        applier.preflight(tmp_path)


def test_refuses_with_no_target(tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState())
    with pytest.raises(applier.ApplyRefused, match="No update has been staged"):
        applier.preflight(tmp_path)


def test_refuses_when_the_bundle_is_absent(tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState(target_version="2.0.1"))
    with pytest.raises(applier.ApplyRefused, match="not staged"):
        applier.preflight(tmp_path)


def test_refuses_an_unverified_bundle(tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState(target_version="2.0.1"))
    _stage(tmp_path, "2.0.1", verified=False)

    with pytest.raises(applier.ApplyRefused, match="not been verified"):
        applier.preflight(tmp_path)


def test_refuses_a_release_that_needs_the_offline_path(tmp_path: Path) -> None:
    state.save(
        tmp_path,
        UpdateState(target_version="3.0.0", requires_offline_update=True),
    )
    _stage(tmp_path, "3.0.0")

    with pytest.raises(applier.ApplyRefused, match="offline"):
        applier.preflight(tmp_path)


def test_clear_verified_reopens_the_refusal(tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState(target_version="2.0.1"))
    _stage(tmp_path, "2.0.1")
    assert applier.preflight(tmp_path) == "2.0.1"

    applier.clear_verified(tmp_path, "2.0.1")
    with pytest.raises(applier.ApplyRefused, match="not been verified"):
        applier.preflight(tmp_path)


def test_spawn_rejects_an_unknown_track(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown update track"):
        applier.spawn(tmp_path, track="everything")


def test_spawn_refuses_when_the_applier_is_missing(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(applier, "APPLIER_PATH", str(tmp_path / "absent.sh"))
    with pytest.raises(applier.ApplyRefused, match="not installed"):
        applier.spawn(tmp_path, track="app")


def test_every_phase_has_operator_text() -> None:
    for phase in UpdatePhase:
        label = applier.describe_phase(phase)
        assert label and label != phase.value, f"{phase} has no operator-facing text"
