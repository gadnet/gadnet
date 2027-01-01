from __future__ import annotations

import asyncio
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from tests.unit.updates.test_manifest_freshness import (
    INSTALLED,
    _install,
    _manifest,
    _report,
)

from api.updates import applier, checker, state
from api.updates.manifest import UpdateSpaceError
from api.updates.models import UpdatePhase


@pytest.mark.asyncio
async def test_space_failure_keeps_candidate_facts_separate_from_previous_offer(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    real_stage = checker._stage_bundle
    manifest = _manifest(now, [INSTALLED, "2.0.3"])
    manifest.releases[-1].requirements_sha256 = "a" * 64
    _install(monkeypatch, tmp_path, manifest=manifest)
    monkeypatch.setattr(checker, "local_requirements_digest", lambda: "a" * 64)
    previous = state.UpdateState(
        phase="pending_approval",
        available_version="2.0.2",
        available_bundle_bytes=8,
        last_success_at=(now - timedelta(hours=1)).isoformat(),
    )
    assert state.save(tmp_path, previous)
    monkeypatch.setattr(checker, "_stage_bundle", real_stage)
    download = AsyncMock(
        side_effect=UpdateSpaceError("insufficient space", free_bytes=8)
    )
    monkeypatch.setattr(
        checker.UpdateClient, "download_bundle", download, raising=False
    )
    monkeypatch.setattr(checker, "_notify_no_space", AsyncMock())

    assert "insufficient space" in await checker.run_update_check(triggered_by="test")
    saved = state.load(tmp_path)
    assert saved.available_version == "2.0.2" and saved.available_bundle_bytes == 8
    assert saved.last_success_at == previous.last_success_at
    assert saved.space_blocked_version == "2.0.3"
    assert saved.space_blocked_bundle_bytes == 10
    assert not applier.bundle_path(tmp_path, "2.0.3").exists()

    monkeypatch.setattr(checker, "_stage_bundle", AsyncMock())
    await checker.run_update_check(triggered_by="test")
    saved = state.load(tmp_path)
    assert saved.available_version == "2.0.3" and saved.available_bundle_bytes == 10
    assert (
        saved.space_blocked_version is None and saved.space_blocked_bundle_bytes is None
    )


@pytest.mark.asyncio
async def test_a_report_that_cannot_be_stored_does_not_fail_the_check(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now, [INSTALLED]),
        report=_report(now, INSTALLED),
    )

    def _denied(staging: str, report: object) -> None:
        raise PermissionError(13, "Permission denied", "cve-report.json")

    monkeypatch.setattr(checker, "_store_report", _denied)

    summary = await checker.run_update_check(triggered_by="test")

    assert summary == "Already up to date."
    saved = state.load(tmp_path)
    assert not saved.last_check_error
    assert "Permission denied" in (saved.cve_report_error or "")


@pytest.mark.asyncio
async def test_an_unexpected_exception_is_recorded_not_raised(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    audits = _install(monkeypatch, tmp_path, manifest=_manifest(now, [INSTALLED]))

    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("planner exploded")

    monkeypatch.setattr(checker, "plan", _boom)

    summary = await checker.run_update_check(triggered_by="test")

    assert summary.startswith("Update check failed: internal error")
    saved = state.load(tmp_path)
    assert saved.last_check_error.startswith("internal error during the check")
    assert "RuntimeError: planner exploded" in saved.last_check_error
    assert saved.last_check_at
    assert ("update_check_failed", "medium") in audits


@pytest.mark.asyncio
async def test_staging_permission_failure_has_an_actionable_error(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    audits = _install(monkeypatch, tmp_path, manifest=_manifest(now, [INSTALLED]))

    def denied(*args, **kwargs):
        raise PermissionError(13, "Permission denied", str(tmp_path / "bundle"))

    monkeypatch.setattr(checker, "plan", denied)
    summary = await checker.run_update_check(triggered_by="test")
    saved = state.load(tmp_path)
    assert "update storage is not writable" in summary
    assert str(tmp_path / "bundle") in summary
    assert "administrator" in summary
    assert "internal error" not in summary
    assert saved.last_check_error in summary
    assert ("update_check_failed", "medium") in audits


@pytest.mark.asyncio
async def test_inventory_read_runs_off_loop_and_concurrent_check_is_skipped(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, [INSTALLED]))
    loop = asyncio.get_running_loop()
    started = asyncio.Event()
    release = threading.Event()
    read_inventory = checker.sbom_local.load_running_inventory

    def delayed_read(*args):
        assert threading.current_thread() is not threading.main_thread()
        loop.call_soon_threadsafe(started.set)
        assert release.wait(5)
        return read_inventory(*args)

    monkeypatch.setattr(checker.sbom_local, "load_running_inventory", delayed_read)
    first = asyncio.create_task(checker.run_update_check(triggered_by="scheduler"))
    try:
        await asyncio.wait_for(started.wait(), 2)
        assert (
            await checker.run_update_check(triggered_by="test")
            == "An update check is already in progress."
        )
        assert not first.done()
    finally:
        release.set()
        result = await first
    assert result == "Already up to date."


@pytest.mark.asyncio
async def test_unwritten_check_result_does_not_announce_an_update(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    audits = _install(
        monkeypatch, tmp_path, manifest=_manifest(now, [INSTALLED, "2.0.3"])
    )
    monkeypatch.setattr(state, "save", lambda *_args: False)

    summary = await checker.run_update_check(triggered_by="test")

    assert summary == "Update check failed: the update check result could not be saved"
    assert not state.load(tmp_path).last_success_at
    assert ("update_check_failed", "medium") in audits
    assert ("update_check_completed", "low") not in audits
    checker._notify.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("fails", [False, True])
async def test_check_cannot_overwrite_an_apply_started_mid_fetch(
    tmp_path: Path, monkeypatch, fails: bool
) -> None:
    now = datetime.now(UTC)
    audits = _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.1"]))

    async def apply_then_resume(*args, **kwargs):
        state.set_phase(tmp_path, UpdatePhase.APPLYING_SWAP, target_version="2.0.1")
        if fails:
            raise checker.UpdateFetchError("Update evidence unavailable")

    monkeypatch.setattr(checker, "_refresh_optional_artifacts", apply_then_resume)
    summary = await checker.run_update_check(triggered_by="test")

    assert "an update is in progress (applying_swap)" in summary
    saved = state.load(tmp_path)
    assert saved.phase_enum is UpdatePhase.APPLYING_SWAP
    assert saved.target_version == "2.0.1"
    assert not saved.last_check_at
    assert ("update_check_completed", "low") not in audits


@pytest.mark.asyncio
async def test_check_preserves_schedule_saved_mid_fetch(tmp_path: Path, monkeypatch):
    now = datetime.now(UTC)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.1"]))
    at = (now + timedelta(hours=1)).isoformat()
    state.save(tmp_path, state.UpdateState(available_version="2.0.1"))

    async def schedule_then_resume(*args, **kwargs):
        state.set_phase(
            tmp_path,
            UpdatePhase.PENDING_APPROVAL,
            scheduled_apply_at=at,
            scheduled_target="2.0.1",
            requested_by="operator",
        )

    monkeypatch.setattr(checker, "_refresh_optional_artifacts", schedule_then_resume)
    summary = await checker.run_update_check(triggered_by="test")

    assert "2.0.1" in summary
    saved = state.load(tmp_path)
    assert saved.scheduled_apply_at == at
    assert saved.scheduled_target == "2.0.1"
    assert saved.requested_by == "operator"


@pytest.mark.asyncio
async def test_check_defers_publication_while_applier_owns_lock(tmp_path, monkeypatch):
    fcntl = pytest.importorskip("fcntl")
    now = datetime.now(UTC)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.1"]))
    lock = tmp_path / "update.lock"
    monkeypatch.setattr(applier, "APPLY_LOCK_PATH", str(lock))
    with lock.open("wb") as owner:
        fcntl.flock(owner, fcntl.LOCK_EX | fcntl.LOCK_NB)
        summary = await checker.run_update_check(triggered_by="test")

    assert summary.startswith("Update check skipped: The update lock is still held")
    assert not state.load(tmp_path).last_check_at
