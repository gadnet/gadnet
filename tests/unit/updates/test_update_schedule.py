from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest
from tests.unit.updates.test_updates_routes import (  # noqa: F401
    _detail_message,
    client,
)

from api.admin.routes import updates as updates_module
from api.updates import checker, state
from api.updates.models import UpdatePhase
from api.updates.state import UpdateState

if TYPE_CHECKING:
    from fastapi.testclient import TestClient


async def _noop(*_a, **_k) -> None:
    return None


@pytest.fixture
def scheduling(client, tmp_path: Path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(updates_module.applier, "preflight", lambda _s: "2.0.1")
    monkeypatch.setattr(checker, "broadcast_state_changed", _noop)
    monkeypatch.setattr(updates_module.audit_logger, "log_security_event", _noop)
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.PENDING_APPROVAL.value,
            available_version="2.0.1",
            target_version="2.0.1",
            reboot_required=True,
        ),
    )
    return client


def test_schedule_for_the_next_window(scheduling: TestClient, tmp_path: Path) -> None:
    response = scheduling.post("/updates/schedule", json={"at": None})
    assert response.status_code == 200
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.SCHEDULED.value
    assert not saved.scheduled_apply_at


def test_schedule_at_a_time_waits_in_pending_approval(
    scheduling: TestClient, tmp_path: Path
) -> None:
    at = (datetime.now(UTC) + timedelta(hours=5)).replace(microsecond=0)
    response = scheduling.post("/updates/schedule", json={"at": at.isoformat()})
    assert response.status_code == 200
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.PENDING_APPROVAL.value
    assert datetime.fromisoformat(saved.scheduled_apply_at) == at
    assert saved.scheduled_target == "2.0.1"

    status = scheduling.get("/updates/status").json()
    assert datetime.fromisoformat(status["scheduled_apply_at"]) == at


@pytest.mark.parametrize(
    "at",
    [
        (datetime.now(UTC) - timedelta(minutes=5)).isoformat(),
        (datetime.now(UTC) + timedelta(days=8)).isoformat(),
        (datetime.now() + timedelta(hours=2)).replace(tzinfo=None).isoformat(),
    ],
    ids=["past", "beyond-a-week", "no-timezone"],
)
def test_schedule_refuses_a_bad_time(
    scheduling: TestClient, tmp_path: Path, at: str
) -> None:
    response = scheduling.post("/updates/schedule", json={"at": at})
    assert response.status_code == 400
    assert not state.load(tmp_path).scheduled_apply_at


def test_cancel_returns_to_a_click(scheduling: TestClient, tmp_path: Path) -> None:
    at = datetime.now(UTC) + timedelta(hours=1)
    scheduling.post("/updates/schedule", json={"at": at.isoformat()})
    response = scheduling.post("/updates/schedule/cancel")
    assert response.status_code == 200
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.PENDING_APPROVAL.value
    assert not saved.scheduled_apply_at and not saved.scheduled_target


def test_cancel_without_a_schedule_is_refused(scheduling: TestClient) -> None:
    response = scheduling.post("/updates/schedule/cancel")
    assert response.status_code == 400
    assert "No update is scheduled" in _detail_message(response)


@pytest.mark.skipif(os.name == "nt", reason="requires POSIX directory locking")
def test_cancel_waits_for_apply_phase_transition(
    scheduling: TestClient, tmp_path: Path, monkeypatch
) -> None:
    attempted = Event()
    guard = updates_module.applier.guard_schedule_transition

    def observe_guard(staging):
        attempted.set()
        return guard(staging)

    monkeypatch.setattr(
        updates_module.applier, "guard_schedule_transition", observe_guard
    )
    state.save(tmp_path, UpdateState(phase=UpdatePhase.SCHEDULED.value))
    with ThreadPoolExecutor(max_workers=1) as executor:
        with guard(tmp_path):
            request = executor.submit(scheduling.post, "/updates/schedule/cancel")
            assert attempted.wait(timeout=5)
            state.set_phase(tmp_path, UpdatePhase.APPLYING_SWAP)
        response = request.result(timeout=5)

    assert response.status_code == 400
    assert "already being installed" in _detail_message(response)
    assert state.load(tmp_path).phase_enum is UpdatePhase.APPLYING_SWAP


def test_install_now_drops_an_earlier_schedule(
    scheduling: TestClient, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(updates_module.applier, "spawn", lambda *_a, **_k: "corr")
    scheduling.post(
        "/updates/schedule",
        json={"at": (datetime.now(UTC) + timedelta(hours=3)).isoformat()},
    )
    assert scheduling.post("/updates/apply").status_code == 200
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.SCHEDULED.value
    assert not saved.scheduled_apply_at


def test_status_reports_the_announced_reboot(
    scheduling: TestClient, tmp_path: Path, monkeypatch
) -> None:
    from api.updates import post_update_reboot as pur

    flag = tmp_path / "reboot-request"
    flag.write_text("reason=packages\n", encoding="ascii")
    monkeypatch.setattr(pur, "_flag_path", lambda: str(flag))
    monkeypatch.setattr(
        pur, "_pending", {"stamp": "x", "reboot_at": "2026-10-13T12:00:00+00:00"}
    )
    status = scheduling.get("/updates/status").json()
    assert status["reboot_pending"] is True
    assert status["reboot_at"] == "2026-10-13T12:00:00+00:00"
    assert status["reboot_reason"] == "packages"

    flag.unlink()
    assert scheduling.get("/updates/status").json()["reboot_pending"] is False


@pytest.fixture
def window_job(tmp_path: Path, monkeypatch):
    from api.scheduling import scheduler

    cfg = SimpleNamespace(
        updates=SimpleNamespace(
            ENABLED=True,
            STAGING_DIR=str(tmp_path),
            WINDOW_START="03:10",
            WINDOW_END="03:50",
        )
    )
    spawned: list[str] = []
    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    monkeypatch.setattr("api.updates.applier.preflight", lambda _s: "2.0.1")
    monkeypatch.setattr(
        "api.updates.applier.spawn",
        lambda _s, track: spawned.append(track) or "corr",
    )
    monkeypatch.setattr("api.updates.planner.in_maintenance_window", lambda *_a: False)
    return SimpleNamespace(run=scheduler.maybe_apply_scheduled_update, spawned=spawned)


def _pending(tmp_path: Path, at: datetime, target: str = "2.0.1") -> None:
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.PENDING_APPROVAL.value,
            available_version="2.0.1",
            target_version="2.0.1",
            scheduled_apply_at=at.isoformat(),
            scheduled_target=target,
        ),
    )


@pytest.mark.asyncio
async def test_window_job_installs_at_the_chosen_time(
    window_job, tmp_path: Path
) -> None:
    _pending(tmp_path, datetime.now(UTC) - timedelta(seconds=5))
    await window_job.run()
    assert window_job.spawned == ["app"]
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.SCHEDULED.value
    assert not saved.scheduled_apply_at


@pytest.mark.asyncio
async def test_window_job_waits_until_it_is_due(window_job, tmp_path: Path) -> None:
    _pending(tmp_path, datetime.now(UTC) + timedelta(hours=1))
    await window_job.run()
    assert window_job.spawned == []
    assert state.load(tmp_path).phase == UpdatePhase.PENDING_APPROVAL.value


@pytest.mark.asyncio
async def test_window_job_never_installs_a_release_nobody_chose(
    window_job, tmp_path: Path
) -> None:
    _pending(tmp_path, datetime.now(UTC) - timedelta(seconds=5), target="2.0.0")
    await window_job.run()
    assert window_job.spawned == []
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.PENDING_APPROVAL.value
    assert not saved.scheduled_apply_at


def test_dialog_and_schedule_controls_are_in_the_settings_page() -> None:
    html = (
        Path(__file__).resolve().parents[3]
        / "router/api"
        / "templates"
        / "admin_settings.html"
    ).read_text("utf-8")
    for element_id in (
        "updates-reboot-dialog",
        "updates-reboot-at",
        "updates-reboot-confirm",
        "updates-reboot-cancel",
        "updates-schedule-cancel-btn",
        "updates-schedule-info",
        "updates-reboot-countdown",
    ):
        assert f'id="{element_id}"' in html, element_id
