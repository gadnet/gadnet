import subprocess
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from api.admin.voice import panel_guide, update_rollback_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.updates import applier, state

_ACTION = "get_update_rollback_status"


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy mogę cofnąć ostatnią aktualizację?",
        "Do jakiej wersji mogę cofnąć aktualizację?",
        "Can I roll back the GADNET update?",
        "Which version can I roll back to?",
    ],
)
def test_rollback_availability_questions(prompt):
    assert quick_plan_request(prompt, "admin").operation == _ACTION


@pytest.mark.parametrize(
    ("prompt", "language", "button"),
    [
        ("Cofnij aktualizację GADNET", "pl", "Przywróć poprzednie wydanie"),
        ("Roll back the update", "en", "Restore previous release"),
    ],
)
def test_rollback_instructions_route_to_the_manual_panel(prompt, language, button):
    assert quick_plan_request(prompt, "admin") is None
    reply = panel_guide.answer(prompt, language)
    assert button in reply["message"]
    assert (
        reply["details"]["navigation"]["path"] == "/admin/settings#updates-rollback-btn"
    )
    assert not reply.get("requires_confirmation")


@pytest.fixture
def stage(tmp_path, monkeypatch):
    monkeypatch.setattr(
        update_rollback_status,
        "get_config",
        lambda: SimpleNamespace(updates=SimpleNamespace(STAGING_DIR=tmp_path)),
    )
    monkeypatch.setattr(applier, "guard_idle_applier", nullcontext)
    return tmp_path


@pytest.mark.parametrize(
    ("phase", "expected"),
    [
        ("probing", "in_flight"),
        ("scheduled", "scheduled"),
        ("failed_unrecoverable", "recovery_required"),
        ("corrupt", "unavailable"),
    ],
)
async def test_rollbacks_blocked_by_phase_skip_the_root_probe(
    monkeypatch, stage, phase, expected
):
    assert state.save(stage, state.UpdateState(phase=phase))
    probe = Mock(side_effect=AssertionError("unexpected rollback probe"))
    monkeypatch.setattr(applier, "rollback_status", probe)
    reply = await read_status(_ACTION, "pl")
    assert reply.details == {"rollback_status": expected, "rollback_version": None}
    assert reply.success is (expected != "unavailable")
    probe.assert_not_called()


@pytest.mark.parametrize(
    ("payload", "expected", "version"),
    [
        ('{"available":true,"version":"2.1.0"}', "available", "2.1.0"),
        ('{"available":false,"version":null}', "no_copy", None),
        ('{"available":true,"version":"private/path"}', "unavailable", None),
        ('{"error":"private script failure"}', "unavailable", None),
    ],
)
async def test_rollback_observation_validates_the_root_response(
    monkeypatch, stage, payload, expected, version
):
    assert state.save(stage, state.UpdateState())
    script = stage / "fake-applier"
    script.touch()
    monkeypatch.setattr(applier, "APPLIER_PATH", str(script))
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=payload))
    monkeypatch.setattr(applier.subprocess, "run", run)
    reply = await read_status(_ACTION, "en")
    assert reply.details == {"rollback_status": expected, "rollback_version": version}
    assert reply.success is (expected != "unavailable")
    assert "private" not in reply.model_dump_json()
    assert run.call_args.args[0] == [applier.DOAS_PATH, str(script), "rollback-status"]


async def test_snapshot_is_ignored_when_the_tree_changes_during_the_probe(
    monkeypatch, stage
):
    assert state.save(stage, state.UpdateState(applied_tree_id="first"))

    def probe(*, require_valid):
        assert require_valid
        assert state.save(stage, state.UpdateState(applied_tree_id="second"))
        return {"available": True, "version": "2.1.0"}

    monkeypatch.setattr(applier, "rollback_status", probe)
    reply = await read_status(_ACTION, "en")
    assert not reply.success
    assert reply.details == {"rollback_status": "unavailable", "rollback_version": None}
