from __future__ import annotations

import json
from pathlib import Path

import pytest

from api.core import admin_state
from api.infrastructure.system import lbu_debounce

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean_debounce_state():
    lbu_debounce._dirty = False
    lbu_debounce._first_pending_monotonic = None
    yield
    lbu_debounce._dirty = False
    lbu_debounce._first_pending_monotonic = None


def test_is_stage2_in_progress_reads_marker_from_system_conf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / ".stage2-in-progress"
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: (
            str(marker) if key == "STAGE2_IN_PROGRESS_MARKER_PATH" else default
        ),
    )
    assert admin_state.is_stage2_in_progress() is False
    marker.write_text("")
    assert admin_state.is_stage2_in_progress() is True


def test_request_is_deferred_while_stage2_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admin_state, "is_stage2_in_progress", lambda: True)
    assert lbu_debounce.request_startup_lbu_commit("test") is False
    assert lbu_debounce._dirty is False, "nothing may be scheduled during Stage 2"


def test_request_marks_dirty_outside_stage2(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(admin_state, "is_stage2_in_progress", lambda: False)
    assert lbu_debounce.request_startup_lbu_commit("test") is True
    assert lbu_debounce._dirty is True


@pytest.mark.parametrize(
    ("phase", "held"),
    [("applying_swap", True), ("rolling_back", True), ("rolled_back", False)],
)
def test_update_defers_ordinary_commits_until_tree_is_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, held: bool
) -> None:
    (tmp_path / "state.json").write_text(json.dumps({"phase": phase}), encoding="utf-8")
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda key, default=None: (
            str(tmp_path) if key == "UPDATE_STAGING_DIR" else default
        ),
    )
    assert lbu_debounce.update_commit_due() is held


def test_no_private_lbu_commit_paths_remain() -> None:
    for rel in ("router/api/main.py", "router/api/network/wireless/setup_ap.py"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert '"/sbin/lbu"' not in text, rel
        assert "lbu_path" not in text, rel
        assert "request_startup_lbu_commit" in text, rel


def test_main_persists_only_freshly_generated_certs() -> None:
    text = (REPO_ROOT / "router/api" / "main.py").read_text(encoding="utf-8")
    assert "certs_preexisting" in text
    assert (
        'if not certs_preexisting or household_state == "issued":\n'
        "                await _persist_certs_to_lbu()"
    ) in text


def test_system_conf_declares_the_marker_knob() -> None:
    conf = (REPO_ROOT / "config" / "system.conf").read_text(encoding="utf-8")
    assert (
        'export STAGE2_IN_PROGRESS_MARKER_PATH="/etc/gadnet/.stage2-in-progress"'
        in conf
    )
    stage2 = (
        REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage2.sh"
    ).read_text(encoding="utf-8")
    assert (
        "${STAGE2_IN_PROGRESS_MARKER_PATH:-/etc/gadnet/.stage2-in-progress}" in stage2
    )
