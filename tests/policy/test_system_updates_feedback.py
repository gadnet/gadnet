from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from api.updates import state
from api.updates.state import UpdateState


def _run_node_harness(rel: str) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    harness = Path(rel)
    if not harness.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        [node, str(harness)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"{rel} failed:\n{result.stdout}\n{result.stderr}"
    assert "0 failed" in result.stdout


def test_updates_panel_states_server_reachability_via_node() -> None:
    _run_node_harness("tests/js/updates_panel_status_harness.js")


def test_last_success_at_survives_a_later_failure(tmp_path: Path) -> None:
    state.save(
        tmp_path,
        UpdateState(
            last_check_at="2026-08-28T03:00:00+00:00",
            last_check_error="",
            last_success_at="2026-08-28T03:00:00+00:00",
        ),
    )
    stored = state.load(tmp_path)

    state.save(
        tmp_path,
        UpdateState(
            last_check_at="2026-09-02T03:00:00+00:00",
            last_check_error="connect timeout",
            last_success_at=stored.last_success_at,
        ),
    )
    after = state.load(tmp_path)

    assert after.last_check_error == "connect timeout"
    assert after.last_check_at == "2026-09-02T03:00:00+00:00"
    assert after.last_success_at == "2026-08-28T03:00:00+00:00"


def test_state_written_before_the_field_existed_still_loads(tmp_path: Path) -> None:
    state.state_path(tmp_path).write_text(
        '{"phase": "idle", "last_check_at": "2026-08-01T00:00:00+00:00"}',
        encoding="utf-8",
    )

    loaded = state.load(tmp_path)

    assert loaded.last_check_at == "2026-08-01T00:00:00+00:00"
    assert loaded.last_success_at is None
