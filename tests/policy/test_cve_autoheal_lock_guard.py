from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from test_sbom_cve_report_in_build import BASH

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "image" / "build-lib" / "cve-autoheal.sh"

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")

OK = 'echo "OK: up to date"\nexit 0\n'
STALE = 'echo "STALE: requirements.lock does not match" >&2\nexit 1\n'
NO_UV = 'echo "ERROR: uv not found. Install it with: pip install uv" >&2\nexit 1\n'


def _root(tmp_path: Path, *, wrote_pins: object, lock_check: str) -> Path:
    root = tmp_path / "project"
    (root / "artifacts").mkdir(parents=True)
    (root / "scripts").mkdir()

    state = root / "artifacts" / "cve-autoheal-state.json"
    if wrote_pins is None:
        state.write_text("not json at all", encoding="utf-8")
    else:
        state.write_text(
            json.dumps(
                {"wrote_pins": wrote_pins, "applied": [{"project": "starlette"}]}
            ),
            encoding="utf-8",
        )

    stub = root / "scripts" / "lock_regen.sh"
    stub.write_text("#!/bin/sh\n" + lock_check, encoding="utf-8", newline="\n")
    stub.chmod(0o755)
    return root


def _guard(root: Path) -> subprocess.CompletedProcess[str]:
    script = (
        f'source "{WRAPPER.as_posix()}"\n'
        f'_ah_assert_lock_follows_requirements "{root.as_posix()}"\n'
    )
    return subprocess.run(
        [str(BASH), "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_report_only_run_does_not_consult_the_lock(tmp_path: Path) -> None:
    root = _root(tmp_path, wrote_pins=False, lock_check=STALE)
    assert _guard(root).returncode == 0


def test_an_applied_pin_with_a_stale_lock_fails(tmp_path: Path) -> None:
    root = _root(tmp_path, wrote_pins=True, lock_check=STALE)
    result = _guard(root)
    assert result.returncode == 1
    assert "lock_regen.sh" in result.stderr


def test_an_applied_pin_with_a_current_lock_passes(tmp_path: Path) -> None:
    root = _root(tmp_path, wrote_pins=True, lock_check=OK)
    assert _guard(root).returncode == 0


def test_a_missing_uv_still_fails_once_a_pin_was_rewritten(tmp_path: Path) -> None:
    root = _root(tmp_path, wrote_pins=True, lock_check=NO_UV)
    result = _guard(root)
    assert result.returncode == 1
    assert "uv is absent" in result.stderr


def test_an_unreadable_state_file_never_fails_the_build(tmp_path: Path) -> None:
    root = _root(tmp_path, wrote_pins=None, lock_check=STALE)
    assert _guard(root).returncode == 0


def test_no_state_file_at_all_is_bootstrap(tmp_path: Path) -> None:
    root = _root(tmp_path, wrote_pins=True, lock_check=STALE)
    (root / "artifacts" / "cve-autoheal-state.json").unlink()
    assert _guard(root).returncode == 0
