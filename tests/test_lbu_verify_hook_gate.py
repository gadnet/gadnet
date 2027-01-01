from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_HOOK = (
    Path(__file__).resolve().parents[1]
    / "router"
    / "system"
    / "lbu-hooks"
    / "99-verify-critical-files.sh"
)

_SKIP_MESSAGE = "Stage 1 not completed yet"

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="POSIX sh required to run the hook"
)


def _run(etc_dir: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(_HOOK)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "GADNET_ETC_DIR": str(etc_dir)},
    )


def test_hook_exists_and_is_a_shell_script() -> None:
    assert _HOOK.is_file()
    assert _HOOK.read_text(encoding="utf-8").startswith("#!/bin/sh")


def test_skips_while_stage1_is_still_running(tmp_path: Path) -> None:
    result = _run(tmp_path)

    assert _SKIP_MESSAGE in result.stderr
    assert result.returncode == 0


def test_records_the_skip_so_last_lbu_verify_cannot_read_as_fresh(
    tmp_path: Path,
) -> None:
    _run(tmp_path)

    marker = tmp_path / ".last-lbu-verify"
    assert marker.is_file()
    assert marker.read_text(encoding="utf-8").strip().endswith("skipped")


def test_stage1_completed_marker_arms_the_hook(tmp_path: Path) -> None:
    (tmp_path / ".stage1-completed").write_text("2026-08-29T12:08:00+00:00\n")

    result = _run(tmp_path)

    assert _SKIP_MESSAGE not in result.stderr
    assert "Verifying critical files before LBU commit" in result.stderr


def test_first_boot_completed_marker_also_arms_the_hook(tmp_path: Path) -> None:
    (tmp_path / ".first-boot-completed").write_text("2026-08-29T17:29:40+02:00\n")

    result = _run(tmp_path)

    assert _SKIP_MESSAGE not in result.stderr
    assert "Verifying critical files before LBU commit" in result.stderr


def test_gate_checks_both_markers() -> None:
    source = _HOOK.read_text(encoding="utf-8")
    gate = source.split(_SKIP_MESSAGE)[0]
    assert ".stage1-completed" in gate
    assert ".first-boot-completed" in gate


def test_post_stage2_does_not_demand_the_stage1_marker(tmp_path: Path) -> None:
    (tmp_path / ".first-boot-completed").write_text("2026-08-29T17:29:40+02:00\n")

    result = _run(tmp_path)

    assert "Verifying critical files before LBU commit" in result.stderr
    assert ".stage1-completed" not in result.stderr


def test_between_stages_still_requires_the_stage1_marker(tmp_path: Path) -> None:
    (tmp_path / ".stage1-completed").write_text("2026-08-29T12:08:00+00:00\n")

    result = _run(tmp_path)

    assert "Verifying critical files before LBU commit" in result.stderr
    assert "Critical file missing: " + str(tmp_path / ".stage1-completed") not in (
        result.stderr
    )


def test_stage1_marker_is_conditional_not_static() -> None:
    source = _HOOK.read_text(encoding="utf-8")
    static_list = source.split("CRITICAL_FILES=", 1)[1].split('"', 2)[1]
    assert ".stage1-completed" not in static_list

    conditional = source.split("CRITICAL_FILES=", 1)[1]
    assert ".first-boot-completed" in conditional
    assert ".stage1-completed" in conditional
