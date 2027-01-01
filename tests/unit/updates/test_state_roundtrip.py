from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from api.updates.models import UpdatePhase
from api.updates.state import UpdateState, load, save

LIB = Path("scripts/lib/update-state.sh").resolve()

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="POSIX sh unavailable on this host"
)


def _run(script: str, cwd: Path) -> subprocess.CompletedProcess:
    body = f". '{LIB.as_posix()}'\n{script}\n"
    return subprocess.run(
        ["sh", "-c", body],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_shell_init_produces_a_document_python_can_load(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    result = _run(f'ust_init "{target.as_posix()}"', tmp_path)
    assert result.returncode == 0, result.stderr

    json.loads(target.read_text(encoding="utf-8"))

    state = load(tmp_path)
    assert state.phase_enum is UpdatePhase.IDLE
    assert state.reboot_required is False
    assert state.no_rollback == []


def test_shell_phase_transition_is_visible_to_python(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    script = (
        f'ust_init "{target.as_posix()}" && '
        f'ust_set_phase "{target.as_posix()}" applying_swap && '
        f'ust_set "{target.as_posix()}" target_version 2.0.1'
    )
    assert _run(script, tmp_path).returncode == 0

    json.loads(target.read_text(encoding="utf-8"))
    state = load(tmp_path)

    assert state.phase_enum is UpdatePhase.APPLYING_SWAP
    assert state.phase_enum.is_in_flight is True
    assert state.target_version == "2.0.1"
    assert state.updated_at, "ust_set_phase must refresh updated_at"


def test_shell_boolean_is_a_real_bool_not_a_truthy_string(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    script = (
        f'ust_init "{target.as_posix()}" && '
        f'ust_set_bool "{target.as_posix()}" reboot_required true'
    )
    assert _run(script, tmp_path).returncode == 0

    raw = json.loads(target.read_text(encoding="utf-8"))
    assert raw["reboot_required"] is True, "must be a JSON bool, not a string"
    assert load(tmp_path).reboot_required is True

    script = f'ust_set_bool "{target.as_posix()}" reboot_required false'
    assert _run(script, tmp_path).returncode == 0
    raw = json.loads(target.read_text(encoding="utf-8"))
    assert raw["reboot_required"] is False
    assert load(tmp_path).reboot_required is False


def test_python_written_document_is_readable_by_the_shell(tmp_path: Path) -> None:
    save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.SCHEDULED.value,
            target_version="2.0.3",
            available_kind="security",
        ),
    )
    target = tmp_path / "state.json"

    phase = _run(f'ust_get "{target.as_posix()}" phase', tmp_path)
    version = _run(f'ust_get "{target.as_posix()}" target_version', tmp_path)

    assert phase.stdout.strip() == "scheduled"
    assert version.stdout.strip() == "2.0.3"


def test_shell_refuses_an_unknown_key_instead_of_inventing_one(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    _run(f'ust_init "{target.as_posix()}"', tmp_path)

    result = _run(f'ust_set "{target.as_posix()}" phse applying_swap', tmp_path)

    assert result.returncode == 2
    assert "phse" not in target.read_text(encoding="utf-8")


def test_values_with_quotes_do_not_corrupt_the_document(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    _run(f'ust_init "{target.as_posix()}"', tmp_path)

    nasty = 'bundle "x" failed: C:\\path\\to\\thing'
    result = _run(
        f"ust_set \"{target.as_posix()}\" last_error '{nasty}'",
        tmp_path,
    )
    assert result.returncode == 0

    raw = json.loads(target.read_text(encoding="utf-8"))
    assert raw["last_error"] == nasty
    assert load(tmp_path).last_error == nasty


def test_string_false_from_an_older_document_is_not_truthy(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    target.write_text(
        json.dumps({"phase": "idle", "reboot_required": "false"}), encoding="utf-8"
    )
    assert load(tmp_path).reboot_required is False

    target.write_text(
        json.dumps({"phase": "idle", "reboot_required": "true"}), encoding="utf-8"
    )
    assert load(tmp_path).reboot_required is True


def test_python_null_reads_as_absent_in_the_shell(tmp_path: Path) -> None:
    save(tmp_path, UpdateState())
    target = tmp_path / "state.json"

    raw = json.loads(target.read_text(encoding="utf-8"))
    assert raw["applied_tree_id"] is None
    assert raw["target_version"] is None

    for key in ("applied_tree_id", "target_version", "previous_version"):
        result = _run(f'ust_get "{target.as_posix()}" {key}', tmp_path)
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "", (
            f"{key} read back as {result.stdout.strip()!r}; "
            f"JSON null must read as absent"
        )


def test_the_freeze_watermarks_keep_the_flat_shell_contract(tmp_path: Path) -> None:
    save(
        tmp_path,
        UpdateState(
            highest_version_seen="2.0.3",
            manifest_generated_seen="2026-09-03T06:00:00+00:00",
            cve_report_generated_seen="2026-09-03T06:00:00+00:00",
        ),
    )
    target = tmp_path / "state.json"

    raw = json.loads(target.read_text(encoding="utf-8"))
    for key in (
        "highest_version_seen",
        "manifest_generated_seen",
        "cve_report_generated_seen",
    ):
        assert isinstance(raw[key], str), f"{key} must stay a scalar"

    lines = target.read_text(encoding="utf-8").splitlines()
    keys = [
        line.split('"')[1] for line in lines if line.startswith('  "') and ":" in line
    ]
    assert keys == sorted(keys), "the shell reader anchors on sorted, indented keys"

    result = _run(f'ust_get "{target.as_posix()}" highest_version_seen', tmp_path)
    assert result.stdout.strip() == "2.0.3"


def test_the_shell_can_rewrite_a_watermark_python_wrote(tmp_path: Path) -> None:
    save(tmp_path, UpdateState(highest_version_seen="2.0.3"))
    target = tmp_path / "state.json"

    result = _run(f'ust_set "{target.as_posix()}" highest_version_seen 2.0.4', tmp_path)

    assert result.returncode == 0, result.stderr
    json.loads(target.read_text(encoding="utf-8"))
    assert load(tmp_path).highest_version_seen == "2.0.4"


def test_correlation_id_stays_in_the_document_for_the_shell(tmp_path: Path) -> None:
    save(tmp_path, UpdateState())
    target = tmp_path / "state.json"

    result = _run(f'ust_set "{target.as_posix()}" correlation_id abc123', tmp_path)

    assert result.returncode == 0, result.stderr
    assert load(tmp_path).correlation_id == "abc123"


def test_a_real_value_still_survives_the_round_trip(tmp_path: Path) -> None:
    state = UpdateState()
    state.applied_tree_id = "20260830T031000Z-2.0.1"
    save(tmp_path, state)
    target = tmp_path / "state.json"

    result = _run(f'ust_get "{target.as_posix()}" applied_tree_id', tmp_path)
    assert result.stdout.strip() == "20260830T031000Z-2.0.1"
