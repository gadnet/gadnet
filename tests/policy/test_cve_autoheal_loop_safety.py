from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cve_autoheal  # noqa: E402

TARGET = "tzdata"
TARGET_PURL = "pkg:pypi/tzdata@2026.2"
FIXED_IN = "9999.1"
VERSION = "9.9.9-test"


@pytest.fixture(autouse=True)
def _no_host_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CVE_AUTOHEAL_VERIFY_RESOLVE", "0")


def _report(fixed_in: str) -> dict[str, object]:
    return {
        "schema": 1,
        "generated": "2026-09-16T00:00:00Z",
        "version": VERSION,
        "vulnerabilities": {
            TARGET_PURL: [
                {
                    "cve": "GHSA-test-0001",
                    "severity": "critical",
                    "fixed_in": fixed_in,
                    "status": "affected",
                    "urls": [],
                }
            ]
        },
    }


def _project(tmp_path: Path, fixed_in: str = FIXED_IN) -> Path:
    root = tmp_path / "project"
    (root / "artifacts").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "requirements.txt", root / "requirements.txt")
    (root / "docs" / "security").mkdir(parents=True)
    shutil.copy2(
        REPO_ROOT / "docs" / "security" / "vendor-exceptions.md",
        root / "docs" / "security" / "vendor-exceptions.md",
    )
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(
        json.dumps(_report(fixed_in)), encoding="utf-8"
    )
    return root


def _pypi(tmp_path: Path, *versions: str) -> Path:
    directory = tmp_path / "pypi"
    directory.mkdir(exist_ok=True)
    latest = versions[-1]
    (directory / f"{TARGET}.json").write_text(
        json.dumps(
            {"info": {"version": latest}, "releases": {v: [] for v in versions}}
        ),
        encoding="utf-8",
    )
    return directory


def _run(root: Path, pypi: Path) -> int:
    return cve_autoheal.main(
        [
            "--project-root",
            str(root),
            "--apply",
            "--no-require-clean",
            "--pypi-json-dir",
            str(pypi),
        ]
    )


def _pin(root: Path) -> str:
    for line in (root / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{TARGET}=="):
            return line.split("==", 1)[1].split()[0]
    raise AssertionError("the pin disappeared")


def _state(root: Path) -> dict:
    return json.loads(
        (root / "artifacts" / "cve-autoheal-state.json").read_text(encoding="utf-8")
    )


def test_the_second_identical_run_heals_nothing(tmp_path: Path) -> None:
    root = _project(tmp_path)
    pypi = _pypi(tmp_path, FIXED_IN)

    assert _run(root, pypi) == cve_autoheal.EXIT_APPLIED
    assert _pin(root) == FIXED_IN
    assert _state(root)["attempts"][f"python/{TARGET}"]["count"] == 1

    second = _run(root, pypi)

    assert second == cve_autoheal.EXIT_NOTHING, "a repeat bump must not be applied"
    assert _pin(root) == FIXED_IN, "the pin must not move again"
    state = _state(root)
    assert state["attempts"][f"python/{TARGET}"]["count"] == 1, "attempts must not grow"
    reasons = {row["reason"] for row in state["refused"]}
    assert "already-attempted" in reasons, state["refused"]


def test_a_fail_closed_build_aborts_on_the_second_run(tmp_path: Path) -> None:
    root = _project(tmp_path)
    pypi = _pypi(tmp_path, FIXED_IN)
    _run(root, pypi)
    assert _run(root, pypi) == cve_autoheal.EXIT_NOTHING


def test_a_newer_fix_still_moves_forward(tmp_path: Path) -> None:
    root = _project(tmp_path)
    assert _run(root, _pypi(tmp_path, FIXED_IN)) == cve_autoheal.EXIT_APPLIED

    (root / "artifacts" / f"cve-{VERSION}.json").write_text(
        json.dumps(_report("9999.2")), encoding="utf-8"
    )
    assert _run(root, _pypi(tmp_path, FIXED_IN, "9999.2")) == cve_autoheal.EXIT_APPLIED
    assert _pin(root) == "9999.2"
    assert _state(root)["attempts"][f"python/{TARGET}"]["count"] == 2


def test_the_refusal_names_when_it_was_attempted(tmp_path: Path) -> None:
    root = _project(tmp_path)
    pypi = _pypi(tmp_path, FIXED_IN)
    _run(root, pypi)
    _run(root, pypi)
    refused = (root / "audit-reports" / "cve-autoheal-REFUSED.md").read_text(
        encoding="utf-8"
    )
    assert "already-attempted" in refused
    assert FIXED_IN in refused
    assert "the fix is not in that release" in refused
