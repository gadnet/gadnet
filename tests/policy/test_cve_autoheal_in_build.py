from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from test_sbom_cve_report_in_build import (  # noqa: F401
    BASH,
    SBOM_GENERATOR,
    _path_without_grype,
    _write_exec,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
WRAPPER = REPO_ROOT / "image" / "build-lib" / "cve-autoheal.sh"

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")

VERSION = "9.9.9-test"
TARGET = "tzdata"
TARGET_PURL = "pkg:pypi/tzdata@2026.2"
FIXED_IN = "9999.1"


def _project(
    tmp_path: Path, *, severity: str = "high", fixed_in: str | None = FIXED_IN
) -> Path:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    (root / "artifacts").mkdir()
    for name in (
        "cve_autoheal.py",
        "sbom_vex_report.py",
        "sbom_freshness.py",
        "apk_version.py",
    ):
        shutil.copy2(REPO_ROOT / "scripts" / name, root / "scripts" / name)
    shutil.copy2(REPO_ROOT / "requirements.txt", root / "requirements.txt")
    (root / "docs" / "security").mkdir(parents=True)
    shutil.copy2(
        REPO_ROOT / "docs" / "security" / "vendor-exceptions.md",
        root / "docs" / "security" / "vendor-exceptions.md",
    )
    (root / "config").mkdir()
    shutil.copy2(
        REPO_ROOT / "config" / "pyproject.toml", root / "config" / "pyproject.toml"
    )

    (root / "artifacts" / f"cve-{VERSION}.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "generated": "2026-09-16T00:00:00Z",
                "version": VERSION,
                "vulnerabilities": {
                    TARGET_PURL: [
                        {
                            "cve": "GHSA-test-0001",
                            "severity": severity,
                            "fixed_in": fixed_in,
                            "status": "affected",
                            "urls": [],
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    return root


def _pypi_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "pypi"
    directory.mkdir()
    (directory / f"{TARGET}.json").write_text(
        json.dumps({"info": {"version": FIXED_IN}, "releases": {FIXED_IN: []}}),
        encoding="utf-8",
    )
    return directory


def _run(
    root: Path,
    tmp_path: Path,
    *,
    function: str = "run_cve_autoheal",
    **env_overrides: str,
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _write_exec(
        bin_dir / "python3",
        f'#!/bin/bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
    )

    env = {k: v for k, v in os.environ.items() if not k.startswith("CVE_AUTOHEAL")}
    env.pop("GADNET_RELEASE_BUILD", None)
    env["PATH"] = bin_dir.as_posix() + os.pathsep + env.get("PATH", "")
    env["PROJECT_ROOT"] = root.as_posix()
    env["CVE_AUTOHEAL_VERIFY_RESOLVE"] = "0"
    env["CVE_AUTOHEAL_ARGS"] = (
        f"--pypi-json-dir {_pypi_dir(tmp_path).as_posix()} --no-require-clean"
    )
    env.update(env_overrides)

    script = f"source '{WRAPPER.as_posix()}'; {function}"
    assert BASH is not None
    return subprocess.run(  # noqa: S603
        [BASH, "-c", script], env=env, capture_output=True, text=True, check=False
    )


def _pin_of(root: Path, name: str) -> str:
    for line in (root / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if line.startswith(f"{name}=="):
            return line.split("==", 1)[1].split()[0]
    raise AssertionError(f"{name} is not pinned in the copied requirements.txt")


def test_a_dev_build_rewrites_the_pin_and_reports(tmp_path: Path) -> None:
    root = _project(tmp_path)
    assert _pin_of(root, TARGET) == "2026.2"

    proc = _run(root, tmp_path)

    assert proc.returncode == 0, proc.stderr
    assert _pin_of(root, TARGET) == FIXED_IN
    latest = root / "audit-reports" / "supply-chain" / "cve-autoheal.md"
    reports = [latest] if latest.is_file() else []
    assert reports, proc.stderr
    assert (root / "artifacts" / "cve-autoheal-state.json").is_file()
    state = json.loads((root / "artifacts" / "cve-autoheal-state.json").read_text())
    assert state["applied"][0]["to"] == FIXED_IN
    assert state["attempts"][f"python/{TARGET}"]["last_to"] == FIXED_IN


def test_a_release_build_writes_no_pin(tmp_path: Path) -> None:
    root = _project(tmp_path)
    proc = _run(root, tmp_path, GADNET_RELEASE_BUILD="1")

    assert proc.returncode == 10, proc.stderr
    assert _pin_of(root, TARGET) == "2026.2", "a release build must not rewrite pins"
    report = root / "audit-reports" / "supply-chain" / "cve-autoheal.md"
    assert "report-only" in report.read_text(encoding="utf-8")


def test_the_release_override_lets_it_through(tmp_path: Path) -> None:
    root = _project(tmp_path)
    proc = _run(
        root,
        tmp_path,
        GADNET_RELEASE_BUILD="1",
        CVE_AUTOHEAL_ALLOW_RELEASE="1",
        CVE_AUTOHEAL_ARGS=(
            f"--pypi-json-dir {(tmp_path / 'pypi').as_posix()} --no-require-clean"
        ),
    )
    assert proc.returncode == 0, proc.stderr
    assert _pin_of(root, TARGET) == FIXED_IN


def test_the_kill_switch_writes_nothing(tmp_path: Path) -> None:
    root = _project(tmp_path)
    proc = _run(root, tmp_path, CVE_AUTOHEAL="0")

    assert proc.returncode == 2, proc.stderr
    assert _pin_of(root, TARGET) == "2026.2"
    assert not (root / "audit-reports").exists()
    assert not (root / "artifacts" / "cve-autoheal-state.json").exists()


def test_a_first_build_with_no_report_is_bootstrap_not_failure(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").unlink()

    proc = _run(root, tmp_path)

    assert proc.returncode == 2, proc.stderr
    assert _pin_of(root, TARGET) == "2026.2"


def test_only_low_severity_findings_are_clean_and_change_nothing(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path, severity="medium")
    proc = _run(root, tmp_path)

    assert proc.returncode == 0, proc.stderr
    assert _pin_of(root, TARGET) == "2026.2"
    assert not (root / "audit-reports" / "cve-autoheal-REFUSED.md").exists()


def test_a_dirty_pin_file_disables_the_surface_without_failing_the_build(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    git = shutil.which("git")
    if git is None:
        pytest.skip("git is not available")
    common = [git, "-C", str(root)]
    subprocess.run(
        [*common, "init", "--quiet"], check=True, capture_output=True
    )  # noqa: S603
    subprocess.run(
        [*common, "add", "requirements.txt"], check=True, capture_output=True
    )  # noqa: S603
    subprocess.run(  # noqa: S603
        [
            *common,
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "user.name=t",
            "commit",
            "--quiet",
            "-m",
            "pins",
        ],
        check=True,
        capture_output=True,
    )
    path = root / "requirements.txt"
    path.write_text(
        path.read_text(encoding="utf-8") + "\n# operator edit\n", encoding="utf-8"
    )

    proc = _run(
        root,
        tmp_path,
        CVE_AUTOHEAL_ARGS=f"--pypi-json-dir {(tmp_path / 'pypi').as_posix()}",
    )

    assert proc.returncode == 10, proc.stderr
    assert _pin_of(root, TARGET) == "2026.2"
    refused = (root / "audit-reports" / "cve-autoheal-REFUSED.md").read_text(
        encoding="utf-8"
    )
    assert "worktree-dirty" in refused


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="pip resolves for the host; the check is only meaningful on the target class",
)
def test_a_bump_pip_cannot_resolve_is_refused_and_leaves_the_pin_alone(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    proc = _run(
        root,
        tmp_path,
        CVE_AUTOHEAL_VERIFY_RESOLVE="1",
        PIP_CONFIG_FILE=os.devnull,
        PIP_NO_INDEX="1",
        PIP_FIND_LINKS="",
    )

    assert proc.returncode == 1, proc.stderr
    assert _pin_of(root, TARGET) == "2026.2", "an unresolvable bump must not be kept"
    assert "pip cannot resolve" in proc.stderr


def test_the_refused_file_is_removed_when_there_is_nothing_to_refuse(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    reports = root / "audit-reports"
    reports.mkdir()
    stale = reports / "cve-autoheal-REFUSED.md"
    stale.write_text("# stale\n", encoding="utf-8")

    proc = _run(root, tmp_path)

    assert proc.returncode == 0, proc.stderr
    assert not stale.exists(), "a clean run must delete the refusal file"


def _waive(root: Path, cve: str, *, filed: str, review_by: str) -> Path:
    path = root / "audit-reports" / "waivers" / "cve-waivers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                cve: {
                    "status": "not_affected",
                    "justification": "test: vulnerable code not in execute path",
                    "components": [TARGET],
                    "filed": filed,
                    "review_by": review_by,
                    "approved_by": "tests",
                }
            }
        ),
        encoding="utf-8",
    )
    return path


TODAY = datetime.now(UTC).date()
FILED = TODAY.isoformat()
REVIEW_BY = (TODAY + timedelta(days=30)).isoformat()


def test_an_unfixable_finding_without_a_waiver_is_refused(tmp_path: Path) -> None:
    root = _project(tmp_path, fixed_in=None)
    proc = _run(root, tmp_path)

    assert proc.returncode == 12, proc.stderr
    assert (root / "audit-reports" / "cve-autoheal-REFUSED.md").exists()


def test_a_waiver_in_the_committed_location_makes_the_run_clean(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path, fixed_in=None)
    _waive(root, "GHSA-test-0001", filed=FILED, review_by=REVIEW_BY)

    proc = _run(root, tmp_path)

    assert proc.returncode == 0, proc.stderr
    assert not (root / "audit-reports" / "cve-autoheal-REFUSED.md").exists()
    assert "1 active waiver(s)" in proc.stderr
    latest = root / "audit-reports" / "supply-chain" / "cve-autoheal.md"
    assert latest.is_file(), "the run report must still be written"
    dated = root / "audit-reports" / "history"
    assert list(
        dated.glob("cve-autoheal-2*.md")
    ), "the dated copy must land in history/"
    body = latest.read_text(encoding="utf-8")
    assert "## Skipped by waiver (1)" in body
    assert REVIEW_BY in body, "the waived row names the date the waiver lapses"


def test_an_expired_waiver_reactivates_the_finding(tmp_path: Path) -> None:
    root = _project(tmp_path, fixed_in=None)
    _waive(root, "GHSA-test-0001", filed="2026-01-01", review_by="2026-01-31")

    proc = _run(root, tmp_path)

    assert proc.returncode == 12, proc.stderr
    assert "expired on 2026-01-31" in proc.stderr
    assert (root / "audit-reports" / "cve-autoheal-REFUSED.md").exists()


def _two_finding_report(root: Path, *, second_fixed_in: str | None) -> None:
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "generated": "2026-09-16T00:00:00Z",
                "version": VERSION,
                "vulnerabilities": {
                    TARGET_PURL: [
                        {
                            "cve": "GHSA-test-0001",
                            "severity": "high",
                            "fixed_in": None,
                            "status": "affected",
                            "urls": [],
                        }
                    ],
                    "pkg:pypi/not-pinned-here@1.0.0": [
                        {
                            "cve": "GHSA-test-0002",
                            "severity": "high",
                            "fixed_in": second_fixed_in,
                            "status": "affected",
                            "urls": [],
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )


def test_one_actionable_refusal_among_unfixable_ones_still_blocks(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path, fixed_in=None)
    _two_finding_report(root, second_fixed_in="2.0.0")

    proc = _run(root, tmp_path)

    assert proc.returncode == 10, proc.stderr
    refused = (root / "audit-reports" / "cve-autoheal-REFUSED.md").read_text(
        encoding="utf-8"
    )
    assert "not-pinned-here" in refused


def test_every_refusal_unfixable_downgrades_to_twelve(tmp_path: Path) -> None:
    root = _project(tmp_path, fixed_in=None)
    _two_finding_report(root, second_fixed_in=None)

    proc = _run(root, tmp_path)

    assert proc.returncode == 12, proc.stderr
    assert (
        root / "audit-reports" / "cve-autoheal-REFUSED.md"
    ).is_file(), "a non-blocking verdict must still hand the operator the triage"


def test_a_waiver_over_the_30_day_cap_is_rejected_loudly(tmp_path: Path) -> None:
    root = _project(tmp_path, fixed_in=None)
    _waive(root, "GHSA-test-0001", filed="2026-01-01", review_by="2026-06-01")

    proc = _run(root, tmp_path)

    assert proc.returncode not in (0, 10), proc.stderr
    assert "cap is 30" in proc.stderr
    assert _pin_of(root, TARGET) == "2026.2"


def test_a_waiver_scoped_to_another_component_does_not_apply(tmp_path: Path) -> None:
    root = _project(tmp_path, fixed_in=None)
    path = _waive(root, "GHSA-test-0001", filed=FILED, review_by=REVIEW_BY)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["GHSA-test-0001"]["components"] = ["some-other-package"]
    path.write_text(json.dumps(data), encoding="utf-8")

    proc = _run(root, tmp_path)

    assert proc.returncode == 12, proc.stderr
    assert "match no finding" in proc.stderr


def _rescan_project(tmp_path: Path) -> Path:
    root = _project(tmp_path)
    art = root / "artifacts"
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"bom-ref": TARGET_PURL, "name": TARGET, "purl": TARGET_PURL}],
    }
    (art / f"sbom-python-{VERSION}.json").write_text(json.dumps(sbom), encoding="utf-8")
    (art / f"sbom-condensed-{VERSION}.json").write_text(
        json.dumps({"components": [{"purl": TARGET_PURL}]}), encoding="utf-8"
    )
    return root


def _run_with_generator(
    root: Path, tmp_path: Path, *, with_grype: bool
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _write_exec(
        bin_dir / "python3",
        f'#!/bin/bash\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
    )
    empty_scan = tmp_path / "grype-empty.json"
    empty_scan.write_text(json.dumps({"matches": []}), encoding="utf-8")
    if with_grype:
        _write_exec(
            bin_dir / "grype",
            "#!/bin/bash\n"
            'if [[ "$1" == "db" ]]; then exit 0; fi\n'
            "printf '%s' '{\"matches\": []}'\n",
        )

    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("CVE_AUTOHEAL")
        and k
        not in {
            "GADNET_RELEASE_BUILD",
            "GADNET_SLHDSA_SIGN_KEY",
            "SBOM_CVE_REPORT_ARGS",
        }
    }
    inherited = env.get("PATH", "")
    if not with_grype:
        inherited = _path_without_grype(inherited)
    env["PATH"] = bin_dir.as_posix() + os.pathsep + inherited
    env["HOME"] = tmp_path.as_posix()
    if not with_grype:
        assert shutil.which("grype", path=env["PATH"]) is None
    env["PROJECT_ROOT"] = root.as_posix()
    env["GADNET_VERSION"] = VERSION
    env["CVE_AUTOHEAL_VERIFY_RESOLVE"] = "0"
    env["CVE_AUTOHEAL_ARGS"] = (
        f"--pypi-json-dir {_pypi_dir(tmp_path).as_posix()} --no-require-clean"
    )
    if with_grype and sys.platform == "win32":
        env["SBOM_CVE_REPORT_ARGS"] = f"--grype-json {empty_scan.as_posix()}"

    script = (
        'log(){ :; }; info(){ echo "$*" >&2; }; warn(){ echo "WARN: $*" >&2; }; '
        f"source '{SBOM_GENERATOR.as_posix()}'; "
        f"source '{WRAPPER.as_posix()}'; "
        f"SBOM_OUTPUT_DIR='{(root / 'artifacts').as_posix()}'; "
        "run_cve_autoheal"
    )
    assert BASH is not None
    return subprocess.run(  # noqa: S603
        [BASH, "-c", script], env=env, capture_output=True, text=True, check=False
    )


def test_the_healer_rescans_the_committed_sboms_before_deciding(
    tmp_path: Path,
) -> None:
    root = _rescan_project(tmp_path)
    proc = _run_with_generator(root, tmp_path, with_grype=True)

    assert proc.returncode == 0, proc.stderr
    assert "rescanned from committed SBOMs" in proc.stderr
    assert _pin_of(root, TARGET) == "2026.2", "the rescan found nothing to heal"
    report = json.loads(
        (root / "artifacts" / f"cve-{VERSION}.json").read_text(encoding="utf-8")
    )
    assert report["vulnerabilities"] == {}, "the seeded report was replaced"


def test_without_grype_the_healer_falls_back_to_the_seeded_report(
    tmp_path: Path,
) -> None:
    root = _rescan_project(tmp_path)
    proc = _run_with_generator(root, tmp_path, with_grype=False)

    assert proc.returncode == 0, proc.stderr
    assert "healing from the seeded" in proc.stderr
    assert _pin_of(root, TARGET) == FIXED_IN, "the stale report still drives a heal"
