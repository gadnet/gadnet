from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SBOM_GENERATOR = REPO_ROOT / "image" / "build-lib" / "sbom-generator.sh"

VERSION = "9.9.9-test"
FASTAPI = "pkg:pypi/fastapi@0.137.1"


def _bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        found = shutil.which("bash")
        if found and "system32" not in found.lower():
            return found
        return None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8", newline="\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


GRYPE_MATCH = {
    "matches": [
        {
            "artifact": {"name": "fastapi", "purl": FASTAPI},
            "vulnerability": {
                "id": "CVE-2026-0001",
                "severity": "High",
                "fix": {"versions": ["0.138.0"]},
                "urls": [],
            },
        }
    ]
}


def _fake_bin(tmp_path: Path, *, with_grype: bool) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    py = Path(sys.executable).as_posix()
    _write_exec(bin_dir / "python3", f'#!/bin/bash\nexec "{py}" "$@"\n')
    if with_grype:
        _write_exec(
            bin_dir / "grype",
            "#!/bin/bash\n"
            'if [[ "$1" == "db" ]]; then exit 0; fi\n'
            f"printf '%s' '{json.dumps(GRYPE_MATCH)}'\n",
        )
    return bin_dir


def _scanner_args(tmp_path: Path) -> str:
    if sys.platform != "win32":
        return ""
    captured = tmp_path / "grype-python.json"
    captured.write_text(json.dumps(GRYPE_MATCH), encoding="utf-8")
    return f"--current-only --grype-json {captured.as_posix()}"


def _artifacts(tmp_path: Path) -> Path:
    art = tmp_path / "artifacts"
    art.mkdir()
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"bom-ref": FASTAPI, "name": "fastapi", "purl": FASTAPI}],
    }
    (art / f"sbom-python-{VERSION}.json").write_text(json.dumps(sbom), encoding="utf-8")
    (art / f"sbom-condensed-{VERSION}.json").write_text(
        json.dumps({"components": [{"purl": FASTAPI}]}), encoding="utf-8"
    )
    return art


def _path_without_grype(path: str) -> str:
    kept = [
        entry
        for entry in path.split(os.pathsep)
        if entry and not shutil.which("grype", path=entry)
    ]
    return os.pathsep.join(kept)


def _run(
    tmp_path: Path, *, with_grype: bool, release: bool
) -> subprocess.CompletedProcess:
    bin_dir = _fake_bin(tmp_path, with_grype=with_grype)
    art = _artifacts(tmp_path)
    env = {
        k: v
        for k, v in os.environ.items()
        if k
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
        assert shutil.which("grype", path=env["PATH"]) is None, (
            "failed to hide grype from the absent-grype scenario; "
            f"still reachable on PATH={env['PATH']}"
        )
    env["PROJECT_ROOT"] = REPO_ROOT.as_posix()
    if release:
        env["GADNET_RELEASE_BUILD"] = "1"
    if with_grype:
        env["SBOM_CVE_REPORT_ARGS"] = _scanner_args(tmp_path)
    script = (
        'log(){ :; }; info(){ :; }; warn(){ echo "WARN: $*" >&2; }; '
        f"source '{SBOM_GENERATOR.as_posix()}'; "
        + ("" if with_grype else "_sbom_detect_grype_dir(){ return 1; }; ")
        + f"SBOM_OUTPUT_DIR='{art.as_posix()}'; "
        f"generate_cve_report '{VERSION}'"
    )
    return subprocess.run(
        [BASH, "-c", script], env=env, check=False, capture_output=True, text=True
    )


def test_generate_sbom_all_runs_the_cve_report_after_the_inventory():
    text = SBOM_GENERATOR.read_text(encoding="utf-8")
    body = text[text.index("generate_sbom_all() {") :]
    inv = body.index('generate_sbom_condensed "$version"')
    cve = body.index('generate_cve_report "$version"')
    assert (
        inv < cve
    ), "CVE report must run after the condensed inventory it is checked against"
    assert (
        "|| any_failed=1" in body[cve : cve + 60]
    ), "CVE report failure must count as a failure"


def test_report_is_written_from_the_sbom_next_to_it(tmp_path: Path):
    proc = _run(tmp_path, with_grype=True, release=False)
    assert proc.returncode == 0, proc.stderr

    report = tmp_path / "artifacts" / f"cve-{VERSION}.json"
    assert report.is_file(), proc.stderr
    doc = json.loads(report.read_text(encoding="utf-8"))
    assert doc["version"] == VERSION, "report must carry the same version as the SBOMs"
    assert FASTAPI in doc["vulnerabilities"]
    assert doc["vulnerabilities"][FASTAPI][0]["cve"] == "CVE-2026-0001"


def test_missing_grype_is_a_warning_on_a_dev_build(tmp_path: Path):
    proc = _run(tmp_path, with_grype=False, release=False)
    assert proc.returncode == 0, proc.stderr
    assert "grype not installed" in proc.stderr
    assert not (tmp_path / "artifacts" / f"cve-{VERSION}.json").exists()


def test_missing_grype_fails_a_release_build(tmp_path: Path):
    proc = _run(tmp_path, with_grype=False, release=True)
    assert proc.returncode != 0
    assert "release build" in proc.stderr


def test_failed_scan_leaves_no_half_written_report(tmp_path: Path):
    bin_dir = _fake_bin(tmp_path, with_grype=True)
    _write_exec(bin_dir / "grype", "#!/bin/bash\nexit 7\n")
    art = _artifacts(tmp_path)
    (art / f"cve-{VERSION}.json").write_text("{}", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "GADNET_RELEASE_BUILD"}
    env["PATH"] = bin_dir.as_posix() + os.pathsep + env.get("PATH", "")
    env["HOME"] = tmp_path.as_posix()
    env["PROJECT_ROOT"] = REPO_ROOT.as_posix()
    script = (
        'log(){ :; }; info(){ :; }; warn(){ echo "WARN: $*" >&2; }; '
        f"source '{SBOM_GENERATOR.as_posix()}'; "
        f"SBOM_OUTPUT_DIR='{art.as_posix()}'; "
        f"generate_cve_report '{VERSION}'"
    )
    proc = subprocess.run(
        [BASH, "-c", script], env=env, check=False, capture_output=True, text=True
    )
    assert proc.returncode != 0
    assert not (art / f"cve-{VERSION}.json").exists()
