from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from test_cve_autoheal_in_build import VERSION, _project, _run
from test_sbom_cve_report_in_build import BASH

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")

LIBEXPAT_PURL = (
    "pkg:apk/alpine/libexpat@2.8.4-r0"
    "?arch=aarch64&distro=alpine-3.24.2&upstream=expat"
)
LIBEXPAT_CVE = "CVE-2026-93990"
LIBEXPAT_FIX = "2.8.5-r0"

REFUSED = Path("audit-reports") / "cve-autoheal-REFUSED.md"

EXIT_CLEAN = 0
EXIT_NOTHING = 10
EXIT_DEFERRED = 11


def _apk_project(
    tmp_path: Path,
    *,
    purl: str = LIBEXPAT_PURL,
    cve: str = LIBEXPAT_CVE,
    fixed_in: str | None = LIBEXPAT_FIX,
    pins_the_package: bool = False,
) -> Path:
    root = _project(tmp_path)
    build_lib = root / "image" / "build-lib"
    build_lib.mkdir(parents=True, exist_ok=True)

    name = purl.split("@", 1)[0].rsplit("/", 1)[-1]
    pinned = f'    "{name}>=1.0"\n' if pins_the_package else ""
    (build_lib / "alpine-packages.sh").write_text(
        "#!/bin/bash\n"
        "# Fixture manifest. The package under test is present only when the\n"
        "# test asks for it; otherwise it is a transitive dependency.\n"
        "install_core() {\n"
        '    apk add --no-cache "busybox" "openrc"\n'
        f"{pinned}"
        "}\n",
        encoding="utf-8",
    )
    (root / "config" / "package-requirements.conf").write_text(
        '# FORMAT: PACKAGE_NAME_MIN_VERSION="x.y.z"\nBUSYBOX_MIN_VERSION="1.36"\n',
        encoding="utf-8",
    )

    (root / "artifacts" / f"cve-{VERSION}.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "generated": "2026-09-24T16:30:09Z",
                "version": VERSION,
                "vulnerabilities": {
                    purl: [
                        {
                            "cve": cve,
                            "severity": "high",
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


def _refusal_row(root: Path) -> str:
    text = (root / REFUSED).read_text(encoding="utf-8")
    rows = [
        line
        for line in text.splitlines()
        if line.startswith("| ") and "---" not in line and "Surface" not in line
    ]
    assert len(rows) == 1, f"expected one refusal row, got:\n{text}"
    return rows[0]


def _heal(root: Path, tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return _run(root, tmp_path, CVE_AUTOHEAL_RESCAN="0", **env)


def test_an_apk_fix_version_is_read_not_refused_as_unstable(tmp_path: Path) -> None:
    root = _apk_project(tmp_path)

    proc = _heal(root, tmp_path)

    row = _refusal_row(root)
    assert "candidate-not-stable" not in row, proc.stdout + proc.stderr
    assert LIBEXPAT_FIX in row
    assert LIBEXPAT_CVE in row


def test_a_transitive_apk_finding_does_not_block_the_build(tmp_path: Path) -> None:
    root = _apk_project(tmp_path)

    proc = _heal(root, tmp_path)

    assert proc.returncode == EXIT_DEFERRED, proc.stdout + proc.stderr


def test_a_transitive_apk_is_named_as_such_rather_than_as_a_floor(
    tmp_path: Path,
) -> None:
    root = _apk_project(tmp_path)

    _heal(root, tmp_path)

    row = _refusal_row(root)
    assert "apk-transitive-no-pin-site" in row
    assert "no pin site in this repo" in row


def test_a_pinned_apk_is_reported_as_a_floor(tmp_path: Path) -> None:
    root = _apk_project(tmp_path, pins_the_package=True)

    proc = _heal(root, tmp_path)

    row = _refusal_row(root)
    assert "apk-floor-already-newest" in row
    assert ">= floor" in row
    assert proc.returncode == EXIT_DEFERRED, proc.stdout + proc.stderr


def test_no_defer_turns_an_apk_refusal_back_into_a_blocking_one(
    tmp_path: Path,
) -> None:
    root = _apk_project(tmp_path)

    proc = _heal(root, tmp_path, CVE_AUTOHEAL_ARGS="--no-defer")

    assert proc.returncode == EXIT_NOTHING, proc.stdout + proc.stderr
    assert (root / REFUSED).exists()


def test_the_operator_still_gets_the_finding_in_writing(tmp_path: Path) -> None:
    root = _apk_project(tmp_path)

    _heal(root, tmp_path)

    assert (root / REFUSED).exists()
    assert LIBEXPAT_CVE in (root / REFUSED).read_text(encoding="utf-8")


def test_the_apk_surface_never_rewrites_the_pin_file(tmp_path: Path) -> None:
    root = _apk_project(tmp_path)
    before = (root / "requirements.txt").read_text(encoding="utf-8")

    _heal(root, tmp_path)

    assert (root / "requirements.txt").read_text(encoding="utf-8") == before


def test_an_apk_finding_with_no_upstream_fix_is_still_unactionable(
    tmp_path: Path,
) -> None:
    root = _apk_project(tmp_path, fixed_in=None)

    proc = _heal(root, tmp_path)

    assert proc.returncode == 12, proc.stdout + proc.stderr
    assert "no-fix-upstream" in _refusal_row(root)


def test_a_finding_on_a_disabled_surface_does_not_block(tmp_path: Path) -> None:
    root = _apk_project(
        tmp_path,
        purl="pkg:npm/left-pad@1.0.0",
        cve="CVE-2026-00002",
        fixed_in="1.0.1",
    )

    proc = _heal(root, tmp_path)

    assert proc.returncode == EXIT_DEFERRED, proc.stdout + proc.stderr
    assert "surface-disabled" in _refusal_row(root)


def test_a_waived_apk_finding_is_clean_not_deferred(tmp_path: Path) -> None:
    root = _apk_project(tmp_path)
    waivers = root / "audit-reports" / "waivers"
    waivers.mkdir(parents=True, exist_ok=True)
    (waivers / "cve-waivers.json").write_text(
        json.dumps(
            {
                LIBEXPAT_CVE: {
                    "status": "not_affected",
                    "justification": "fixture waiver",
                    "components": ["libexpat"],
                    "filed": "2026-09-24",
                    "review_by": "2026-10-24",
                    "approved_by": "tests",
                }
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    proc = _heal(root, tmp_path, CVE_WAIVER_TODAY="2026-09-24")

    assert proc.returncode == EXIT_CLEAN, proc.stdout + proc.stderr
    assert not (root / REFUSED).exists()
