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
import sbom_freshness  # noqa: E402

VERSION = "9.9.9-test"
APK_PURL = "pkg:apk/alpine/binutils@2.45.1-r1?arch=aarch64&distro=alpine-3.24.1"
PYPI_PURL = "pkg:pypi/pillow@12.2.0"


def _sbom(purls: list[str], source_sha: str) -> str:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "properties": [{"name": "gadnet:source-sha256", "value": source_sha}]
            },
            "components": [{"name": p.split("/")[-1], "purl": p} for p in purls],
        }
    )


def _report(purls: list[str]) -> str:
    return json.dumps(
        {
            "schema": 1,
            "generated": "2026-09-17T00:00:00Z",
            "version": VERSION,
            "vulnerabilities": {
                purl: [
                    {
                        "cve": "CVE-2026-0001",
                        "severity": "high",
                        "fixed_in": None,
                        "status": "affected",
                        "urls": [],
                    }
                ]
                for purl in purls
            },
        }
    )


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / "artifacts").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "image" / "build-lib").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "requirements.txt", root / "requirements.txt")
    shutil.copy2(REPO_ROOT / "requirements.lock", root / "requirements.lock")
    (root / "docs" / "security").mkdir(parents=True)
    shutil.copy2(
        REPO_ROOT / "docs" / "security" / "vendor-exceptions.md",
        root / "docs" / "security" / "vendor-exceptions.md",
    )
    (root / "config" / "package-requirements.conf").write_text("# stub\n")
    (root / "image" / "build-lib" / "alpine-packages.sh").write_text("# stub\n")
    (root / "scripts").mkdir()
    (root / "scripts" / "package-lock.json").write_text("{}\n")
    return root


def _fresh_hash(root: Path, prefix: str) -> str:
    sources = dict(sbom_freshness._surfaces(root))[prefix]
    return sbom_freshness._combined_hash(sources, root)


def _write_alpine_sbom(root: Path, purls: list[str], *, stale: bool) -> None:
    sha = "0" * 64 if stale else _fresh_hash(root, "sbom-alpine")
    (root / "artifacts" / f"sbom-alpine-{VERSION}.json").write_text(
        _sbom(purls, sha), encoding="utf-8"
    )


def _write_python_sbom(root: Path, purls: list[str]) -> None:
    (root / "artifacts" / f"sbom-python-{VERSION}.json").write_text(
        _sbom(purls, _fresh_hash(root, "sbom-python")), encoding="utf-8"
    )


def _run(root: Path, tmp_path: Path, *extra: str) -> tuple[int, Path]:
    report_dir = tmp_path / "reports"
    report_dir.mkdir(exist_ok=True)
    code = cve_autoheal.main(
        [
            "--project-root",
            str(root),
            "--report-dir",
            str(report_dir),
            "--state",
            str(tmp_path / "state.json"),
            *extra,
        ]
    )
    return code, report_dir / "cve-autoheal-REFUSED.md"


def test_a_finding_only_in_a_stale_sbom_defers(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(_report([APK_PURL]))
    _write_alpine_sbom(root, [APK_PURL], stale=True)

    code, refused = _run(root, tmp_path)

    assert code == cve_autoheal.EXIT_DEFERRED
    assert not refused.exists()


def test_the_same_finding_blocks_once_the_sbom_matches_its_manifests(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(_report([APK_PURL]))
    _write_alpine_sbom(root, [APK_PURL], stale=False)

    code, refused = _run(root, tmp_path)

    assert code == cve_autoheal.EXIT_UNACTIONABLE
    assert refused.exists()
    assert "binutils" in refused.read_text(encoding="utf-8")


def test_no_defer_turns_the_deferral_back_into_a_refusal(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(_report([APK_PURL]))
    _write_alpine_sbom(root, [APK_PURL], stale=True)

    code, refused = _run(root, tmp_path, "--no-defer")

    assert code == cve_autoheal.EXIT_UNACTIONABLE
    assert refused.exists()


def test_a_component_a_fresh_sbom_still_lists_is_not_deferred(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(_report([PYPI_PURL]))
    _write_alpine_sbom(root, [PYPI_PURL], stale=True)
    _write_python_sbom(root, [PYPI_PURL])

    code, refused = _run(root, tmp_path)

    assert code == cve_autoheal.EXIT_UNACTIONABLE
    assert refused.exists()


def test_a_purl_no_sbom_vouches_for_is_not_deferred(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(_report([APK_PURL]))
    _write_alpine_sbom(root, ["pkg:apk/alpine/something-else@1.0-r0"], stale=True)

    code, refused = _run(root, tmp_path)

    assert code == cve_autoheal.EXIT_UNACTIONABLE
    assert refused.exists()


def test_a_missing_sbom_is_bootstrap_not_staleness(tmp_path: Path) -> None:
    root = _project(tmp_path)
    assert sbom_freshness.stale_surfaces(root, VERSION) == {}


def test_an_sbom_with_no_recorded_hash_cannot_prove_staleness(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"sbom-alpine-{VERSION}.json").write_text(
        json.dumps({"components": [{"name": "binutils", "purl": APK_PURL}]}),
        encoding="utf-8",
    )
    assert sbom_freshness.stale_surfaces(root, VERSION) == {}


def test_the_deferred_row_names_the_sbom_and_the_manifest(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(_report([APK_PURL]))
    _write_alpine_sbom(root, [APK_PURL], stale=True)

    _, refused = _run(root, tmp_path)
    latest = refused.parent / "supply-chain" / "cve-autoheal.md"
    assert latest.is_file(), "the healer wrote no report"
    text = latest.read_text(encoding="utf-8")

    assert "Deferred to the post-build re-gate (1)" in text
    assert f"sbom-alpine-{VERSION}.json" in text
    assert "alpine-packages.sh" in text
    assert APK_PURL in text
    assert "## Refused (0)" in text


@pytest.mark.parametrize("prefix", ["sbom-python", "sbom-pwa", "sbom-alpine"])
def test_every_scanned_surface_can_be_detected_as_stale(
    tmp_path: Path, prefix: str
) -> None:
    root = _project(tmp_path)
    (root / "artifacts" / f"{prefix}-{VERSION}.json").write_text(
        _sbom([APK_PURL], "0" * 64), encoding="utf-8"
    )
    assert prefix in sbom_freshness.stale_surfaces(root, VERSION)
    assert prefix in cve_autoheal.SBOM_PREFIXES
