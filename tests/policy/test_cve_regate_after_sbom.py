from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_cve_autoheal_in_build import VERSION, _project, _run
from test_sbom_cve_report_in_build import BASH

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = REPO_ROOT / "image" / "build-alpine-image.sh"
APK_PURL = "pkg:apk/alpine/binutils@2.45.1-r1?arch=aarch64&distro=alpine-3.24.1"

pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _make_alpine_sbom_stale(root: Path, purl: str) -> None:
    (root / "image" / "build-lib").mkdir(parents=True, exist_ok=True)
    (root / "config" / "package-requirements.conf").write_text("# stub\n")
    (root / "image" / "build-lib" / "alpine-packages.sh").write_text("# stub\n")
    (root / "artifacts" / f"sbom-alpine-{VERSION}.json").write_text(
        json.dumps(
            {
                "metadata": {
                    "properties": [{"name": "gadnet:source-sha256", "value": "0" * 64}]
                },
                "components": [{"name": "binutils", "purl": purl}],
            }
        ),
        encoding="utf-8",
    )
    (root / "artifacts" / f"cve-{VERSION}.json").write_text(
        json.dumps(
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
                },
            }
        ),
        encoding="utf-8",
    )


def test_the_build_re_gates_after_the_sboms_are_regenerated() -> None:
    text = BUILD_SCRIPT.read_text(encoding="utf-8")
    sbom = text.index("generate_sbom_all")
    regate = text.index("cve_regate_after_sbom ||")
    assert sbom < regate, "the re-gate must judge SBOMs that already exist"
    window = text[regate : regate + 1200]
    assert "exit 1" in window, "an adverse re-gate must be able to stop"
    assert (
        "regate_rc" in window
    ), "the stop must be conditional on the re-gate's own verdict"
    assert (
        "cve_write_publication_sidecar" in window
    ), "the verdict must be written next to the image whichever way it went"


def test_phase_2_9_cannot_stop_the_build() -> None:
    text = BUILD_SCRIPT.read_text(encoding="utf-8")
    start = text.index("run_cve_autoheal")
    end = text.index("PHASE 3", start)
    window = text[start:end]

    assert "exit 1" not in window, (
        "Phase 2.8/2.9 must not exit; it records the verdict and Phase 11.5 "
        f"re-takes it. Offending region:\n{window}"
    )
    assert (
        "construction" in window
    ), "the Phase 2.9 call must name the construction stage explicitly"


def test_the_sd_card_flash_refuses_an_unfit_image() -> None:
    text = BUILD_SCRIPT.read_text(encoding="utf-8")
    start = text.index('main "$@"')
    flash = text.index('if [[ "${SKIP_FLASH:-}" != "true" ]]', start)
    window = text[start:flash]

    assert (
        "CVE_PUBLICATION_VERDICT" in window
    ), "nothing between main and the flash block consults the CVE verdict"
    assert "unfit:" in window, "the gate must key on an adverse verdict specifically"
    assert (
        "SKIP_FLASH=true" in window
    ), "an adverse verdict must actually suppress the flash"


def test_phase_2_9_defers_a_finding_the_build_is_about_to_obsolete(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    _make_alpine_sbom_stale(root, APK_PURL)

    proc = _run(root, tmp_path)

    assert proc.returncode == 11, proc.stdout + proc.stderr
    assert not (root / "audit-reports" / "cve-autoheal-REFUSED.md").exists()


def test_the_re_gate_retakes_the_verdict_it_deferred(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _make_alpine_sbom_stale(root, APK_PURL)

    proc = _run(root, tmp_path, function="cve_regate_after_sbom")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert (
        root / "audit-reports" / "cve-autoheal-REFUSED.md"
    ).exists(), (
        "the verdict was re-taken, so the operator must still be handed the finding"
    )
    assert "no upstream fix" in proc.stdout + proc.stderr


def test_the_re_gate_aborts_a_release_on_the_finding_it_deferred(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    _make_alpine_sbom_stale(root, APK_PURL)

    proc = _run(
        root,
        tmp_path,
        function="cve_regate_after_sbom",
        GADNET_RELEASE_BUILD="1",
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert (root / "audit-reports" / "cve-autoheal-REFUSED.md").exists()


def test_the_strict_knob_makes_the_re_gate_abort_a_dev_build(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _make_alpine_sbom_stale(root, APK_PURL)

    proc = _run(
        root,
        tmp_path,
        function="cve_regate_after_sbom",
        CVE_GATE_STRICT_UNACTIONABLE="1",
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr


def test_the_re_gate_leaves_the_pin_file_alone(tmp_path: Path) -> None:
    root = _project(tmp_path)
    before = (root / "requirements.txt").read_text(encoding="utf-8")

    _run(root, tmp_path, function="cve_regate_after_sbom")

    assert (root / "requirements.txt").read_text(encoding="utf-8") == before


def test_the_re_gate_is_a_no_op_when_no_sboms_were_generated(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _make_alpine_sbom_stale(root, APK_PURL)

    proc = _run(root, tmp_path, function="cve_regate_after_sbom", SBOM_SKIP="1")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "SBOM_SKIP=1" in proc.stderr
