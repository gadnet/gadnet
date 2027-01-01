from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import sbom_prune  # noqa: E402

FAMILIES = ("sbom", "sbom-alpine", "sbom-python", "sbom-pwa", "sbom-condensed", "cve")
UNVERSIONED = ("sbom-scan-baseline.json", "cve-autoheal-state.json", "README.md")


def _seed(tmp_path: Path, versions: list[str]) -> Path:
    for version in versions:
        for family in FAMILIES:
            (tmp_path / f"{family}-{version}.json").write_text(
                (
                    '{"bomFormat":"CycloneDX","components":[]}'
                    if family in {"sbom-alpine", "sbom-python", "sbom-pwa"}
                    else "{}"
                ),
                encoding="utf-8",
            )
    for name in UNVERSIONED:
        (tmp_path / name).write_text("{}", encoding="utf-8")
    return tmp_path


def _versions_left(directory: Path) -> set[str]:
    return {
        p.name[len("cve-") : -len(".json")] for p in directory.glob("cve-[0-9]*.json")
    }


def test_keeps_current_and_previous_by_version_order(tmp_path: Path) -> None:
    d = _seed(tmp_path, ["0.1.2", "0.1.9", "0.1.10", "0.1.26"])
    assert (
        sbom_prune.main(["--artifacts-dir", str(d), "--current-version", "0.1.26"]) == 0
    )
    assert _versions_left(d) == {"0.1.10", "0.1.26"}
    assert len(list(d.glob("*-0.1.10.json"))) == len(FAMILIES)
    for name in UNVERSIONED:
        assert (d / name).exists()


def test_keep_one_leaves_only_current(tmp_path: Path) -> None:
    d = _seed(tmp_path, ["0.1.9", "0.1.10"])
    sbom_prune.main(
        ["--artifacts-dir", str(d), "--current-version", "0.1.10", "--keep", "1"]
    )
    assert _versions_left(d) == {"0.1.10"}


def test_missing_current_release_prunes_nothing(tmp_path: Path) -> None:
    d = _seed(tmp_path, ["0.1.2", "0.1.9", "0.1.10"])
    sbom_prune.main(["--artifacts-dir", str(d), "--current-version", "0.1.27"])
    assert _versions_left(d) == {"0.1.2", "0.1.9", "0.1.10"}


def test_newer_than_current_is_never_deleted(tmp_path: Path) -> None:
    d = _seed(tmp_path, ["0.1.2", "0.1.9", "0.1.10", "0.2.0"])
    sbom_prune.main(["--artifacts-dir", str(d), "--current-version", "0.1.10"])
    assert _versions_left(d) == {"0.1.9", "0.1.10", "0.2.0"}


def test_prerelease_sorts_below_its_release(tmp_path: Path) -> None:
    d = _seed(tmp_path, ["0.1.9", "0.2.0-rc1", "0.2.0"])
    sbom_prune.main(["--artifacts-dir", str(d), "--current-version", "0.2.0"])
    assert _versions_left(d) == {"0.2.0-rc1", "0.2.0"}


def test_dry_run_deletes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    d = _seed(tmp_path, ["0.1.2", "0.1.9", "0.1.10"])
    sbom_prune.main(
        ["--artifacts-dir", str(d), "--current-version", "0.1.10", "--dry-run"]
    )
    assert _versions_left(d) == {"0.1.2", "0.1.9", "0.1.10"}
    assert "would delete cve-0.1.2.json" in capsys.readouterr().out


def test_signature_sidecar_follows_its_release(tmp_path: Path) -> None:
    d = _seed(tmp_path, ["0.1.2", "0.1.9", "0.1.10"])
    (d / "cve-0.1.2.json.slhdsa.sig").write_text("sig", encoding="utf-8")
    sbom_prune.main(["--artifacts-dir", str(d), "--current-version", "0.1.10"])
    assert not (d / "cve-0.1.2.json.slhdsa.sig").exists()
