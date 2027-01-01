from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import cve_autoheal  # noqa: E402


def _seed(root: Path, versions: list[str]) -> Path:
    artifacts = root / "artifacts"
    artifacts.mkdir()
    for version in versions:
        (artifacts / f"sbom-alpine-{version}.json").write_text("{}", encoding="utf-8")
    return artifacts


def test_exact_current_version_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GADNET_VERSION", "0.1.25")
    artifacts = _seed(tmp_path, ["0.1.2", "0.1.25", "0.1.26"])
    chosen = cve_autoheal.default_alpine_sbom_path(tmp_path, artifacts)
    assert chosen is not None and chosen.name == "sbom-alpine-0.1.25.json"


def test_falls_back_to_newest_by_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GADNET_VERSION", "0.1.100")
    artifacts = _seed(tmp_path, ["0.1.2", "0.1.9", "0.1.26"])
    chosen = cve_autoheal.default_alpine_sbom_path(tmp_path, artifacts)
    assert chosen is not None and chosen.name == "sbom-alpine-0.1.26.json"


def test_none_when_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GADNET_VERSION", "0.1.26")
    artifacts = _seed(tmp_path, [])
    assert cve_autoheal.default_alpine_sbom_path(tmp_path, artifacts) is None
