from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = REPO_ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from cve_autoheal import default_report_path  # noqa: E402


def _seed(root: Path, names: list[str], version: str | None) -> Path:
    artifacts = root / "artifacts"
    artifacts.mkdir()
    for name in names:
        (artifacts / name).write_text("{}", encoding="utf-8")
    conf = root / "config"
    conf.mkdir()
    line = f'export GADNET_VERSION="{version}"\n' if version else "\n"
    (conf / "system.conf").write_text(line, encoding="utf-8")
    return artifacts


REPORTS = [
    "cve-0.1.2.json",
    "cve-0.1.21.json",
    "cve-0.1.22.json",
    "cve-0.1.23.json",
    "cve-autoheal-state.json",
]


def test_picks_the_report_for_the_declared_version(tmp_path, monkeypatch):
    monkeypatch.delenv("GADNET_VERSION", raising=False)
    artifacts = _seed(tmp_path, REPORTS, "0.1.22")
    assert default_report_path(tmp_path, artifacts).name == "cve-0.1.22.json"


def test_environment_version_wins_over_system_conf(tmp_path, monkeypatch):
    monkeypatch.setenv("GADNET_VERSION", "0.1.23")
    artifacts = _seed(tmp_path, REPORTS, "0.1.2")
    assert default_report_path(tmp_path, artifacts).name == "cve-0.1.23.json"


@pytest.mark.parametrize("version", [None, "0.1.99"])
def test_falls_back_to_the_newest_version_never_the_oldest(
    tmp_path, monkeypatch, version
):
    monkeypatch.delenv("GADNET_VERSION", raising=False)
    artifacts = _seed(tmp_path, REPORTS + ["cve-0.1.100.json"], version)
    assert default_report_path(tmp_path, artifacts).name == "cve-0.1.100.json"


def test_no_report_at_all(tmp_path, monkeypatch):
    monkeypatch.delenv("GADNET_VERSION", raising=False)
    artifacts = _seed(tmp_path, ["cve-autoheal-state.json"], "0.1.23")
    assert default_report_path(tmp_path, artifacts) is None
