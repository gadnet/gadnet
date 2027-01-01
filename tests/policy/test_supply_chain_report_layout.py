from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
HEALER = REPO_ROOT / "scripts" / "cve_autoheal.py"
SCAN = REPO_ROOT / "scripts" / "sbom_scan.sh"


def _load_healer():
    spec = importlib.util.spec_from_file_location("cve_autoheal_layout", HEALER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_write_history_caps_the_family_at_the_keep_count(tmp_path: Path) -> None:
    healer = _load_healer()
    history = tmp_path / "history"

    for day in range(1, healer.HISTORY_KEEP + 5):
        healer.write_history(
            history,
            f"cve-autoheal-2026-09-{day:02d}.md",
            f"body {day}",
            "cve-autoheal-",
        )

    kept = sorted(p.name for p in history.glob("cve-autoheal-*.md"))
    assert len(kept) == healer.HISTORY_KEEP
    assert kept[-1] == f"cve-autoheal-2026-09-{healer.HISTORY_KEEP + 4:02d}.md"
    assert kept[0] == f"cve-autoheal-2026-09-{5:02d}.md"


def test_the_prune_does_not_reach_into_another_family(tmp_path: Path) -> None:
    healer = _load_healer()
    history = tmp_path / "history"
    history.mkdir()
    for day in range(1, 15):
        (history / f"sbom-scan-2026-09-{day:02d}.md").write_text(
            "scan", encoding="utf-8"
        )

    for day in range(1, healer.HISTORY_KEEP + 5):
        healer.write_history(
            history, f"cve-autoheal-2026-09-{day:02d}.md", "body", "cve-autoheal-"
        )

    assert (
        len(list(history.glob("sbom-scan-*.md"))) == 14
    ), "the scan family must survive the healer's prune untouched"


def test_unactionable_reasons_is_a_subset_of_the_reasons_the_healer_emits() -> None:
    healer = _load_healer()
    source = HEALER.read_text(encoding="utf-8")
    for reason in healer.UNACTIONABLE_REASONS:
        assert (
            f'"{reason}"' in source
        ), f"{reason!r} is in UNACTIONABLE_REASONS but no refusal ever carries it"
    assert (
        healer.DEFERRED_REASON not in healer.UNACTIONABLE_REASONS
    ), "a deferral is a separate verdict (11) and must not be folded into 12"


@pytest.mark.skipif(not SCAN.is_file(), reason="sbom_scan.sh missing")
def test_the_scan_writes_a_stable_path_and_a_capped_history() -> None:
    body = SCAN.read_text(encoding="utf-8")
    assert 'REPORT="$REPORT_DIR/supply-chain/sbom-scan.md"' in body
    assert 'HISTORY_DIR="$REPORT_DIR/history"' in body
    assert "HISTORY_KEEP=10" in body
    assert '"$HISTORY_DIR"/sbom-scan-*.md' in body
    assert 'rm -f "$ALERT_REPORT"' in body


def test_no_writer_still_emits_a_dated_report_at_the_top_level() -> None:
    healer_src = HEALER.read_text(encoding="utf-8")
    assert 'report_dir / f"cve-autoheal-{today}.md"' not in healer_src
    scan_src = SCAN.read_text(encoding="utf-8")
    assert 'REPORT="$REPORT_DIR/sbom-scan-${TODAY}.md"' not in scan_src


def test_the_repo_carries_the_two_legends() -> None:
    for legend in (
        REPO_ROOT / "artifacts" / "README.md",
        REPO_ROOT / "audit-reports" / "README.md",
    ):
        assert legend.is_file(), f"{legend} is referenced by docs/security/*.md"


def test_git_ignores_the_generated_reports(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text(
        (REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8"
    )
    for path in (
        "audit-reports/history/sbom-scan-example.md",
        "audit-reports/supply-chain/sbom-scan.md",
        "artifacts/cve-autoheal-state.json",
    ):
        result = subprocess.run(
            ["git", "check-ignore", "--no-index", "--quiet", path],
            cwd=tmp_path,
            check=False,
        )
        assert result.returncode == 0, f"{path} must be ignored"
    result = subprocess.run(
        [
            "git",
            "check-ignore",
            "--no-index",
            "--quiet",
            "audit-reports/waivers/cve-waivers.json",
        ],
        cwd=tmp_path,
        check=False,
    )
    assert result.returncode == 1, "reviewed waivers must remain visible to Git"
