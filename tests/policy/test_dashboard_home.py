import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_home_dashboard_dom_contracts():
    if not shutil.which("node"):
        pytest.skip("node is required")
    dependency = subprocess.run(
        ["node", "-e", "require.resolve('jsdom')"], capture_output=True
    )
    if dependency.returncode:
        pytest.skip("jsdom is required (or provide its install through NODE_PATH)")
    result = subprocess.run(
        ["node", str(ROOT / "tests/js/dashboard_home_harness.js")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_dashboard_snapshot_preserves_readings_and_reports_failures():
    if not shutil.which("node"):
        pytest.skip("node is required")
    result = subprocess.run(
        ["node", str(ROOT / "tests/js/dashboard_snapshot_harness.js")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
