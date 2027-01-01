import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_production_news_widget():
    if not shutil.which("node"):
        pytest.skip("node required")
    probe = subprocess.run(
        ["node", "-e", "require.resolve('jsdom')"], capture_output=True
    )
    if probe.returncode:
        pytest.skip("provide jsdom through NODE_PATH")
    result = subprocess.run(
        ["node", str(ROOT / "tests/js/security_news_harness.js")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=40,
    )
    assert result.returncode == 0, result.stdout + result.stderr
