import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_dashboard_and_tag_state_transitions():
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(
        ["node", str(root / "tests/js/dashboard_tags_refresh_harness.js")],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
        timeout=20,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS:" in result.stdout
