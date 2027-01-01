import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_stable_columns():
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(
        ["node", str(root / "tests/js/bento_stable_columns_harness.js")],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
