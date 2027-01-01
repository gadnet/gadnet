import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js required")
def test_connection_builder_submission():
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [
            "node",
            "--test",
            str(root / "tests/js/connection_builder_submission.test.js"),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
