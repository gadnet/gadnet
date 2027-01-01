import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    "harness", ["settings_draft_harness.cjs", "settings_shared_editors_harness.cjs"]
)
def test_settings_draft_harness(harness):
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js required for the settings interface harness")
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [node, f"tests/js/{harness}"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
