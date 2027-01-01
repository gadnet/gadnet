import shutil
import subprocess
from pathlib import Path

import pytest


def test_software_installation_signs_server_nonce():
    node = shutil.which("node") or shutil.which("node.exe")
    if node is None:
        pytest.skip("Node.js is required for the WebCrypto client harness")
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [node, "tests/js/setup_certificate_challenge_harness.cjs"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "4 scenarios passed" in result.stdout
