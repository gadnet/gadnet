from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _run(rel: str) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    result = subprocess.run(
        [node, str(ROOT / rel)], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0, f"{rel} failed:\n{result.stdout}\n{result.stderr}"
    assert " 0 failed" in result.stdout


def test_router_reexecutes_only_trusted_scripts() -> None:
    _run("tests/js/admin_router_script_nonce_harness.js")


def test_js_escapers_escape_everything() -> None:
    _run("tests/js/js_escapers_harness.js")
