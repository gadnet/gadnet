#!/usr/bin/env python3

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

HARNESS = "tests/js/traffic_destinations_csrf_harness.js"


def _run_node_harness(rel: str) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    harness = Path(rel)
    if not harness.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        [node, str(harness)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"{rel} failed:\n{result.stdout}\n{result.stderr}"
    assert "0 failed" in result.stdout


def test_collection_mode_csrf_behaviour_via_node() -> None:
    _run_node_harness(HARNESS)
