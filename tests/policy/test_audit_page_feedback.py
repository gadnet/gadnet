from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path("router/api/static/js/audit-logs.js")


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
        timeout=60,
    )
    assert result.returncode == 0, f"{rel} failed:\n{result.stdout}\n{result.stderr}"
    assert "0 failed" in result.stdout


def test_audit_page_behaviour_via_node() -> None:
    _run_node_harness("tests/js/audit_page_harness.js")


@pytest.fixture(scope="module")
def page_src() -> str:
    if not JS.exists():
        pytest.skip("audit-logs.js missing")
    return JS.read_text(encoding="utf-8")


def test_mock_only_fields_are_gone(page_src: str) -> None:
    for dead in ("parsed.source", "parsed.user_id", "parsed.client_ip"):
        assert dead not in page_src, f"{dead} is a mock-only field"


