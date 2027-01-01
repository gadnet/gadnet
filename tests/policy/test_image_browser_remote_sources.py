from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from test_sbom_cve_report_in_build import BASH

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "image/build-lib/gadnet-install.sh"
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash")


def call_guard(root: Path) -> subprocess.CompletedProcess[str]:
    script = (
        f'source "{INSTALLER.as_posix()}"\n'
        'error() { echo "$*" >&2; }\n'
        f'assert_browser_remote_sources "{root.as_posix()}"\n'
    )
    return subprocess.run(
        [str(BASH), "-c", script], capture_output=True, text=True, timeout=30
    )


def test_complete_sources_pass() -> None:
    result = call_guard(ROOT)
    assert result.returncode == 0, result.stderr


def test_incomplete_checkout_blocks_image(tmp_path: Path) -> None:
    result = call_guard(tmp_path)
    assert result.returncode != 0
    assert "remote_config.py" in result.stderr
