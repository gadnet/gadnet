from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]

pytestmark = [
    pytest.mark.integration,
    pytest.mark.slow,
    pytest.mark.skipif(
        os.environ.get("GADNET_DOCKER_E2E") != "1" or shutil.which("docker") is None,
        reason="set GADNET_DOCKER_E2E=1 (and have docker) to run the Alpine rehearsal",
    ),
]


def test_backup_restore_rehearsal_in_alpine() -> None:
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{_ROOT}:/src:ro",
            "alpine:3.24",
            "sh",
            "/src/tests/integration/backup_restore_e2e.sh",
        ],
        capture_output=True,
        text=True,
        timeout=900,
        env={**os.environ, "MSYS_NO_PATHCONV": "1"},
        check=False,
    )
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]
    assert "E2E PASSED" in result.stdout
