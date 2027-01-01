import shutil
import subprocess
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[3] / "scripts/lib/lbu-commit-wrapper.sh"
pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None, reason="POSIX bash required"
)


@pytest.mark.parametrize("command", ["commit", "ci"])
@pytest.mark.parametrize(
    "completed,helper_exists", [(True, True), (True, False), (False, True)]
)
def test_dispatch_preserves_failure_and_only_uses_legacy_path_during_setup(
    tmp_path, command, completed, helper_exists
):
    marker = tmp_path / "completed"
    if completed:
        marker.touch()
    helper = tmp_path / "helper"
    if helper_exists:
        helper.write_bytes(b'#!/bin/sh\nprintf "%s" "$1"\nexit 7\n')
        helper.chmod(0o755)
    source = SOURCE.read_text()
    branch = source[
        source.index("# Completed routers use") : source.index("# One commit at a time")
    ]
    branch = branch.replace("/etc/gadnet/.first-boot-completed", str(marker)).replace(
        "/opt/gadnet/scripts/security/gadnet-priv.sh", str(helper)
    )
    result = subprocess.run(
        [
            "bash",
            "-c",
            "info() { :; }; error() { :; };\n" + branch + "\necho legacy\n",
            "test",
            command,
            "-d",
        ],
        capture_output=True,
        text=True,
    )
    if not completed:
        assert result.returncode == 0 and result.stdout.strip() == "legacy"
    elif helper_exists:
        assert result.returncode == 7 and result.stdout == "lbu_commit"
    else:
        assert result.returncode == 1 and "legacy" not in result.stdout
