import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "scripts/lib/release-requirements.sh"
pytestmark = pytest.mark.skipif(os.name == "nt", reason="requires POSIX shell")


@pytest.mark.parametrize(
    ("mode", "requirement", "success", "installs"),
    [
        ("current", "bind-tools>=9.20.30-r0", True, False),
        ("upgrade", "bind-tools>=9.20.30-r0", True, True),
        ("failure", "bind-tools>=9.20.30-r0", False, True),
        ("false-success", "bind-tools>=9.20.30-r0", False, True),
        ("upgrade", "bind-tools;echo-untrusted", False, False),
    ],
)
def test_security_floor_is_enforced(tmp_path, mode, requirement, success, installs):
    policy = tmp_path / "security.conf"
    policy.write_text(requirement + "\n")
    log = tmp_path / "installs"
    result = subprocess.run(
        [
            "sh",
            "-c",
            """
. "$1"
upgraded=0
apk() {
    [ "$1 $2" = "info -e" ] || return 99
    [ "$3" = 'bind-tools>=9.20.30-r0' ] || return 98
    [ "$MODE" = current ] || [ "$upgraded" = 1 ]
}
_rr_install() {
    printf '%s\n' "$*" >> "$INSTALL_LOG"
    [ "$MODE" != failure ] || return 1
    [ "$MODE" != upgrade ] || upgraded=1
    return 0
}
release_security_requirements
""",
            "test",
            str(LIB),
        ],
        env={
            **os.environ,
            "MODE": mode,
            "RR_SECURITY_FILE": str(policy),
            "INSTALL_LOG": str(log),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert (result.returncode == 0) == success, result.stdout + result.stderr
    assert log.exists() == installs
    if installs:
        assert log.read_text().strip() == "bind-tools>=9.20.30-r0"


def test_restart_propagates_mandatory_requirement_failure(tmp_path):
    text = (ROOT / "router/scripts/service/gadnet-restart.sh").read_text()
    start = text.index("if ! release_requirements_run; then")
    end = text.index("\n    fi", start)
    block = text[start : end + len("\n    fi")]
    result = subprocess.run(
        [
            "sh",
            "-c",
            "release_requirements_run() { return 1; }; log_msg() { :; }; " + block,
        ],
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == 1
