from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
INSTALLER = ROOT / "image/build-lib/openssl-security.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"), reason="needs POSIX bash"
)

STUBS = """
source "$1"
docker() {
    echo docker >> "$CALLS"
    [ "$DOCKER_RC" = 0 ] || return "$DOCKER_RC"
    for arg in "$@"; do case "$arg" in *:/out) echo probe > "${arg%:/out}/security-regression" ;; esac; done
}
chroot() { echo "chroot ${*: -1}" >> "$CALLS"; case "$*" in *security-regression) return "$PROBE_RC" ;; esac; }
timeout() { shift; "$@"; }
install_openssl_security_packages
"""


def _run(tmp_path: Path, docker_rc: int = 0, probe_rc: int = 0):
    project = tmp_path / "project"
    recipe = project / "image/build-lib/openssl-security"
    recipe.mkdir(parents=True, exist_ok=True)
    (recipe / "security-regression.c").write_text("int main(void){return 0;}\n")
    (tmp_path / "image/tmp").mkdir(parents=True, exist_ok=True)
    calls = tmp_path / "calls"
    calls.write_text("")
    result = subprocess.run(
        ["bash", "-c", STUBS, "bash", str(INSTALLER)],
        env={
            **os.environ,
            "PROJECT_ROOT": str(project),
            "CACHE_DIR": str(tmp_path / "cache"),
            "MOUNT_DIR": str(tmp_path / "image"),
            "CALLS": str(calls),
            "DOCKER_RC": str(docker_rc),
            "PROBE_RC": str(probe_rc),
        },
        capture_output=True,
        text=True,
        timeout=20,
    )
    return result, calls.read_text().splitlines()


def test_probe_is_built_once_and_removed_from_the_image(tmp_path):
    result, calls = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert calls[0] == "docker"
    assert "openssl>=3.5.10-r0" in calls[1]
    assert calls[2].endswith("security-regression")
    assert not list((tmp_path / "image/tmp").iterdir())
    result, calls = _run(tmp_path)
    assert result.returncode == 0
    assert "docker" not in calls


def test_a_failed_probe_stops_the_build(tmp_path):
    assert _run(tmp_path, probe_rc=1)[0].returncode != 0


def test_a_probe_that_cannot_be_built_stops_before_the_image_is_touched(tmp_path):
    result, calls = _run(tmp_path, docker_rc=1)
    assert result.returncode != 0
    assert calls == ["docker"]
