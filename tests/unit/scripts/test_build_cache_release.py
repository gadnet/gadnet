import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "image/build-lib/rpi-configuration.sh"
pytestmark = pytest.mark.skipif(os.name == "nt", reason="requires POSIX bash")


@pytest.mark.parametrize("failure", ["", "opt/wheels", "var/cache/apk", "stuck"])
def test_caches_are_unmounted_and_failure_stops_cleanup(tmp_path, failure):
    log = tmp_path / "unmounts"
    result = subprocess.run(
        [
            "bash",
            "-c",
            """source "$1"
MOUNT_DIR=/test-image
wheel_mounted=0; apk_mounted=0
mountpoint() { case "$2" in /test-image/opt/wheels) return "$wheel_mounted";; /test-image/var/cache/apk) return "$apk_mounted";; *) return 1;; esac; }
umount() {
    printf '%s\\n' "$1" >> "$LOG"
    [ "$1" != "/test-image/$FAIL" ] || return 1
    [ "$FAIL" != stuck ] || return 0
    case "$1" in */opt/wheels) wheel_mounted=1;; */var/cache/apk) apk_mounted=1;; esac
}
warn() { :; }
_release_rootfs_bind_mounts
""",
            "test",
            str(LIB),
        ],
        env={**os.environ, "LOG": str(log), "FAIL": failure},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert (result.returncode == 0) == (failure == "")
    calls = log.read_text().splitlines()
    assert calls[0] == "/test-image/opt/wheels"
    if failure != "opt/wheels":
        assert "/test-image/var/cache/apk" in calls


def test_finalizer_refuses_cleanup_when_root_unmount_fails():
    source = (ROOT / "image/build-lib/image-finalize.sh").read_text()
    assert 'umount "$MOUNT_DIR" || {' in source
    assert "Rootfs still mounted - refusing recursive build cleanup" in source
