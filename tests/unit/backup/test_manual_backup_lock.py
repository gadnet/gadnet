import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.skipif(not shutil.which("flock"), reason="requires POSIX flock")
def test_nightly_backup_lock_prevents_overlap_and_releases_on_exit(tmp_path):
    source = (ROOT / "router/scripts/maintenance/gadnet-backup.sh").read_text()
    lock = source[source.index('if [ "${1:-}" = "--all" ]; then') :]
    lock = lock[: lock.index("fi") + 2]
    lock = lock.replace("/run/gadnet-nightly-backup.lock", str(tmp_path / "lock"))
    holder = subprocess.Popen(
        ["bash", "-c", lock + "\necho ready; read -r done", "backup", "--all"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "ready"
        blocked = subprocess.run(["bash", "-c", lock, "backup", "--all"], timeout=5)
        assert blocked.returncode == 75
    finally:
        holder.communicate("done\n", timeout=5)
    assert (
        subprocess.run(["bash", "-c", lock, "backup", "--all"], timeout=5).returncode
        == 0
    )


@pytest.mark.skipif(not shutil.which("sh"), reason="requires POSIX sh")
def test_privileged_backup_rejects_arbitrary_arguments():
    result = subprocess.run(
        [
            "sh",
            str(ROOT / "scripts/security/gadnet-priv.sh"),
            "nightly_backup",
            "--keys",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode != 0
    assert "no arguments accepted" in result.stderr
