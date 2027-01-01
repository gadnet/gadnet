import os
import shutil
import subprocess
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[3] / "scripts/lib/lbu-commit-wrapper.sh"
pytestmark = pytest.mark.skipif(
    os.name != "posix" or not shutil.which("bash"), reason="POSIX tar/bash"
)


@pytest.mark.parametrize("failure", ["missing", "gate", None])
def test_manual_rebuild_preserves_old_backup_on_any_read_or_gate_error(
    tmp_path, failure
):
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "marker").write_text("valid")
    (payload / "excluded").write_text("secret")
    media = tmp_path / "media"
    backup = media / ".lbu-backup/backup.apkovl.tar.gz"
    backup.parent.mkdir(parents=True)
    backup.write_bytes(b"previous-good-generation")
    includes = tmp_path / "includes"
    includes.write_text(
        f"+{payload}\n-{payload}/excluded\n"
        + (f"+{payload}/missing\n" if failure == "missing" else "")
    )
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    if failure == "gate":
        hook = hooks / "gate"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
    source = SOURCE.read_text()
    start = source.index("    # Manual backup fallback (if original commit failed)")
    end = source.index("    # Close the rw window opened", start)
    branch = (
        source[start:end]
        .replace("/etc/apk/protected_paths.d/lbu.list", str(includes))
        .replace("/etc/lbu/pre-package.d/*", str(hooks / "*"))
    )
    script = """set -e
info() { :; }; debug() { :; }; error() { :; }; warn() { :; }
copy_with_retry() { :; }; verify_and_protect_live_overlay() { :; }
sign_overlay_slhdsa() { :; }; refresh_apkovl_pubkey_mirror() { :; }
sync() { :; }
LBU_SUCCESS=false
HOSTNAME=test
BACKUP_MEDIA=$1
""" + branch + '\n[ "$LBU_SUCCESS" = true ]\n'
    result = subprocess.run(
        ["bash", "-c", script, "test", str(media)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if failure:
        assert result.returncode != 0, "A partial archive replaced the good backup"
        assert backup.read_bytes() == b"previous-good-generation"
    else:
        import tarfile

        assert result.returncode == 0, result.stderr
        with tarfile.open(backup) as archive:
            names = archive.getnames()
        assert any(name.endswith("/marker") for name in names)
        assert not any(name.endswith("/excluded") for name in names)
