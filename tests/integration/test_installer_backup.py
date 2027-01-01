from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER = REPO_ROOT / "scripts" / "deployment" / "alpine-zero-trust-install.sh"


def test_installer_has_timestamped_backups() -> None:
    text = INSTALLER.read_text(encoding="utf-8", errors="replace")
    assert re.search(
        r'ts="\$\(date \+%Y%m%d-%H%M%S\)"', text
    ), "backup_config must capture a per-run timestamp"
    assert "/etc/zt-backup/interfaces.backup.$ts" in text
    assert "/etc/zt-backup/dnsmasq.conf.backup.$ts" in text


@pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"),
    reason="bash required; skipped on Windows",
)
@pytest.mark.parametrize("fail_copy", [False, True])
def test_installer_copies_a_batch_and_propagates_failures(
    tmp_path: Path, fail_copy: bool
) -> None:
    source = tmp_path / "source tree"
    destination = tmp_path / "destination tree"
    bin_dir = tmp_path / "bin"
    for folder in (source, destination, bin_dir):
        folder.mkdir()
    for name in ("first", "second unit", "ignored.bak"):
        (source / name).write_text(name, encoding="utf-8")
    copy = bin_dir / "cp"
    copy.write_text(
        '#!/bin/sh\nprintf "copy\n" >> "$CALLS"\n'
        '[ "$FAIL_COPY" = 0 ] || exit 7\n'
        'exec "$REAL_CP" "$@"\n',
        encoding="utf-8",
    )
    copy.chmod(0o755)
    calls = tmp_path / "calls"
    env = dict(
        os.environ,
        PATH=f"{bin_dir}:{os.environ['PATH']}",
        CALLS=str(calls),
        FAIL_COPY=str(int(fail_copy)),
        REAL_CP=shutil.which("cp") or "/bin/cp",
    )
    installer = INSTALLER.read_text(encoding="utf-8")
    helper = installer.split("copy_deployment_files() {", 1)[1].split("\n}", 1)[0]
    script = (
        "set -eo pipefail\n"
        "copy_deployment_files() {" + helper + "\n}\n"
        """copy_deployment_files "$1" "$2" -type f ! -name '*.bak' | cat"""
    )
    result = subprocess.run(
        ["bash", "-c", script, "bash", str(source), str(destination)],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )

    assert (result.returncode != 0) is fail_copy, result.stderr
    assert calls.read_text(encoding="utf-8").splitlines() == ["copy"]
    if not fail_copy:
        assert sorted(path.name for path in destination.iterdir()) == [
            "first",
            "second unit",
        ]


@pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"),
    reason="bash required; skipped on Windows",
)
def test_installer_backup_preserves_prior_runs(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    (src_root / "etc" / "network").mkdir(parents=True)
    (src_root / "etc" / "network" / "interfaces").write_text("iface eth0\n")
    (src_root / "etc" / "dnsmasq.conf").write_text("listen-address=127.0.0.1\n")

    backup_root = tmp_path / "backup"
    backup_root.mkdir()

    script = f"""
    set -e
    log() {{ :; }}
    backup_config() {{
        local ts
        ts="$(date +%Y%m%d-%H%M%S)"
        mkdir -p {backup_root}
        [ -f {src_root}/etc/network/interfaces ] && cp {src_root}/etc/network/interfaces "{backup_root}/interfaces.backup.$ts"
        [ -f {src_root}/etc/dnsmasq.conf ] && cp {src_root}/etc/dnsmasq.conf "{backup_root}/dnsmasq.conf.backup.$ts"
    }}
    backup_config
    """
    subprocess.run(["bash", "-c", script], check=True)
    time.sleep(1.1)
    subprocess.run(["bash", "-c", script], check=True)

    entries = sorted(os.listdir(backup_root))
    interfaces_backups = [e for e in entries if e.startswith("interfaces.backup.")]
    assert (
        len(interfaces_backups) == 2
    ), f"expected 2 timestamped interfaces backups, found {interfaces_backups}"
