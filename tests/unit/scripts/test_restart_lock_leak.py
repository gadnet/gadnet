from __future__ import annotations

import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _ROOT / "router" / "scripts" / "service" / "gadnet-restart.sh"

pytestmark = pytest.mark.skipif(
    not (
        shutil.which("sh") and shutil.which("flock") and Path("/proc/self/fd").is_dir()
    ),
    reason="needs a POSIX sh, flock(1) and /proc",
)


def _lock_block(lock_file: Path) -> str:
    src = _SCRIPT.read_text(encoding="utf-8")
    m = re.search(
        r'^LOCK_FILE="[^"]+"\n(.*?^_FLOCK_ACQUIRED=1\n)', src, re.MULTILINE | re.DOTALL
    )
    assert m, "lock block not found in gadnet-restart.sh (layout drifted?)"
    body = m.group(1).replace(
        "mkdir -p /var/run/gadnet", f"mkdir -p {lock_file.parent}"
    )
    return (
        'log_msg() { echo "LOG: $*"; }\n'
        f'LOCK_FILE="{lock_file}"\n' + body + 'echo "ACQUIRED"\n'
    )


def _hold(lock_file: Path, script_name: str, tmp_path: Path) -> subprocess.Popen[bytes]:
    holder = tmp_path / script_name
    holder.write_text(
        f'#!/bin/sh\nexec 9>"{lock_file}"\nflock -n 9 || exit 3\necho held\nsleep 30\n',
        encoding="utf-8",
    )
    holder.chmod(0o755)
    proc = subprocess.Popen(["sh", str(holder)], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    assert proc.stdout.readline().strip() == b"held"
    return proc


def _run_block(lock_file: Path, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    runner = tmp_path / "run-lock-block.sh"
    runner.write_text(_lock_block(lock_file), encoding="utf-8")
    return subprocess.run(
        ["sh", str(runner)], capture_output=True, text=True, timeout=30
    )


def test_leaked_lock_is_taken_over(tmp_path: Path) -> None:
    lock_file = tmp_path / "run" / "restart.lock"
    lock_file.parent.mkdir()
    holder = _hold(lock_file, "gadnet-worker-supervisor.sh", tmp_path)
    try:
        result = _run_block(lock_file, tmp_path)
    finally:
        holder.kill()
        holder.wait()
    assert "ACQUIRED" in result.stdout, result.stdout + result.stderr
    assert "leaked fd" in result.stdout


def test_real_concurrent_restart_still_wins(tmp_path: Path) -> None:
    lock_file = tmp_path / "run" / "restart.lock"
    lock_file.parent.mkdir()
    holder = _hold(lock_file, "gadnet-restart.sh", tmp_path)
    try:
        time.sleep(0.1)
        result = _run_block(lock_file, tmp_path)
    finally:
        holder.kill()
        holder.wait()
    assert "ACQUIRED" not in result.stdout, result.stdout
    assert "aborting duplicate" in result.stdout


def test_free_lock_is_acquired_directly(tmp_path: Path) -> None:
    lock_file = tmp_path / "run" / "restart.lock"
    lock_file.parent.mkdir()
    result = _run_block(lock_file, tmp_path)
    assert "ACQUIRED" in result.stdout
    assert "leaked" not in result.stdout


def test_restart_closes_an_old_appliers_lock_without_unlocking_the_parent(
    tmp_path: Path,
) -> None:
    src = _SCRIPT.read_text(encoding="utf-8")
    entry = tmp_path / "restart-entry.sh"
    entry.write_text(
        src.split("\nDELAY=", 1)[0] + "\n[ ! -e /proc/self/fd/8 ] || exit 8\n",
        encoding="utf-8",
    )
    lock = tmp_path / "update.lock"
    result = subprocess.run(
        [
            "sh",
            "-c",
            f'exec 8>"{lock}"; flock -n 8 || exit 2; '
            f'sh "{entry}" || exit $?; '
            f'flock -n "{lock}" true; echo held=$?; '
            f'exec 8>&-; flock -n "{lock}" true; echo released=$?',
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "held=1" in result.stdout
    assert "released=0" in result.stdout


def test_every_service_start_closes_the_lock_fd() -> None:
    src = _SCRIPT.read_text(encoding="utf-8")
    starts = [
        line
        for line in src.splitlines()
        if re.search(r"rc-service\b.*\b(start|restart)\b", line)
        and not line.lstrip().startswith("#")
        and "log_msg" not in line
    ]
    assert starts, "no service starts found"
    leaking = [line.strip() for line in starts if "9>&-" not in line]
    assert (
        not leaking
    ), f"these starts would hand the restart lock to a daemon: {leaking}"
