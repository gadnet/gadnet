from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from tests.posix_shell import posix_sh

_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _ROOT / "router" / "scripts" / "service" / "gadnet-restart.sh"

_POSIX = bool(
    shutil.which("sh") and shutil.which("pkill") and Path("/proc/self/fd").is_dir()
)


def _heartbeat_functions() -> str:
    src = _SCRIPT.read_text(encoding="utf-8")
    m = re.search(
        r"^_clear_restart_flag\(\) \{.*?^\}\n.*?^_HEARTBEAT_PID=\"\"\n.*?^_hb_stop_heartbeat\(\) \{.*?^\}\n",
        src,
        re.MULTILINE | re.DOTALL,
    )
    assert m, "heartbeat functions not found in gadnet-restart.sh (layout drifted?)"
    return m.group(0)


_FAKE_REDIS_CLI = """#!/bin/sh
# Records every command; a SET takes a while, like redis-cli on a busy device.
log="$REDIS_FAKE_LOG"
cmd=""
for a in "$@"; do
    case "$a" in
        SET|DEL|GET) cmd="$a" ;;
    esac
done
if [ "$cmd" = SET ]; then
    sleep "${REDIS_FAKE_SET_DELAY:-0.6}"
fi
echo "$(date +%s.%N) $*" >> "$log"
case "$cmd" in
    DEL) echo 2 ;;
    GET) echo "" ;;
    *) echo OK ;;
esac
"""


def _runner(tmp_path: Path, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "redis-cli"
    fake.write_text(_FAKE_REDIS_CLI, encoding="utf-8")
    fake.chmod(0o755)
    runner = tmp_path / "run.sh"
    runner.write_text(
        "#!/bin/sh\n"
        f'export PATH="{bin_dir}:$PATH"\n'
        f'export REDIS_FAKE_LOG="{tmp_path / "redis.log"}"\n'
        'log_msg() { echo "LOG: $*"; }\n'
        "_resolve_redis_pw() { :; }\n"
        f'LOCK_FILE="{tmp_path / "restart.lock"}"\n'
        "_FLOCK_ACQUIRED=1\n"
        "sleep() { command sleep 0.1; }\n" + _heartbeat_functions() + body,
        encoding="utf-8",
    )
    runner.chmod(0o755)
    return runner


def _log_lines(tmp_path: Path) -> list[str]:
    log = tmp_path / "redis.log"
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@pytest.mark.skipif(not _POSIX, reason="needs a POSIX sh, pkill and /proc")
def test_no_set_lands_after_the_trap_deletes(tmp_path: Path) -> None:
    runner = _runner(
        tmp_path,
        "_start_heartbeat\n"
        "command sleep 0.2\n"
        "_clear_restart_flag\n"
        "command sleep 1.5\n"
        'echo "DONE"\n',
    )
    result = subprocess.run(
        [*posix_sh(), str(runner)], capture_output=True, text=True, timeout=30
    )
    assert "DONE" in result.stdout, result.stdout + result.stderr
    lines = _log_lines(tmp_path)
    assert any(
        " DEL restart:in_progress restart:heartbeat" in line for line in lines
    ), lines
    last_del = max(i for i, line in enumerate(lines) if " DEL " in line)
    stragglers = [line for line in lines[last_del + 1 :] if " SET " in line]
    assert stragglers == [], f"a SET landed after the DEL: {lines}"
    assert "cleared (deleted=2" in result.stdout, result.stdout


@pytest.mark.skipif(not _POSIX, reason="needs a POSIX sh, pkill and /proc")
def test_refresher_dies_with_its_parent(tmp_path: Path) -> None:
    runner = _runner(
        tmp_path,
        "_start_heartbeat\n"
        'echo "HB=$_HEARTBEAT_PID"\n'
        "exit 0\n",
    )
    result = subprocess.run(
        [*posix_sh(), str(runner)], capture_output=True, text=True, timeout=30
    )
    m = re.search(r"HB=(\d+)", result.stdout)
    assert m, result.stdout + result.stderr
    pid = int(m.group(1))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[0]
        except FileNotFoundError:
            break
        if state == "Z":
            break
        time.sleep(0.1)
    else:
        pytest.fail("heartbeat refresher outlived its parent")


def test_trap_stops_children_before_the_loop_and_deletes_after():
    src = _SCRIPT.read_text(encoding="utf-8")
    assert "\r" not in src
    stop = src.index("_hb_stop_heartbeat() {")
    stop_body = src[stop : src.index("\n}\n", stop)]
    assert 'pkill -TERM -P "$_HEARTBEAT_PID"' in stop_body
    assert stop_body.index("pkill -TERM -P") < stop_body.index(
        'kill -TERM "$_HEARTBEAT_PID"'
    )
    assert stop_body.index("touch") < stop_body.index("pkill -TERM -P")
    trap = src[src.index("_clear_restart_flag() {") : src.index("_start_heartbeat() {")]
    assert trap.index("_hb_stop_heartbeat") < trap.index(
        "DEL restart:in_progress restart:heartbeat"
    )
    assert "GET restart:heartbeat" in trap, "the trap must re-read for a straggler"
    loop = src[src.index("_start_heartbeat() {") : src.index("_hb_stop_heartbeat() {")]
    assert '[ -f "$_HEARTBEAT_STOP" ] && exit 0' in loop
    assert 'kill -0 "$_hb_parent" 2>/dev/null || exit 0' in loop
