import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux parent death signal"
)
LAUNCHER = Path(__file__).parents[2] / "router/api/admin/voice/child_launcher.py"


def test_native_child_lock_prevents_duplicate(tmp_path):
    command = [
        sys.executable,
        str(LAUNCHER),
        str(os.getpid()),
        str(tmp_path / "lock"),
        sys.executable,
        "-u",
        "-c",
        "import time; print('ready'); time.sleep(30)",
    ]
    first = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        assert first.stdout.readline().strip() == "ready"
        second = subprocess.run(command, capture_output=True, timeout=5)
        assert second.returncode != 0
    finally:
        first.terminate()
        first.wait(timeout=5)


def test_native_child_dies_with_parent(tmp_path):
    code = (
        "import os,subprocess,sys,time; "
        "p=subprocess.Popen([sys.executable,sys.argv[1],str(os.getpid()),sys.argv[2],"
        "sys.executable,'-u','-c',\"import time; print('ready'); time.sleep(30)\"],stdout=subprocess.PIPE); "
        "p.stdout.readline(); print(p.pid,flush=True); time.sleep(30)"
    )
    parent = subprocess.Popen(
        [sys.executable, "-c", code, str(LAUNCHER), str(tmp_path / "lock")],
        stdout=subprocess.PIPE,
        text=True,
    )
    child = None
    try:
        child = int(parent.stdout.readline())
        parent.kill()
        parent.wait(timeout=5)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                status = Path(f"/proc/{child}/stat").read_text()
            except (FileNotFoundError, ProcessLookupError):
                child = None
                break
            if status.rpartition(")")[2].split()[0] == "Z":
                child = None
                break
            time.sleep(0.05)
        else:
            pytest.fail("Native child survived its parent")
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=5)
        if child is not None:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
