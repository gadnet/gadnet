from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
LIB = REPO / "router" / "system" / "first-boot" / "lib" / "network" / "verification.sh"


def _bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")
HAS_SYSFS_LO = Path("/sys/class/net/lo").is_dir()


def _wait(wan: str, lan: str) -> tuple[int, int, str]:
    script = (
        "SLEEPS=0\n"
        "sleep() { SLEEPS=$((SLEEPS + 1)); }\n"
        'log() { echo "$1 $2"; }\n'
        "ip() { :; }\n"
        "udevadm() { :; }\n"
        f"source '{LIB.as_posix()}'\n"
        "is_r8152_loaded() { return 0; }\n"
        "wait_for_interfaces_up; rc=$?\n"
        'echo "RC=$rc SLEEPS=$SLEEPS"\n'
    )
    env = dict(os.environ, WAN_IFACE=wan, LAN_INTERFACES=lan, WIFI_IFACE="none0")
    result = subprocess.run(
        [str(BASH), "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=env,
    )
    tail = result.stdout.strip().splitlines()[-1]
    rc = int(tail.split()[0].split("=")[1])
    sleeps = int(tail.split()[1].split("=")[1])
    return rc, sleeps, result.stdout + result.stderr


def test_no_configured_interfaces_does_not_wait() -> None:
    rc, sleeps, out = _wait("", "")
    assert rc == 0, out
    assert sleeps <= 2, out
    assert "WAN():UP" not in out
    assert "timeout" not in out.lower()


@pytest.mark.skipif(not HAS_SYSFS_LO, reason="needs /sys/class/net/lo")
@pytest.mark.parametrize(("wan", "lan"), [("lo", ""), ("", "lo"), ("lo", "lo")])
def test_configured_interfaces_that_exist_return_at_once(wan: str, lan: str) -> None:
    rc, sleeps, out = _wait(wan, lan)
    assert rc == 0, out
    assert sleeps <= 2, out
    assert "Network interfaces detected" in out
