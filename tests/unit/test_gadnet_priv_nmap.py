from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from api.devices.scanner import NmapScanner, ScanProfile

REPO = Path(__file__).resolve().parents[2]
WRAPPER = REPO / "scripts" / "security" / "gadnet-priv.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("sh"),
    reason="gadnet-priv.sh requires a POSIX shell",
)


@pytest.fixture
def stub_path(tmp_path: Path) -> str:
    stub = tmp_path / "nmap"
    stub.write_bytes(b'#!/bin/sh\necho "NMAP $*"\n')
    stub.chmod(0o755)
    return f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}"


def _run(stub_path: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["sh", str(WRAPPER), "nmap", *args],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        env={**os.environ, "PATH": stub_path},
    )


def _scanner_commands() -> list[list[str]]:
    scanner = NmapScanner.__new__(NmapScanner)
    cmds = [
        scanner._build_nmap_command("192.168.1.0/24", profile)
        for profile in ScanProfile
    ]
    cmds.append(scanner._build_nmap_command("192.168.1.23", ScanProfile.DEVICE))
    cmds.append(NmapScanner._build_fallback_command("192.168.1.0/24"))
    return cmds


@pytest.mark.parametrize("cmd", _scanner_commands(), ids=lambda c: " ".join(c[1:4]))
def test_every_scanner_argv_reaches_nmap_unchanged(
    stub_path: str, cmd: list[str]
) -> None:
    result = _run(stub_path, *cmd[1:])
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "NMAP " + " ".join(cmd[1:])


def test_scanner_never_selects_nse_scripts() -> None:
    for cmd in _scanner_commands():
        assert not any(a in ("-A", "-sC") or a.startswith("--script") for a in cmd)


@pytest.mark.parametrize(
    "args",
    [
        ["--script", "ssh-brute", "192.168.1.1"],
        ["--script=/tmp/x.nse", "192.168.1.1"],
        ["-sV", "--script-args", "x=1", "192.168.1.1"],
        ["-A", "192.168.1.1"],
        ["-sC", "192.168.1.1"],
        ["-iL", "/etc/shadow", "192.168.1.1"],
        ["-oN", "/etc/passwd", "192.168.1.1"],
        ["-oX", "/etc/passwd", "192.168.1.1"],
        ["--datadir", "/tmp", "192.168.1.1"],
        ["--resume", "/tmp/x", "192.168.1.1"],
        ["--interactive", "192.168.1.1"],
    ],
)
def test_code_and_file_options_are_refused(stub_path: str, args: list[str]) -> None:
    result = _run(stub_path, *args)
    assert result.returncode != 0
    assert "NMAP" not in result.stdout


@pytest.mark.parametrize(
    "args",
    [
        ["-sn"],
        ["-sn", "-oX"],
        ["-sn", "--top-ports", "100"],
        ["-sn", "--top-ports", "0", "192.168.1.1"],
        ["-sn", "--top-ports", "1e3", "192.168.1.1"],
        ["-sn", "scanme.example.com"],
        ["-sn", "-iL"],
        ["-sn", "192.168.1.1;id"],
        ["-sn", "fe80::1"],
    ],
)
def test_malformed_targets_and_counts_are_refused(
    stub_path: str, args: list[str]
) -> None:
    result = _run(stub_path, *args)
    assert result.returncode != 0
    assert "NMAP" not in result.stdout
