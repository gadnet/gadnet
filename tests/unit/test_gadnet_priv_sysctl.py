from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from api.infrastructure.system.privileged import WRAPPED_COMMANDS, priv_command_argv

REPO = Path(__file__).resolve().parents[2]
WRAPPER = REPO / "scripts" / "security" / "gadnet-priv.sh"

posix_only = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("sh"),
    reason="gadnet-priv.sh requires a POSIX shell",
)


def test_sysctl_goes_through_the_wrapper():
    assert "sysctl" in WRAPPED_COMMANDS
    assert priv_command_argv("sysctl", "-n", "net.ipv4.ip_forward") == [
        "doas",
        "/opt/gadnet/scripts/security/gadnet-priv.sh",
        "sysctl",
        "-n",
        "net.ipv4.ip_forward",
    ]


def test_doas_conf_has_no_direct_sysctl_permit():
    conf = (REPO / "scripts" / "deployment" / "doas.conf").read_text(encoding="utf-8")
    permits = [
        line
        for line in conf.splitlines()
        if line.startswith("permit") and "/sysctl" in line.split(" cmd ", 1)[-1]
    ]
    assert permits == []


@pytest.fixture
def stub_path(tmp_path: Path) -> str:
    stub = tmp_path / "sysctl"
    stub.write_bytes(b'#!/bin/sh\necho "SYSCTL $*"\n')
    stub.chmod(0o755)
    return f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}"


def _run(stub_path: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["sh", str(WRAPPER), "sysctl", *args],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        env={**os.environ, "PATH": stub_path},
    )


@posix_only
@pytest.mark.parametrize(
    "args",
    [
        ("-w", "net.ipv4.ip_forward=1"),
        ("-w", "net.ipv4.conf.br-lan.rp_filter=2"),
        ("-w", "net.ipv4.conf.eth0.10.rp_filter=2"),
        ("-w", "net.ipv4.tcp_rmem=4096 87380 16777216"),
        ("-n", "net.ipv6.conf.all.forwarding"),
    ],
)
def test_runtime_shapes_pass(stub_path, args):
    result = _run(stub_path, *args)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"SYSCTL {' '.join(args)}"


@posix_only
@pytest.mark.parametrize(
    "args",
    [
        ("-w", "kernel.core_pattern=|/tmp/x"),
        ("-w", "kernel.modprobe=/tmp/x"),
        ("-w", "net.ipv4.ip_forward=1;id"),
        ("-w", "net.ipv4.ip_forward=$(id)"),
        ("-w", "net.ipv4/../../kernel/modprobe=1"),
        ("-w", "net.core.foo=abc"),
        ("-w", "net.ipv4.ip_forward="),
        ("-w", "net.ipv4.ip_forward"),
        ("-p", "/tmp/evil.conf"),
        ("-a",),
        ("-n", "kernel.modprobe"),
        ("-w", "net.ipv4.ip_forward=1", "kernel.modprobe=/tmp/x"),
    ],
)
def test_other_shapes_are_refused(stub_path, args):
    result = _run(stub_path, *args)
    assert result.returncode != 0
    assert "SYSCTL" not in result.stdout
