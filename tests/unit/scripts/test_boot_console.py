from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
LIB = ROOT / "scripts/lib/boot-console.sh"
SERVICE = ROOT / "router/system/init.d/gadnet-boot-progress"
pytestmark = pytest.mark.skipif(os.name == "nt", reason="requires POSIX shell")


def test_reports_transitions_once_and_names_stalled_service(tmp_path):
    state = tmp_path / "openrc"
    for name in ("starting", "started", "failed"):
        (state / name).mkdir(parents=True)
    (state / "starting/redis").touch()
    screen = tmp_path / "tty1"
    result = subprocess.run(
        [
            "sh",
            "-eu",
            "-c",
            '. "$1"; boot_console_init; boot_console_poll; boot_console_poll; '
            'i=0; while [ "$i" -lt 20 ]; do boot_console_waiting; i=$((i+1)); done; '
            'mv "$BOOT_CONSOLE_OPENRC/starting/redis" "$BOOT_CONSOLE_OPENRC/started/redis"; '
            'touch "$BOOT_CONSOLE_OPENRC/failed/dnsmasq"; '
            "boot_console_poll; boot_console_poll",
            "test",
            str(LIB),
        ],
        env=dict(
            os.environ, BOOT_CONSOLE_TTY=str(screen), BOOT_CONSOLE_OPENRC=str(state)
        ),
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    text = screen.read_text()
    for message in ("[STARTING] redis", "[OK] redis", "[FAILED] dnsmasq"):
        assert text.count(message) == 1
    assert "Waiting for services: redis" in text
    assert "\x1b[2J" not in text


@pytest.mark.parametrize("pending", [False, True])
@pytest.mark.parametrize("healthy", [False, True])
def test_normal_boot_without_setup_marker_or_display_daemon(tmp_path, pending, healthy):
    conf = tmp_path / "config"
    conf.mkdir()
    (conf / ".first-boot-completed").touch()
    if pending:
        (conf / ".first-boot-pending").touch()
    run = tmp_path / "run"
    run.mkdir()
    (run / "default-settled").touch()
    state = tmp_path / "openrc"
    (state / "started").mkdir(parents=True)
    (state / "failed").mkdir()
    (state / "started/gadnet").touch()
    (state / "started/redis").touch()
    if not healthy:
        (state / "failed/dnsmasq").touch()
    home = tmp_path / "home"
    (home / "scripts/lib").mkdir(parents=True)
    shutil.copyfile(LIB, home / "scripts/lib/boot-console.sh")
    screen = tmp_path / "tty1"
    screen.touch()
    uptime = tmp_path / "uptime"
    uptime.write_text("100.00 0\n")
    source = SERVICE.read_text()
    for before, after in (
        ("/etc/gadnet", str(conf)),
        ("/opt/gadnet", str(home)),
        ("/run/openrc", str(state)),
        ("/run/gadnet", str(run)),
        ("/dev/tty1", str(screen)),
        ("/proc/uptime", str(uptime)),
    ):
        source = source.replace(before, after)
    source = source.replace(
        f"stty sane < {screen} > {screen} 2>/dev/null || true", "stty sane"
    )
    mocks = """
ebegin() { :; }; eend() { :; }; ewarn() { echo "$*" >&2; }
curl() { return 0; }
ip() { echo 'default via 192.0.2.1'; }
iptables() { echo MASQUERADE; }
nft() { echo masquerade; }
sleep() { :; }
stty() { :; }
"""
    result = subprocess.run(
        ["sh", "-c", source + mocks + "\nstart; wait\n"],
        env=dict(
            os.environ, BOOT_CONSOLE_TTY=str(screen), BOOT_CONSOLE_OPENRC=str(state)
        ),
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    text = screen.read_text()
    if pending:
        assert not text
    else:
        assert "[OK] redis" in text, result.stderr
        assert "Checking router application and network readiness" in text
        assert ("GADNET router is READY" in text) is healthy
        assert ("Failed services: dnsmasq" in text) is not healthy
        assert "\x1b[2J" not in text


def test_image_routes_openrc_console_output_to_hdmi():
    build = (ROOT / "image/build-lib/rpi-configuration.sh").read_text()
    cmdlines = [line for line in build.splitlines() if line.startswith("console=")]
    assert len(cmdlines) == 2
    for line in cmdlines:
        assert line.startswith("console=serial0,115200 console=tty1 ")
    sync = (ROOT / "scripts/deployment/sync-initd-from-gadnet-tree.sh").read_text()
    allowlist = next(line for line in sync.splitlines() if line.startswith("SCRIPTS="))
    assert "gadnet-boot-progress" in allowlist.split()
