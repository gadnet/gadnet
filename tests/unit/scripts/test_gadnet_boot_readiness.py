from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PROBES = ROOT / "router/scripts/validation/lib/health-probes.sh"
HEALTH = ROOT / "router/scripts/validation/post-reboot-health-check.sh"
BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(os.name == "nt" or not BASH, reason="POSIX shell")


@pytest.mark.parametrize(
    "https_code,http_code,expected",
    [
        ("200", "503", 0),
        ("000", "200", 0),
        ("503", "503", 1),
        ("302", "302", 1),
        ("000", "000", 1),
    ],
)
def test_api_probe_requires_real_success(tmp_path, https_code, http_code, expected):
    binary = tmp_path / "curl"
    binary.write_text(
        '#!/bin/sh\nprintf "%s\\n" "$*" >> "$PROBE_CALLS"\n'
        f'case "$*" in *https://*) printf {https_code};; *) printf {http_code};; esac\n'
    )
    binary.chmod(0o755)
    calls = tmp_path / "calls"
    result = subprocess.run(
        [BASH, "-c", '. "$1"; probe_gadnet_api 2', "test", str(PROBES)],
        env=dict(
            os.environ, PATH=str(tmp_path), GADNET_PORT="18443", PROBE_CALLS=str(calls)
        ),
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == expected, result.stderr
    assert not result.stdout and not result.stderr
    for line in calls.read_text().splitlines():
        assert "localhost:18443/livez" in line
        assert "--max-time 2" in line and "--noproxy *" in line


@pytest.mark.parametrize("port", ["0", "65536", "not-a-port"])
def test_invalid_api_port_fails_without_a_request(tmp_path, port):
    result = subprocess.run(
        [BASH, "-c", '. "$1"; probe_gadnet_api 2 "$2"', "test", str(PROBES), port],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert not result.stdout and not result.stderr


def test_running_process_without_api_is_an_error(tmp_path):
    source = HEALTH.read_text()
    start = source.index("    # Check Gadnet Application Service")
    block = source[start : source.index("    local critical_services=", start)]
    service = tmp_path / "rc-service"
    service.write_text("#!/bin/sh\nexit 0\n")
    service.chmod(0o755)
    script = """
ERROR_COUNT=0
STAGE_CONTEXT=post-boot
info() { :; }
success() { printf 'PASS %s\n' "$*"; }
warn() { :; }
error() { ERROR_COUNT=$((ERROR_COUNT+1)); printf 'ERROR %s\n' "$*"; }
probe_service_running() { return 0; }
probe_gadnet_api() { return 1; }
run_check() {
""" + block + '\n}\nrun_check\nprintf "ERRORS=%s\\n" "$ERROR_COUNT"\n'
    result = subprocess.run(
        [BASH, "-c", script],
        env=dict(os.environ, PATH=str(tmp_path), GADNET_LOG_DIR=str(tmp_path / "logs")),
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "ERRORS=1" in result.stdout
    assert "API is not ready" in result.stdout


def test_api_dependents_do_not_exhaust_openrc_sixty_second_wait():
    source = (ROOT / "router/system/init.d/gadnet").read_text()
    block = re.search(
        r"^depend\(\)\s*\{(.*?)^\}", source, re.MULTILINE | re.DOTALL
    ).group(1)
    statements = [line.split("#", 1)[0].strip() for line in block.splitlines()]
    assert "keyword -timeout" in statements
    for service in (
        "gadnet-worker",
        "gadnet-enforcer",
        "gadnet-browser-gateway",
        "iptables-zones",
    ):
        text = (ROOT / "router/system/init.d" / service).read_text()
        depend = re.search(
            r"^depend\(\)\s*\{(.*?)^\}", text, re.MULTILINE | re.DOTALL
        ).group(1)
        assert re.search(r"^\s*after gadnet\b", depend, re.MULTILINE)


def test_console_deadlines_allow_the_api_start_budget():
    config = (ROOT / "config/system.conf").read_text()
    provider = (ROOT / "router/system/init.d/gadnet").read_text()
    api_budget = int(
        re.search(r'STARTUP_TIMEOUT="\$\{STARTUP_TIMEOUT:-(\d+)\}"', provider)[1]
    )
    for key in ("CONSOLE_GUARD_TIMEOUT_SEC", "BOOT_BANNER_SETTLE_TIMEOUT_SEC"):
        budget = int(re.search(rf'^export {key}="(\d+)"', config, re.MULTILINE)[1])
        assert budget > api_budget
