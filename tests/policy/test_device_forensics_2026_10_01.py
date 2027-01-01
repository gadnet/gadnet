from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
HEALTH = REPO / "router" / "scripts" / "validation" / "post-reboot-health-check.sh"
PROBES = REPO / "router" / "scripts" / "validation" / "lib" / "health-probes.sh"
APK_UPDATE = REPO / "router" / "scripts" / "maintenance" / "gadnet-apk-update.sh"
CONSOLE = REPO / "router" / "system" / "first-boot" / "lib" / "core" / "console.sh"
DHCP_DNS = REPO / "router" / "system" / "first-boot" / "lib" / "network" / "dhcp-dns.sh"
SETUP_TEMPLATE = (
    REPO
    / "router"
    / "system"
    / "first-boot"
    / "config"
    / "dnsmasq-gadnet-setup.conf.template"
)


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
needs_bash = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")


def _posix(p: Path) -> str:
    s = str(p).replace("\\", "/")
    if len(s) > 1 and s[1] == ":":
        s = f"/{s[0].lower()}{s[2:]}"
    return s


def _run(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    with tempfile.NamedTemporaryFile(
        "w", suffix=".sh", delete=False, encoding="utf-8", newline="\n"
    ) as handle:
        handle.write(script)
        path = handle.name
    return subprocess.run(
        [str(BASH), path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env={**os.environ, **(env or {})},
    )


def _function(path: Path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.MULTILINE | re.DOTALL)
    assert match, f"{name} not found in {path.name}"
    return match.group(0)


def _exe(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


@needs_bash
def test_quoted_interface_roles_are_read_as_names_not_quotes(tmp_path: Path) -> None:
    conf = tmp_path / "network-interfaces.conf"
    conf.write_text(
        "IFACE_SCHEMA='2'\nWAN_IFACE='eth0'\nLAN_COUNT='0'\n"
        'IFACE_TOPOLOGY="wan+wifi"\nPATH=/evil\n',
        encoding="utf-8",
        newline="\n",
    )
    script = (
        _function(HEALTH, "load_conf_allowlisted")
        + f'load_conf_allowlisted "{_posix(conf)}"\n'
        + 'printf "%s|%s|%s|%s\\n" "$WAN_IFACE" "$LAN_COUNT" "$IFACE_TOPOLOGY" "$IFACE_SCHEMA"\n'
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "eth0|0|wan+wifi|2"


@needs_bash
@pytest.mark.parametrize(
    ("lan_count", "topology", "br_admin_exists", "expected"),
    [
        ("0", "wan+wifi", False, "flat"),
        ("2", "wan+lan", True, "vlan"),
        ("2", "wan+lan", False, "flat"),
    ],
)
def test_network_mode_follows_the_topology(
    lan_count: str, topology: str, br_admin_exists: bool, expected: str, tmp_path: Path
) -> None:
    probe_rc = "0" if br_admin_exists else "1"
    script = (
        f"probe_iface_exists() {{ return {probe_rc}; }}\n"
        + _function(HEALTH, "detect_network_mode").replace(
            "/run/gadnet/network_mode", _posix(tmp_path / "absent-network-mode")
        )
        + f'LAN_COUNT="{lan_count}"; IFACE_TOPOLOGY="{topology}"\n'
        + "detect_network_mode\n"
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == expected


def test_zone_bridges_are_only_required_in_vlan_mode() -> None:
    text = HEALTH.read_text(encoding="utf-8")
    block = text[
        text.index("# Check bridge interfaces") : text.index("# Check WiFi interface")
    ]
    assert "network_mode=$(detect_network_mode)" in block
    assert 'if [ "$network_mode" = "vlan" ]; then' in block
    for bridge in ("br-isolation", "br-trusted", "br-iot"):
        line = f'check_network_interface "{bridge}"'
        assert block.index(line) > block.index('= "vlan" ]; then'), bridge


@needs_bash
def test_gadnet_is_judged_by_its_status_exit_code(tmp_path: Path) -> None:
    text = HEALTH.read_text(encoding="utf-8")
    assert 'rc-service gadnet status 2>/dev/null | grep -q "started"' not in text
    assert "if probe_service_running gadnet; then" in text

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for rc in (0, 1):
        _exe(
            bin_dir / "rc-service",
            '#!/bin/sh\necho " * GADNET service is running (PID: 4242)"\n'
            f"exit {rc}\n",
        )
        script = (
            f'export PATH="{_posix(bin_dir)}:$PATH"\n'
            + _function(PROBES, "probe_service_running")
            + "probe_service_running gadnet && echo RUNNING || echo DOWN\n"
        )
        res = _run(script)
        assert res.stdout.strip() == ("RUNNING" if rc == 0 else "DOWN"), res.stderr


def test_health_check_drops_the_recovery_trap_it_inherits() -> None:
    text = HEALTH.read_text(encoding="utf-8")
    sourced = text.index('. "/opt/gadnet/scripts/lib/common.sh"')
    dropped = text.index("trap - EXIT")
    assert sourced < dropped < text.index("\nmain() {")


def test_degraded_breadcrumb_carries_the_verdict_counts() -> None:
    text = HEALTH.read_text(encoding="utf-8")
    assert 'local _hc_errors="$ERROR_COUNT" _hc_warnings="$WARNING_COUNT"' in text
    assert "degraded-health-check-${_hc_errors}err-${_hc_warnings}warn" in text
    assert "degraded-health-check-${ERROR_COUNT}err" not in text


def test_redis_overlay_check_trusts_the_include_list_first() -> None:
    text = HEALTH.read_text(encoding="utf-8")
    assert "grep -qx '+var/lib/redis'" in text
    assert "protected_paths.d/lbu.list" in text


_FAKE_APK = """#!/bin/sh
case "$1" in
  --version) echo "apk-tools 3.0.8-test" ;;
  info) printf 'busybox-1.37.0-r31\\nmusl-1.2.6-r2\\n' ;;
  fetch) echo "ERROR: unable to select packages: busybox-1.37.0-r31 (missing)"; exit 1 ;;
esac
exit 0
"""


@needs_bash
def test_apk_fetch_refusal_is_logged_even_when_apk_speaks_on_stdout(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _exe(bin_dir / "apk", _FAKE_APK)
    root = tmp_path / "root"
    (root / "apk" / "rollback").mkdir(parents=True)
    script = (
        f'export PATH="{_posix(bin_dir)}:$PATH"\n'
        f'ROOT_DIR="{_posix(root)}"; ROLLBACK_REPO="{_posix(root / "apk" / "rollback")}"\n'
        'IGNORE_ARGS=""; HELD_IGNORE_ARGS=""\n'
        'log() { printf "%s\\n" "$*"; }\n'
        "have_local_apkindex() { return 0; }\n"
        "apk_record() { :; }\n"
        + _function(APK_UPDATE, "missing_rollback_specs")
        + _function(APK_UPDATE, "local_apkindex_listing")
        + _function(APK_UPDATE, "fetch_rollback_specs")
        + _function(APK_UPDATE, "prefetch_rollback_apks")
        + "prefetch_rollback_apks; echo rc=$?\n"
    )
    res = _run(script)
    out = res.stdout
    assert "rc=1" in out, res.stderr + out
    assert (
        "apk fetch (batch) failed verification (rc=1, files=0/2); "
        "apk apk-tools 3.0.8-test" in out
    )
    assert "ERROR: unable to select packages: busybox-1.37.0-r31" in out
    assert "index: present" in out
    assert "first refusal: busybox=1.37.0-r31: ERROR: unable to select" in out
    assert "no rollback material for ANY of the 2 installed packages" in out


@needs_bash
def test_clock_step_between_phases_is_logged(tmp_path: Path) -> None:
    wall = tmp_path / "wall"
    mono = tmp_path / "mono"
    wall.write_text("1000\n")
    mono.write_text("100\n")
    script = (
        f'WALL="{_posix(wall)}"; MONO="{_posix(mono)}"\n'
        'date() { cat "$WALL"; }\n'
        '_monotonic_seconds() { cat "$MONO"; }\n'
        'log() { printf "%s %s\\n" "$1" "$2"; }\n'
        "console_msg() { :; }; console_info() { :; }; report_progress() { :; }\n"
        "TOTAL_PHASES=15; CURRENT_STAGE=2\n"
        + _function(CONSOLE, "phase_start")
        + _function(CONSOLE, "phase_complete")
        + 'phase_start 8 "bridges"\n'
        'echo 1003 > "$WALL"; echo 103 > "$MONO"\n'
        'phase_complete 8 "bridges"\n'
        'echo 1600 > "$WALL"; echo 110 > "$MONO"\n'
        'phase_start 9 "redis"\n'
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert (
        "CLOCK_STEP before_phase=9 stage=2 skew=590s wall_gap=597s monotonic_gap=7s"
        in res.stdout
    )
    assert "CLOCK_STEP phase=8" not in res.stdout


@needs_bash
def test_no_clock_step_line_when_the_clocks_agree(tmp_path: Path) -> None:
    wall = tmp_path / "wall"
    mono = tmp_path / "mono"
    wall.write_text("1000\n")
    mono.write_text("100\n")
    script = (
        f'WALL="{_posix(wall)}"; MONO="{_posix(mono)}"\n'
        'date() { cat "$WALL"; }\n'
        '_monotonic_seconds() { cat "$MONO"; }\n'
        'log() { printf "%s %s\\n" "$1" "$2"; }\n'
        "console_msg() { :; }; console_info() { :; }; report_progress() { :; }\n"
        "TOTAL_PHASES=15; CURRENT_STAGE=2\n"
        + _function(CONSOLE, "phase_start")
        + _function(CONSOLE, "phase_complete")
        + 'phase_start 8 "bridges"\n'
        'phase_complete 8 "bridges"\n'
        'echo 1007 > "$WALL"; echo 107 > "$MONO"\n'
        'phase_start 9 "redis"\n'
    )
    res = _run(script)
    assert res.returncode == 0, res.stderr
    assert "CLOCK_STEP" not in res.stdout


def test_main_dnsmasq_publishes_exact_router_names_only() -> None:
    from api.core.config import ROUTER_HOST_LABELS

    text = DHCP_DNS.read_text(encoding="utf-8")
    for base in ("${BASE_NAME}", "${GADNET_HOSTNAME}"):
        assert not re.search(
            rf"^address=/{re.escape(base)}/", text, re.MULTILINE
        ), f"address=/{base}/ is a wildcard: every *.{base} resolves to the router"
        assert f"host-record={base},${{ROUTER_IP" in text
        for label in ROUTER_HOST_LABELS:
            assert f"host-record={label}.{base},${{ROUTER_IP" in text, (label, base)
        assert (
            f"host-record=${{ONBOARDING_HOST_LABEL:-onboarding}}.{base},${{ROUTER_IP"
            in text
        )
        assert f"local=/{base}/" in text
    assert "address=/admin-pq.${BASE_NAME}/${ROUTER_IP" in text


def test_pre_admin_dnsmasq_publishes_exact_router_names_only() -> None:
    text = SETUP_TEMPLATE.read_text(encoding="utf-8")
    for base in ("${BASE_NAME}", "${GADNET_HOSTNAME}"):
        assert not re.search(rf"^address=/{re.escape(base)}/", text, re.MULTILINE)
        assert f"host-record={base},${{ROUTER_IP}}" in text
        for label in ("setup", "pki"):
            assert f"host-record={label}.{base},${{ROUTER_IP}}" in text
        assert f"local=/{base}/" in text
