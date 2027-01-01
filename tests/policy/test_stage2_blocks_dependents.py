from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_INITD = _REPO / "router" / "system" / "init.d"
_FIRST_BOOT = _REPO / "router" / "system" / "first-boot"
_CORE = _FIRST_BOOT / "lib" / "services" / "startup" / "core.sh"
_LOADER = _FIRST_BOOT / "lib" / "stages" / "stage2-loader.sh"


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


_BASH = _bash()
_needs_bash = pytest.mark.skipif(_BASH is None, reason="no usable bash on this host")


def _depend_block(script: Path) -> str:
    text = script.read_text(encoding="utf-8")
    match = re.search(r"^depend\(\)\s*\{(.*?)^\}", text, re.MULTILINE | re.DOTALL)
    assert match, f"no depend() in {script.name}"
    return match.group(1)


def _statements(block: str) -> list[str]:
    return [
        line.split("#", 1)[0].strip()
        for line in block.splitlines()
        if line.split("#", 1)[0].strip()
    ]


def test_stage2_dependents_wait_for_it_without_a_timeout():
    stmts = _statements(_depend_block(_INITD / "first-boot-stage2"))
    assert "keyword -timeout" in stmts, (
        "services ordered after first-boot-stage2 give up after 60 s without "
        "`keyword -timeout` on it; Stage 2 takes longer than that"
    )
    assert any(s.startswith("before") and "gadnet" in s and "local" in s for s in stmts)


def test_local_d_health_check_is_deferred_while_stage2_runs():
    text = (_FIRST_BOOT / "lib" / "validation" / "health-checks.sh").read_text(
        encoding="utf-8"
    )
    body = text.split("gadnet-health-check.start << 'EOF'", 1)[1].split("\nEOF", 1)[0]
    wait_at = body.find(".stage2-in-progress")
    poll_at = body.find("rc-service gadnet status")
    run_at = body.find("/usr/local/bin/gadnet-health-check >>")
    assert wait_at != -1, "health check must wait for the Stage 2 in-progress flag"
    assert wait_at < poll_at < run_at
    assert "/etc/gadnet/.stage2-in-progress" in body
    assert "/var/lib/gadnet/.stage2-in-progress" in body
    assert "stage2_waited" in body and "date +%s" not in body


def test_completed_stage2_relaunches_a_dead_boot_display():
    text = (_FIRST_BOOT / "first-boot-stage2.sh").read_text(encoding="utf-8")
    tail = text.split('local bd_pidfile="/run/gadnet/boot-display.pid"', 1)[1]
    tail = tail.split("reset_boot_loop_counter", 1)[0]
    relaunch = tail.find("boot-display-start.sh")
    wifi_send = tail.find('_fifo_send "WIFI:')
    assert relaunch != -1, "a dead display must be relaunched, not left on the panel"
    assert relaunch < wifi_send, "relaunch must happen before the WIFI frame is sent"


def test_error_frame_senders_name_themselves():
    stage2 = (_FIRST_BOOT / "first-boot-stage2.sh").read_text(encoding="utf-8")
    send_at = stage2.find('_fifo_send "ERROR:stage2_failed')
    assert send_at != -1
    assert "logger -t gadnet-boot-display" in stage2[max(0, send_at - 600) : send_at]

    display = (_FIRST_BOOT / "boot-display.py").read_text(encoding="utf-8")
    assert "%(asctime)s" in display
    assert "ERROR frame received" in display


def _run_zone_firewall(
    tmp_path: Path,
    *,
    markers: tuple[str, ...] = (),
    first_start_rc: int = 0,
    second_start_rc: int = 0,
    first_start_parks: bool = False,
) -> tuple[int, list[str], str]:
    svcdir = tmp_path / "openrc"
    for marker in markers:
        (svcdir / marker).mkdir(parents=True, exist_ok=True)
        (svcdir / marker / "iptables-zones").write_text("", encoding="utf-8")
    initd = tmp_path / "init.d"
    initd.mkdir(parents=True)
    (initd / "iptables-zones").write_text("#!/sbin/openrc-run\n", encoding="utf-8")
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    script = (
        'log() { echo "[$1] $2"; }\n'
        'info() { echo "[INFO] $*"; }\n'
        'warn() { echo "[WARN] $*"; }\n'
        'error() { echo "[ERROR] $*"; }\n'
        f"CALLS='{calls.as_posix()}'\n"
        'rc-service() { echo "rc-service $*" >> "$CALLS"; return 0; }\n'
        "start_service_with_logging() {\n"
        '    echo "start_service_with_logging $*" >> "$CALLS"\n'
        '    _n=$(grep -c "^start_service_with_logging" "$CALLS")\n'
        '    if [ "$_n" -eq 1 ]; then\n'
        '        if [ "$FAKE_FIRST_START_PARKS" = "1" ]; then\n'
        '            mkdir -p "$OPENRC_SVCDIR/starting"\n'
        '            : > "$OPENRC_SVCDIR/starting/iptables-zones"\n'
        "        fi\n"
        '        return "$FAKE_FIRST_START_RC"\n'
        "    fi\n"
        '    return "$FAKE_SECOND_START_RC"\n'
        "}\n"
        f"source '{_CORE.as_posix()}'\n"
        "set +e\n"
        "start_zone_firewall_service; rc=$?\n"
        'echo "RC=$rc"\n'
    )
    env = dict(
        os.environ,
        OPENRC_SVCDIR=svcdir.as_posix(),
        OPENRC_INITD=initd.as_posix(),
        FAKE_FIRST_START_RC=str(first_start_rc),
        FAKE_SECOND_START_RC=str(second_start_rc),
        FAKE_FIRST_START_PARKS="1" if first_start_parks else "0",
    )
    result = subprocess.run(
        [str(_BASH), "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=env,
    )
    out = result.stdout + result.stderr
    rc_lines = [line for line in result.stdout.splitlines() if line.startswith("RC=")]
    assert rc_lines, out
    rc = int(rc_lines[-1].split("=", 1)[1])
    recorded = [line for line in calls.read_text(encoding="utf-8").splitlines() if line]
    return rc, recorded, out


@_needs_bash
def test_phase13_leaves_a_parked_iptables_zones_to_the_runlevel(tmp_path: Path) -> None:
    rc, calls, out = _run_zone_firewall(tmp_path, markers=("starting",))
    assert rc == 0, out
    assert calls == [], f"must not touch a service OpenRC is holding: {calls}\n{out}"
    assert "parked by OpenRC" in out


@_needs_bash
def test_phase13_does_nothing_when_openrc_already_started_it(tmp_path: Path) -> None:
    rc, calls, out = _run_zone_firewall(tmp_path, markers=("started",))
    assert rc == 0, out
    assert calls == [], out


@_needs_bash
def test_phase13_starts_an_idle_iptables_zones_once(tmp_path: Path) -> None:
    rc, calls, out = _run_zone_firewall(tmp_path)
    assert rc == 0, out
    assert calls == ["start_service_with_logging iptables-zones 120"], out


@_needs_bash
def test_phase13_never_zaps_a_service_another_openrc_run_took(tmp_path: Path) -> None:
    rc, calls, out = _run_zone_firewall(
        tmp_path, first_start_rc=1, first_start_parks=True
    )
    assert rc == 0, out
    assert calls == ["start_service_with_logging iptables-zones 120"], out
    assert not any("zap" in c for c in calls), out


@_needs_bash
def test_phase13_zaps_and_retries_only_an_unheld_failure(tmp_path: Path) -> None:
    rc, calls, out = _run_zone_firewall(tmp_path, first_start_rc=1)
    assert rc == 0, out
    assert calls == [
        "start_service_with_logging iptables-zones 120",
        "rc-service iptables-zones zap",
        "start_service_with_logging iptables-zones 120",
    ], out

    rc, calls, out = _run_zone_firewall(
        tmp_path / "again", first_start_rc=1, second_start_rc=1
    )
    assert rc == 1, out
    assert len(calls) == 3, out


@_needs_bash
@pytest.mark.parametrize(
    ("service", "capture", "expects_nodeps"),
    [
        ("gadnet", True, True),
        ("iptables-zones", True, True),
        ("redis", False, False),
        ("redis", True, False),
    ],
)
def test_stage2_service_start_flags_and_output(
    tmp_path: Path, service: str, capture: bool, expects_nodeps: bool
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls"
    fake = bin_dir / "rc-service"
    fake.write_text(
        "#!/bin/sh\n"
        f'echo "rc-service $*" >> "{calls.as_posix()}"\n'
        'echo "mock service output"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    capture_setup = "" if capture else "mktemp() { return 1; }\n"
    script = (
        'log() { echo "[$1] $2"; }\n'
        'info() { echo "[INFO] $*"; }\n'
        'warn() { echo "[WARN] $*"; }\n'
        'error() { echo "[ERROR] $*"; }\n'
        f"{capture_setup}"
        f"eval \"$(sed -n '/^start_service_with_logging() {{/,/^}}/p' '{_LOADER.as_posix()}')\"\n"
        f"start_service_with_logging {service} 5; echo RC=$?\n"
    )
    env = dict(os.environ, PATH=f"{bin_dir.as_posix()}:{os.environ.get('PATH', '')}")
    result = subprocess.run(
        [str(_BASH), "-euo", "pipefail", "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=env,
    )
    out = result.stdout + result.stderr
    assert "RC=0" in out, out
    recorded = calls.read_text(encoding="utf-8").splitlines()
    nodeps = " --nodeps" if expects_nodeps else ""
    assert recorded[0] == f"rc-service{nodeps} {service} start", (recorded, out)
    assert ("mock service output" in out) is capture
    assert ("starting without a service log" in out) is not capture
