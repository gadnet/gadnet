from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = (
    Path(__file__).resolve().parents[3] / "router/scripts/network/setup-ap-control.sh"
)


def _function(name: str) -> str:
    match = re.search(
        rf"^{name}\(\) \{{\n.*?^\}}", SCRIPT.read_text(), re.MULTILINE | re.DOTALL
    )
    assert match, name
    return match.group(0)


def _run(body: str, tmp_path: Path, **values: str) -> subprocess.CompletedProcess:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(exist_ok=True)
    service = fake_bin / "rc-service"
    service.write_text("#!/bin/sh\nexit 0\n")
    service.chmod(0o755)
    return subprocess.run(
        ["sh", "-c", body],
        env={
            **os.environ,
            "CASE_ROOT": str(tmp_path),
            "PATH": str(fake_bin) + os.pathsep + os.environ["PATH"],
            **values,
        },
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )


@pytest.mark.parametrize("failure", ["hostapd", "legacy-dns", "dns-ready", "none"])
def test_stop_propagates_unconfirmed_daemon_or_dns(tmp_path, failure):
    harness = r"""
set -eu
log() { :; }
error() { printf '%s\n' "$1" >&2; }
kill() { return 1; }
pkill() { return 1; }
pgrep() { return 0; }
sleep() { :; }
nslookup() { [ "$FAILURE" != dns-ready ]; }
host() { [ "$FAILURE" != dns-ready ]; }
cleanup_interface() { :; }
cleanup_firewall() { :; }
_stop_setup_daemon() {
    case "$1:$FAILURE" in hostapd:hostapd|dnsmasq:legacy-dns) return 1;; esac
    return 0
}
HOSTAPD_PID="$CASE_ROOT/hostapd.pid"
HOSTAPD_CONFIG="$CASE_ROOT/hostapd.conf"
DNSMASQ_PID="$CASE_ROOT/legacy.pid"
""" + _function("stop_ap") + "\nstop_ap\n"
    result = _run(harness, tmp_path, FAILURE=failure)
    assert result.returncode == (0 if failure == "none" else 1), result.stderr


@pytest.mark.parametrize(
    ("discovery", "code", "state"),
    [("echo 21", 0, "running\n"), (":", 0, "stopped\n"), ("return 2", 1, "")],
)
def test_probe_reports_only_confirmed_setup_daemon_state(
    tmp_path, discovery, code, state
):
    harness = "\n".join(
        (
            "set -eu",
            "HOSTAPD_CONFIG=/etc/setup.conf",
            f"_setup_daemon_pids() {{ {discovery}; }}",
            _function("is_ap_running"),
            _function("probe_ap"),
            "probe_ap",
        )
    )
    result = _run(harness, tmp_path)
    assert (result.returncode, result.stdout) == (code, state)


@pytest.mark.parametrize(
    ("daemon", "target", "argv", "matches"),
    [
        ("hostapd", "/etc/setup[1].conf", ["-B", "/etc/setup[1].conf"], True),
        ("hostapd", "/etc/setup[1].conf", ["/etc/setup1.conf"], False),
        ("hostapd", "/etc/setup.conf", ["/etc/setup.conf.other"], False),
        ("hostapd", "/etc/setup.conf", ["/etc/hostapd-main.conf"], False),
        ("dnsmasq", "/run/setup.pid", ["--pid-file=/run/setup.pid"], True),
        ("dnsmasq", "/run/setup.pid", ["-x", "/run/setup.pid"], True),
        ("dnsmasq", "/run/setup.pid", ["--pid-file", "/run/setup.pid"], True),
        ("dnsmasq", "/run/setup.pid", ["--pid-file=/run/unified.pid"], False),
        ("dnsmasq", "/run/setup.pid", ["--conf-file", "/run/setup.pid"], False),
    ],
)
def test_discovery_matches_exact_instance_arguments(
    tmp_path, daemon, target, argv, matches
):
    proc = tmp_path / "proc" / "21"
    proc.mkdir(parents=True)
    (proc / "comm").write_text(daemon + "\n")
    (proc / "cmdline").write_bytes(
        b"\0".join(s.encode() for s in [daemon, *argv]) + b"\0"
    )
    discover = _function("_setup_daemon_pids").replace(
        "/proc/", str(tmp_path / "proc") + "/"
    )
    harness = (
        'pgrep() { printf "21\\n"; }\n'
        + _function("_setup_daemon_args_match")
        + "\n"
        + discover
        + '\n_setup_daemon_pids "$DAEMON" "$TARGET"\n'
    )
    result = _run(harness, tmp_path, DAEMON=daemon, TARGET=target)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ("21\n" if matches else "")


@pytest.mark.parametrize(
    "failure", ["pgrep", "bad-pid", "group-pid", "init-pid", "empty-args", "read-error"]
)
def test_discovery_refuses_unknown_process_state(tmp_path, failure):
    proc = tmp_path / "proc" / "21"
    proc.mkdir(parents=True)
    (proc / "comm").write_text("hostapd\n")
    if failure == "read-error":
        (proc / "cmdline").mkdir()
    else:
        (proc / "cmdline").write_bytes(
            b"" if failure == "empty-args" else b"hostapd\0/etc/setup.conf\0"
        )
    pgrep = {
        "pgrep": "return 2",
        "bad-pid": "echo bad",
        "group-pid": "echo 0",
        "init-pid": "echo 1",
    }.get(failure, "echo 21")
    discover = _function("_setup_daemon_pids").replace(
        "/proc/", str(tmp_path / "proc") + "/"
    )
    harness = (
        f"pgrep() {{ {pgrep}; }}\n"
        + _function("_setup_daemon_args_match")
        + "\n"
        + discover
        + "\n_setup_daemon_pids hostapd /etc/setup.conf\n"
    )
    assert _run(harness, tmp_path).returncode == 2


@pytest.mark.parametrize("mode", ["gone", "stubborn", "probe-error", "no-process"])
def test_daemon_stop_confirms_exit_before_removing_pidfile(tmp_path, mode):
    pidfile = tmp_path / "hostapd.pid"
    pidfile.write_text("-1\n")
    (tmp_path / "count").write_text("0")
    harness = (
        r"""
error() { printf '%s\n' "$1" >&2; }
sleep() { :; }
kill() { printf '%s\n' "$*" >> "$CASE_ROOT/signals"; return 1; }
_setup_daemon_pids() {
    local count
    count=$(cat "$CASE_ROOT/count")
    printf '%s\n' "$((count + 1))" > "$CASE_ROOT/count"
    case "$MODE:$count" in
        probe-error:*) return 2 ;;
        no-process:*) return 0 ;;
        gone:0|stubborn:*) printf '21\n' ;;
    esac
    return 0
}
"""
        + _function("_stop_setup_daemon")
        + '\n_stop_setup_daemon hostapd /etc/setup.conf "$CASE_ROOT/hostapd.pid"\n'
    )
    result = _run(harness, tmp_path, MODE=mode)
    success = mode in ("gone", "no-process")
    assert result.returncode == (0 if success else 1), result.stderr
    assert pidfile.exists() is not success
    signals = tmp_path / "signals"
    if signals.exists():
        assert signals.read_text().splitlines() == (
            ["-TERM 21", "-KILL 21"] if mode == "stubborn" else ["-TERM 21"]
        )
    else:
        assert mode in ("probe-error", "no-process")


@pytest.mark.parametrize("daemon", ["hostapd", "dnsmasq"])
def test_live_pidfile_with_unconfirmed_instance_is_not_discarded(tmp_path, daemon):
    proc = tmp_path / "proc" / "21"
    proc.mkdir(parents=True)
    (proc / "comm").write_text(daemon + "\n")
    (tmp_path / "instance.pid").write_text("21\n")
    stop = _function("_stop_setup_daemon").replace(
        "/proc/", str(tmp_path / "proc") + "/"
    )
    harness = (
        r"""
error() { :; }
_setup_daemon_pids() { return 0; }
kill() { echo unexpected-signal; }
sleep() { :; }
"""
        + stop
        + '\n_stop_setup_daemon "$DAEMON" /etc/setup.conf "$CASE_ROOT/instance.pid"\n'
    )
    result = _run(harness, tmp_path, DAEMON=daemon)
    assert result.returncode == 1
    assert result.stdout == ""
    assert (tmp_path / "instance.pid").is_file()
