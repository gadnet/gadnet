from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RESTART_SCRIPT = _REPO_ROOT / "router" / "scripts" / "service" / "gadnet-restart.sh"


def _script_text() -> str:
    return _RESTART_SCRIPT.read_text(encoding="utf-8", errors="replace")


def _line_of(pattern: str, text: str, *, flags: int = 0) -> int:
    match = re.search(pattern, text, flags)
    if match is None:
        return -1
    return text.count("\n", 0, match.start()) + 1


def test_restart_script_exists() -> None:
    assert _RESTART_SCRIPT.is_file(), f"missing {_RESTART_SCRIPT}"


def test_iptables_base_flush_precedes_gadnet_start() -> None:
    text = _script_text()

    flush_line = _line_of(
        r"^\s*(?:if\s+)?/sbin/rc-service\s+--nodeps\s+iptables-base\s+restart",
        text,
        flags=re.MULTILINE,
    )
    start_line = _line_of(
        r"^\s*/sbin/rc-service\s+gadnet\s+start", text, flags=re.MULTILINE
    )

    assert flush_line != -1, (
        "no `rc-service --nodeps iptables-base restart` found — the post-admin "
        "flush that clears pre-admin REJECTs is gone"
    )
    assert start_line != -1, "no `rc-service gadnet start` found in the restart script"
    assert flush_line < start_line, (
        f"iptables-base flush is at line {flush_line} but gadnet start is at line "
        f"{start_line}: the flush runs AFTER the app installs its zone matrix and "
        "erases every FORWARD -> ZONE_* dispatch (see this module's docstring). "
        "Move the flush ahead of the start."
    )


def test_permit_state_gates_the_success_verdict() -> None:
    text = _script_text()
    assert re.search(r"permit_cleared", text), (
        "the success criteria do not consider whether the boot-window permit "
        "was cleared — a restart can again report success with FORWARD wide open"
    )
    assert re.search(
        r"\[\s*\$\{permit_cleared:-0\}\s*-eq\s*0\s*\]\s*&&\s*all_ready=0", text
    ), "permit_cleared is set but never folded into all_ready"


def _function(name: str) -> str:
    match = re.search(
        rf"^{name}\(\) \{{\n.*?^\}}", _script_text(), re.MULTILINE | re.DOTALL
    )
    assert match, name
    return match.group()


def _run_shell(script: str, *values: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["sh", "-c", script, "restart-test", *values],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    ("redis_ready", "reset", "reply", "expected"),
    [
        ("1", "1", '{"ready":true,"timestamp":"1970-01-01T00:00:11+00:00"}', 0),
        ("0", "1", '{"ready":true,"timestamp":"1970-01-01T00:00:11+00:00"}', 1),
        ("1", "0", '{"ready":true,"timestamp":"1970-01-01T00:00:11+00:00"}', 1),
        ("1", "1", '{"ready":true,"timestamp":"1970-01-01T00:00:09+00:00"}', 1),
        ("1", "1", '{"ready":false,"timestamp":"1970-01-01T00:00:11+00:00"}', 1),
        ("1", "1", "NOAUTH Authentication required.", 1),
        ("1", "1", "(nil)", 1),
    ],
)
def test_zone_gate_requires_fresh_confirmed_readiness(
    redis_ready, reset, reply, expected
):
    script = (
        'setup_done=1\nsetup_state_known=1\nredis_ready="$1"\nzone_readiness_reset="$2"\n'
        "zone_readiness_not_before=10\n"
        'fake_reply="$3"\n_restart_redis() { printf "%s" "$fake_reply"; }\n'
        "log_msg() { :; }\nsleep() { :; }\n"
        + _function("_wait_for_zone_readiness")
        + "\n_wait_for_zone_readiness"
    )
    result = _run_shell(script, redis_ready, reset, reply)
    assert result.returncode == expected, result.stderr


@pytest.mark.parametrize(("known", "expected"), [("0", 1), ("1", 0)])
def test_only_confirmed_pre_admin_can_skip_zone_gate(known, expected):
    script = (
        'setup_done=0\nsetup_state_known="$1"\nlog_msg() { :; }\n'
        + _function("_wait_for_zone_readiness")
        + "\n_wait_for_zone_readiness"
    )
    assert _run_shell(script, known).returncode == expected


@pytest.mark.parametrize(
    ("process_rc", "reply", "redis_rc", "expected"),
    [
        ("1", "1", "0", 0),
        ("1", "0", "0", 0),
        ("0", "1", "0", 1),
        ("1", "ERR", "0", 1),
        ("1", "1", "1", 1),
    ],
)
def test_previous_zone_marker_reset_needs_stop_and_ack(
    process_rc, reply, redis_rc, expected
):
    script = (
        'fake_process_rc="$1"\nfake_reply="$2"\nredis_rc="$3"\n'
        'pgrep() { return "$fake_process_rc"; }\n_resolve_redis_pw() { :; }\n'
        '_restart_redis() { printf "%s" "$fake_reply"; return "$redis_rc"; }\n'
        + _function("_reset_zone_readiness")
        + "\n_reset_zone_readiness"
    )
    result = _run_shell(script, process_rc, reply, redis_rc)
    assert result.returncode == expected, result.stderr


def _permit_phase() -> str:
    text = _script_text()
    phase = text[text.index("# PHASE 7 owns permits") :]
    return phase[: phase.index("# Final status")]


@pytest.mark.parametrize("ready", ["0", "1"])
def test_permit_teardown_runs_after_zones_are_confirmed_ready(ready):
    text = _script_text()
    assert text.index('log_msg "PHASE 6E:') < text.index('log_msg "PHASE 7:')
    result = _run_shell(
        'zones_ready="$1"\nsetup_done=1\n'
        "log_msg() { :; }\n"
        '_gr_remove_restart_permits() { printf "%s\\n" "$1"; }\n'
        + _permit_phase()
        + '\nexit "$((1 - permit_cleared))"',
        ready,
    )
    assert result.returncode == 1 - int(ready), result.stderr
    assert result.stdout == ("1\n" if ready == "1" else "")


def _permit_functions() -> str:
    chains = next(
        line
        for line in _script_text().splitlines()
        if line.startswith("_GR_PERMIT_CHAINS=")
    )
    return "\n".join(
        [
            chains,
            _function("_gr_nft_matching"),
            _function("_gr_nft_delete"),
            _function("_gr_remove_restart_permits"),
        ]
    )


def test_permit_listing_error_is_not_evidence_of_removal():
    script = (
        "nft() { return 2; }\n" + _permit_functions() + "\n_gr_remove_restart_permits 1"
    )
    assert _run_shell(script).returncode == 1


@pytest.mark.parametrize(("setup_done", "expected"), [("0", 0), ("1", 1)])
def test_nft_checks_api_permits_but_only_deletes_shell_rules(
    tmp_path, setup_done, expected
):
    state = tmp_path / "nft"
    script = r"""
        state=$1
        nft() {
            case "$*" in
                '-a list table inet gadnet')
                    printf 'chain GADNET_BASE_FORWARD {\n'
                    if [ ! -f "$state" ]; then
                        handle=7
                        [ ! -f "$state.changed" ] || handle=8
                        printf 'counter accept comment "gadnet:post_admin:boot_window_permit" # handle %s\n' "$handle"
                    fi
                    printf '}\nchain GADNET_SETUP_AP_FORWARD_LATE_lanpermit {\n'
                    printf 'counter accept comment "gadnet:setup_ap:lan_permissive" # handle 11\n}\n'
                    ;;
                '-f -')
                    commands=$(cat)
                    if [ "$commands" = 'delete rule inet gadnet GADNET_BASE_FORWARD handle 7' ]; then
                        touch "$state.changed"
                        return 1
                    fi
                    [ "$commands" = 'delete rule inet gadnet GADNET_BASE_FORWARD handle 8' ] || return 1
                    touch "$state" ;;
                *) return 99 ;;
            esac
        }
        """ + _permit_functions() + '\n_gr_remove_restart_permits "$2"'
    result = _run_shell(script, str(state), setup_done)
    assert result.returncode == expected, result.stderr
    assert state.is_file()


@pytest.mark.parametrize(("ready", "cleared"), [("0", "0"), ("1", "0")])
def test_responsive_api_does_not_override_failed_firewall_gate(
    tmp_path, ready, cleared
):
    text = _script_text()
    verdict = text[text.index("# Final status — require ALL checks to pass") :]
    verdict = verdict.replace("/var/log/gadnet/stderr.log", str(tmp_path / "absent"))
    script = (
        'zones_ready="$1"\npermit_cleared="$2"\nhealth_passed=1\ngadnet_start_rc=0\n'
        "dns_ready=1\nredis_ready=1\ncerts_ready=1\nhealth_fully_ready=1\n"
        'log_msg() { printf "%s\\n" "$*"; }\n' + verdict
    )
    result = _run_shell(script, ready, cleared)
    assert result.returncode == 1, result.stderr
    assert "RESTART COMPLETED WITH ISSUES" in result.stdout
