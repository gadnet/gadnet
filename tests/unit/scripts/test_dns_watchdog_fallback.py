import shutil
import subprocess
from pathlib import Path

import pytest

_WATCHDOG = (
    Path(__file__).resolve().parents[3]
    / "router/scripts/network/gadnet-dns-watchdog.sh"
)
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs Bash")


def _function(name: str) -> str:
    code = _WATCHDOG.read_text(encoding="utf-8")
    signature = f"{name}() {{"
    return signature + code.split(signature, 1)[1].split("\n}\n", 1)[0] + "\n}\n"


def test_watchdog_retries_failed_reload_and_withdraws_servers(tmp_path: Path) -> None:
    script = _function("publish_fallback_servers") + r"""
fixture_dir="$1"
DNSMASQ_FALLBACK="$fixture_dir/fallback.servers"
DNSMASQ_CONF="$fixture_dir/dnsmasq.conf"
LOCKFILE="$fixture_dir/run.lock"
printf 'servers-file=%s\n' "$DNSMASQ_FALLBACK" > "$DNSMASQ_CONF"
log_message() { :; }
rc-service() {
    printf '%s\n' "$*" >> "$fixture_dir/calls"
    if [[ "$*" = 'dnsmasq reload' && ! -f "$fixture_dir/failed" ]]; then
        touch "$fixture_dir/failed"
        return 1
    fi
}
desired=$'server=192.0.2.9\nserver=192.0.2.10\n'
if publish_fallback_servers "$desired"; then exit 9; fi
[[ ! -e "$fixture_dir/fallback-signalled" ]]
publish_fallback_servers "$desired"
publish_fallback_servers "$desired"
publish_fallback_servers ''
publish_fallback_servers ''
[[ -f "$DNSMASQ_FALLBACK" && ! -s "$DNSMASQ_FALLBACK" ]]
"""
    proc = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script, "fixture", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert (tmp_path / "calls").read_text().splitlines() == [
        "dnsmasq reload",
        "dnsmasq reload",
        "unbound-resolver restart",
        "dnsmasq reload",
    ]


@pytest.mark.parametrize(
    ("answers", "healthy"), [("", False), ("noise", False), ("203.0.113.8", True)]
)
def test_watchdog_requires_an_address_even_when_dig_exits_zero(
    answers: str, healthy: bool
) -> None:
    probe = _function("check_unbound") + r"""
RESOLVER_PORT=5354
pgrep() { return 0; }
log_message() { :; }
answers="$1"
dig() { printf '%s\n' "$answers"; }
check_unbound
"""
    result = subprocess.run(
        ["bash", "-c", probe, "fixture", answers], timeout=10, check=False
    )
    assert (result.returncode == 0) is healthy


@pytest.mark.parametrize(
    ("first_answer", "second_answer", "second_exit", "label", "attempts"),
    [
        ("127.0.0.1", "", 0, "responded", 1),
        ("", "127.0.0.1", 0, "responded", 2),
        ("", "", 0, "no_response", 2),
        ("", "127.0.0.2", 0, "no_response", 2),
        ("", "127.0.0.1", 1, "no_response", 2),
    ],
)
def test_front_probe_requires_loopback_address_and_retries(
    tmp_path, first_answer, second_answer, second_exit, label, attempts
):
    script = _function("check_front") + r"""
FRONT_IP=192.0.2.1
FRONT_PORT=5335
tries="$1/tries"
first_answer="$2"
second_answer="$3"
second_exit="$4"
sleep() { :; }
dig() {
    [[ "$*" = '-r @192.0.2.1 -p 5335 localhost. A +short +time=3 +tries=2' ]] || return 9
    if [ ! -e "$tries" ]; then
        printf '1\n' > "$tries"
        printf '%s\n' "$first_answer"
    else
        printf '2\n' > "$tries"
        printf '%s\n' "$second_answer"
        return "$second_exit"
    fi
}
check_front || :
printf '%s %s\n' "$WD_FRONT_PROBE" "$(cat "$tries")"
"""
    proc = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            script,
            "fixture",
            str(tmp_path),
            first_answer,
            second_answer,
            str(second_exit),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.stdout.strip() == f"{label} {attempts}"


@pytest.mark.parametrize(
    ("retarget_rc", "had_marker", "responds", "action", "marker"),
    [
        (0, False, False, "fell_back", "present"),
        (3, False, False, "partial_fail_open", "present"),
        (1, False, False, "retarget_failed", "absent"),
        (2, False, False, "withdrawn", "absent"),
        (0, True, True, "restored", "absent"),
        (3, True, True, "retarget_failed", "present"),
    ],
)
def test_watchdog_record_keeps_partial_or_failed_redirects_distinct(
    tmp_path, retarget_rc, had_marker, responds, action, marker
):
    script = _function("watch_front") + _function("record_watchdog_status") + r"""
FRONT_FAILOPEN_MARK="$1/marker"
DNS_WATCHDOG_STATUS="$1/status"
FRONT_IP=192.0.2.1
FRONT_PORT=5335
WD_FRONT_ACTION=none
WD_FRONT_PROBE=not_probed
WD_RESOLVER_PROBE=responded
log_message() { :; }
sleep() { :; }
rc-service() { :; }
front_redirect_active() { return 0; }
check_front() {
    if [ "$responds" = yes ]; then WD_FRONT_PROBE=responded; return 0; fi
    WD_FRONT_PROBE=no_response
    return 1
}
publish_front_failopen_marker() { touch "$FRONT_FAILOPEN_MARK"; }
retarget_rc="$2"
retarget_front_rules() { return "$retarget_rc"; }
responds="$4"
if [ "$3" = yes ]; then touch "$FRONT_FAILOPEN_MARK"; fi
trap 'record_watchdog_status "$?"' EXIT
watch_front
"""
    proc = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            script,
            "fixture",
            str(tmp_path),
            str(retarget_rc),
            "yes" if had_marker else "no",
            "yes" if responds else "no",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    record = (tmp_path / "status").read_text().split()
    assert record[2:] == [
        "completed",
        "responded" if responds else "no_response",
        "responded",
        action,
        marker,
    ]


@pytest.mark.parametrize(
    ("closure", "action", "entry"),
    [
        ("restored", "restored", "fell_back"),
        ("withdrawn", "withdrawn", "partial_fail_open"),
        ("marker_cleared", "none", "fell_back"),
    ],
)
def test_watchdog_retains_an_incident_through_healthy_runs(
    tmp_path, closure, action, entry
):
    script = _function("record_watchdog_incident") + r"""
DNS_WATCHDOG_INCIDENT="$1/incident"
FRONT_FAILOPEN_MARK="$1/marker"
date() { printf '%s\n' "$now"; }
now=1764000000
touch "$FRONT_FAILOPEN_MARK"
WD_FRONT_ACTION="$4"
record_watchdog_incident
[[ "$(cat "$DNS_WATCHDOG_INCIDENT")" = "1 1764000000 $4 0 open" ]]
now=1764000020
WD_FRONT_ACTION=retarget_failed
record_watchdog_incident
[[ "$(cat "$DNS_WATCHDOG_INCIDENT")" = "1 1764000000 $4 0 open" ]]
rm "$FRONT_FAILOPEN_MARK"
now=1764000036
WD_FRONT_ACTION="$3"
record_watchdog_incident
[[ "$(cat "$DNS_WATCHDOG_INCIDENT")" = "1 1764000000 $4 1764000036 $2" ]]
now=1764000060
WD_FRONT_ACTION=none
record_watchdog_incident
[[ "$(cat "$DNS_WATCHDOG_INCIDENT")" = "1 1764000000 $4 1764000036 $2" ]]
now=1764000080
WD_FRONT_ACTION=partial_fail_open
record_watchdog_incident
[[ "$(cat "$DNS_WATCHDOG_INCIDENT")" = "1 1764000080 partial_fail_open 0 open" ]]
"""
    proc = subprocess.run(
        [
            "bash",
            "-euo",
            "pipefail",
            "-c",
            script,
            "fixture",
            str(tmp_path),
            closure,
            action,
            entry,
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
