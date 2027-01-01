from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from api.network.netfilter import names

_ROOT = Path(__file__).resolve().parents[3]
_ZONES = _ROOT / "router" / "system" / "init.d" / "iptables-zones"
_WATCHDOG = _ROOT / "router" / "scripts" / "network" / "gadnet-dns-watchdog.sh"
_SKELETON = _ROOT / "router" / "system" / "nftables" / "gadnet.nft"
_CHECK = _ROOT / "scripts" / "dev" / "nft-a2-container-check.sh"
_CHECKS_IN = _ROOT / "scripts" / "dev" / "nft-a2-checks.sh"

_TOUCHED = [
    _ZONES,
    _WATCHDOG,
    _CHECK,
    _CHECKS_IN,
    _ROOT / "router" / "scripts" / "service" / "gadnet-restart.sh",
    _ROOT / "scripts" / "security" / "gadnet-priv.sh",
    _ROOT / "router" / "scripts" / "network" / "setup-ap-control.sh",
    _ROOT / "router" / "scripts" / "maintenance" / "gadnet-verify-zone-enforcement.sh",
    _ROOT / "router" / "scripts" / "validation" / "diagnose-captive-lan.sh",
    _ROOT / "router" / "system" / "init.d" / "gadnet-boot-progress",
    _ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "network"
    / "iptables-snapshot.sh",
]


def _zones_text() -> str:
    return _ZONES.read_text(encoding="utf-8")


def test_zones_writes_only_the_chains_the_contract_gives_it() -> None:
    text = _zones_text()
    written = set(
        re.findall(r"(?:flush chain|_zn_rule) (?:inet gadnet )?(GADNET_[A-Z_]+)", text)
    )
    owned = {
        names.ZONES_INPUT,
        names.ZONES_FORWARD,
        names.ZONES_FORWARD_LATE,
        names.ZONES_PREROUTING,
        names.ZONES_POSTROUTING,
    }
    assert written, "no nft chain writes found in iptables-zones"
    assert (
        written <= owned
    ), f"iptables-zones writes chains it does not own: {written - owned}"
    flushed = set(re.findall(r"flush chain inet gadnet (GADNET_[A-Z_]+)", text))
    assert flushed == owned


def test_owned_chains_are_declared_and_dispatched_by_the_skeleton() -> None:
    skel = _SKELETON.read_text(encoding="utf-8")
    for chain in (names.ZONES_INPUT, names.ZONES_FORWARD, names.ZONES_FORWARD_LATE):
        assert f"add chain inet gadnet {chain}\n" in skel
        assert re.search(
            rf"^add rule inet gadnet (input|forward) jump {chain}$", skel, re.MULTILINE
        )


def test_late_permit_chain_runs_after_base_and_right_before_log_drop() -> None:
    order = list(names.FORWARD_DISPATCH)
    late = order.index(names.ZONES_FORWARD_LATE)
    assert late > order.index(names.BASE_RULES_FORWARD)
    assert late > order.index(names.FW_FORWARD_POST)
    assert order[-1] == names.LOG_FORWARD_DROP
    assert re.search(
        r'_zn_rule GADNET_ZONES_FORWARD_LATE "meta nfproto ipv4 iifname \$_zn_lan .*setup_mode:lan_permissive',
        _zones_text(),
    )


def test_setup_mode_tags_are_present_in_nft_render() -> None:
    text = _zones_text()
    nft_part = text.split("_zones_nft_render() {", 1)[1].split("\n}\n", 1)[0]
    nft = set(re.findall(r'comment \\"(gadnet:setup_mode:[a-z_]+)\\"', nft_part))
    assert nft == {
        "gadnet:setup_mode:dns_dnat",
        "gadnet:setup_mode:gw_accept",
        "gadnet:setup_mode:fwd_reject",
        "gadnet:setup_mode:lan_permissive",
    }


def test_zones_start_uses_pure_nftables() -> None:
    start = _zones_text().split("\nstart() {", 1)[1].split("\n}\n", 1)[0]
    assert "_zones_nft_apply" in start
    assert "cleanup_zone_input_rules" not in start
    assert "iptables -I FORWARD" not in start


def test_nft_zone_dns_fallback_uses_the_validated_zone_bridge() -> None:
    text = _zones_text().split("_zones_nft_render() {", 1)[1].split("\n}\n", 1)[0]
    assert '_zn_dns_zone_bridge_ok "$_zn_ingress"' in text
    assert (
        'iifname \\"$_zn_ingress\\" ip saddr $_zn_sub ip daddr != $_zn_br $_zn_proto dport 53'
        in text
    )


def test_zones_preserve_the_physical_wan_before_switching_to_l3() -> None:
    start = _zones_text().split("\nstart() {", 1)[1].split("\n}\n", 1)[0]
    assert start.index('WAN_RAW_IFACE="$WAN_IFACE"') < start.index(
        'WAN_IFACE="$WAN_L3_IFACE"'
    )


def test_touched_scripts_have_no_crlf() -> None:
    for path in _TOUCHED:
        assert b"\r" not in path.read_bytes(), path


@pytest.fixture
def watchdog_library(tmp_path: Path) -> Path:
    lib = tmp_path / "wd.sh"
    lib.write_text(
        _WATCHDOG.read_text(encoding="utf-8").split("\nLOCKFILE=", 1)[0],
        encoding="utf-8",
    )
    return lib


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash") or not shutil.which("sed"),
    reason="bash + sed required",
)
def test_watchdog_swap_moves_only_tagged_front_targets(watchdog_library: Path) -> None:
    listing = (
        "table inet gadnet { # handle 1\n"
        "\tchain GADNET_DNS_DNAT { # handle 4\n"
        '\t\tudp dport 53 counter packets 3 bytes 180 dnat ip to 192.168.1.1:5335 comment "gadnet:dns_policy_front" # handle 9\n'
        '\t\tudp dport 53 counter packets 0 bytes 0 dnat ip6 to [fd00::1]:5335 comment "F16.C1 force-router-dns v6" # handle 10\n'
        '\t\tudp dport 53 counter packets 0 bytes 0 dnat ip to 192.168.1.1:53350 comment "gadnet:dns_policy_front" # handle 11\n'
        '\t\tudp dport 5335 counter packets 0 bytes 0 dnat ip to 192.168.1.1:5335 comment "other" # handle 12\n'
        "\t}\n}\n"
    )
    out = subprocess.run(
        [
            "bash",
            "-c",
            f'. "{watchdog_library}"; FRONT_IP=192.168.1.1; nft_retarget_commands 5335 53',
        ],
        input=listing,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout.splitlines()
    assert len(out) == 2
    assert out[0].startswith("replace rule inet gadnet GADNET_DNS_DNAT handle 9 ")
    assert "dnat ip to 192.168.1.1:53 comment" in out[0]
    assert "packets 3 bytes 180" in out[0]
    assert out[1].startswith("replace rule inet gadnet GADNET_DNS_DNAT handle 10 ")
    assert "dnat ip6 to [fd00::1]:53 comment" in out[1]


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash"), reason="Linux Bash required"
)
@pytest.mark.parametrize("backend", ["nftables"])
@pytest.mark.parametrize(
    ("policy_present", "enabled", "write_error", "writes", "keep_marker"),
    [
        (False, True, "", False, False),
        (True, False, "", False, False),
        (True, True, "ipv4", True, True),
        (True, True, "", True, False),
        (True, True, "already-restored", False, False),
    ],
)
def test_watchdog_only_restores_active_policy(
    tmp_path,
    watchdog_library,
    backend,
    policy_present,
    enabled,
    write_error,
    writes,
    keep_marker,
):
    marker = tmp_path / "failopen"
    marker.touch()
    applied = tmp_path / "applied"
    tag = "gadnet:dns_policy_front" if policy_present else "F16.C1 force-router-dns"
    port = 5335 if write_error == "already-restored" else 53
    listing = (
        f'udp dport 53 counter dnat ip to 192.168.1.1:{port} comment "{tag}" # handle 8'
    )
    subprocess.run(
        [
            "bash",
            "-c",
            """
. "$1"
FRONT_FAILOPEN_MARK=$2
FRONT_IP=192.168.1.1
FRONT_PORT=5335
DNS_POLICY_FRONT_ENABLED=$3
check_front() { return 0; }
log_message() { :; }
nft() {
    if [ "$1" = -a ]; then printf '%s\n' "$LISTING"; else capture; fi
}
capture() { cat > "$APPLIED"; return "$WRITE_STATUS"; }
watch_front
""",
            "bash",
            str(watchdog_library),
            str(marker),
            str(enabled).lower(),
        ],
        env={
            **os.environ,
            "BACKEND": backend,
            "LISTING": listing,
            "APPLIED": str(applied),
            "WRITE_STATUS": str(int(write_error == "ipv4")),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    assert marker.exists() is keep_marker
    assert applied.exists() is writes
    if writes:
        transaction = applied.read_text(encoding="utf-8")
        assert "192.168.1.1:5335" in transaction


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash"), reason="Linux Bash required"
)
def test_watchdog_requires_private_lock_path(
    tmp_path: Path, watchdog_library: Path
) -> None:
    subprocess.run(
        [
            "bash",
            "-c",
            """
. "$1"
state="$2/private"
# Simulate root ownership while still testing the real directory modes.
stat() { printf '0:%s\\n' "$(command stat -c '%a' "$3")"; }
prepare_watchdog_lock "$state/run.lock"
[ "$(command stat -c '%a' "$state")" = 700 ]
chmod 755 "$state"
if prepare_watchdog_lock "$state/run.lock"; then exit 1; fi
chmod 700 "$state"
ln -s "$state" "$2/link"
if prepare_watchdog_lock "$2/link/run.lock"; then exit 1; fi
mkdir "$state/run.lock"
if prepare_watchdog_lock "$state/run.lock"; then exit 1; fi
""",
            "bash",
            str(watchdog_library),
            str(tmp_path),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash"), reason="Linux Bash required"
)
def test_watchdog_publishes_readable_failopen_marker(
    tmp_path: Path, watchdog_library: Path
) -> None:
    state = tmp_path / "private"
    state.mkdir(mode=0o700)
    marker = tmp_path / "failopen"
    marker.write_text("previous", encoding="utf-8")
    subprocess.run(
        [
            "bash",
            "-c",
            '. "$1"; LOCKFILE="$2/run.lock"; FRONT_FAILOPEN_MARK=$3; publish_front_failopen_marker',
            "bash",
            str(watchdog_library),
            str(state),
            str(marker),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n", marker.read_text())
    assert marker.stat().st_mode & 0o777 == 0o644
    assert list(state.iterdir()) == []


def _docker_ready() -> bool:
    if not shutil.which("docker") or not shutil.which("sh"):
        return False
    try:
        return (
            subprocess.run(
                ["docker", "info"], capture_output=True, timeout=20, check=False
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


@pytest.mark.e2e
@pytest.mark.slow
def test_container_checks() -> None:
    if not _docker_ready():
        pytest.skip("docker not available")
    proc = subprocess.run(
        ["sh", str(_CHECK)],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-6000:] + proc.stderr[-2000:]
    assert ", 0 failure(s)" in proc.stdout
