import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "router/system/init.d/iptables-base"


def function(name):
    match = re.search(
        rf"^{name}\(\) \{{\n.*?^\}}",
        SCRIPT.read_text(encoding="utf-8"),
        re.MULTILINE | re.DOTALL,
    )
    assert match
    return match[0]


@pytest.mark.skipif(os.name == "nt", reason="OpenRC runtime containment on Linux")
def test_direct_server_boot_failure_contains_only_vpn_not_lan(tmp_path):
    (tmp_path / "server.json").write_text("{}")
    (tmp_path / "server-owned").touch()
    source = (
        function("_ib_restore_direct_vpn")
        .replace("/etc/gadnet/wireguard", str(tmp_path))
        .replace("/bin/sh /opt/gadnet/scripts/network/wireguard-launch.sh", "false")
    )
    result = shell(
        'eerror() { echo "$*"; }\nip() { echo contained-vpn; }\n'
        + source
        + "\n_ib_restore_direct_vpn\n"
    )
    assert result.returncode == 0
    assert "contained-vpn" in result.stdout
    assert "Direct VPN could not be restored" in result.stdout
    assert "/proc/sys" not in source


def shell(source):
    bash = (
        str(
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
            / "Git/bin/bash.exe"
        )
        if os.name == "nt"
        else shutil.which("bash")
    )
    if not bash:
        pytest.skip("bash not available")
    return subprocess.run(
        [bash, "-s"], input=source, text=True, capture_output=True, timeout=15
    )


@pytest.mark.parametrize("failed_routes", [False, True])
def test_guard_covers_both_families_and_exempts_only_known_local_bridges(failed_routes):
    result = shell(
        """
WAN_IFACE=eth0
ip() {
    case "$*" in
        '-o link show type bridge') printf '3: br-lan: <UP>\n4: custom-zone: <UP>\n5: br-uplink: <UP>\n' ;;
        '-o -4 route show default') printf 'default via 1.2.3.4 dev br-uplink\n' ;;
        '-o -6 route show default') : ;;
        *) return 1 ;;
    esac
}
nft() { cat; }
"""
        + ("ip() { return 1; }\n" if failed_routes else "")
        + function("_ib_guard_wireguard_output")
        + "\n_ib_guard_wireguard_output\n"
    )
    assert result.returncode == 0, result.stderr
    rules = result.stdout
    assert "add table inet gadnet_wg_boot" in rules
    assert "hook output priority -151" in rules
    assert 'oifname "lo" counter return' in rules
    assert "G_WG_BOOT_OUTPUT counter drop" in rules
    assert "br-uplink" not in rules
    assert "eth0" not in rules
    assert "established" not in rules
    assert ('oifname "custom-zone" counter return' in rules) is not failed_routes
    assert ('oifname "br-lan" counter return' in rules) is not failed_routes


def test_guard_installation_failure_aborts_start():
    result = shell("""
WAN_IFACE=eth0
ip() { :; }
nft() { cat >/dev/null; return 1; }
""" + function("_ib_guard_wireguard_output") + "\n_ib_guard_wireguard_output\n")
    assert result.returncode == 1
    start = function("start")
    assert start.index("_ib_guard_wireguard_output") < start.index("_ib_decide_engine")


@pytest.mark.parametrize("helper_rc", [0, 127])
def test_restore_failure_keeps_forwarding_disabled(tmp_path, helper_rc):
    policy = tmp_path / "policy.json"
    policy.write_text("{}")
    v4, v6 = tmp_path / "v4", tmp_path / "v6"
    v4.write_text("0\n")
    v6.write_text("0\n")
    source = function("_ib_restore_wireguard")
    source = source.replace("/etc/gadnet/wireguard/policy.json", policy.as_posix())
    source = source.replace("/proc/sys/net/ipv4/ip_forward", v4.as_posix())
    source = source.replace("/proc/sys/net/ipv6/conf/all/forwarding", v6.as_posix())
    source = source.replace(
        "/bin/sh /opt/gadnet/scripts/network/wireguard-launch.sh", "restore_helper"
    )
    result = shell(
        f"restore_helper() {{ return {helper_rc}; }}\neerror() {{ :; }}\n"
        + source
        + "\n_ib_restore_wireguard\n"
    )
    assert result.returncode == (0 if helper_rc == 0 else 1)
    assert v4.read_text().strip() == ("1" if helper_rc == 0 else "0")
    assert v6.read_text() == v4.read_text()


@pytest.mark.parametrize(
    "operation,allowed",
    [
        ("flush chain inet gadnet_wg_boot G_WG_BOOT_OUTPUT", True),
        ("flush chain inet gadnet_wg_boot OTHER", False),
        ("delete chain inet gadnet_wg_boot G_WG_BOOT_OUTPUT", False),
        ("add rule inet gadnet_wg_boot G_WG_BOOT_OUTPUT accept", False),
        ("flush table inet gadnet_wg_boot", False),
    ],
)
def test_privileged_boundary_only_allows_clearing_the_fixed_boot_guard(
    tmp_path, operation, allowed
):
    wrapper = ROOT / "scripts/security/gadnet-priv.sh"
    source = wrapper.read_text(encoding="utf-8")
    validator = re.search(r"NA_BAD=\$\(awk '.*?' \"\$NA_FILE\"\)", source, re.DOTALL)
    assert validator
    payload = tmp_path / "payload.nft"
    payload.write_text(operation + "\n")
    result = shell(
        f'NA_FILE="{payload.as_posix()}"\n' + validator[0] + '\nprintf "%s" "$NA_BAD"\n'
    )
    assert result.returncode == 0, result.stderr
    assert (result.stdout == "") is allowed
