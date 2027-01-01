from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
WRAPPER = REPO / "scripts/security/gadnet-priv.sh"
WORKER, ENFORCER = "gadnet-worker", "gadnet-enforcer"

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="POSIX sh required"
)


def _check(user: str | None, *args: str, mode: str = "enforce"):
    functions = WRAPPER.read_text(encoding="utf-8").split("\n# Dispatch\n")[0]
    script = functions + f"""
_gp_conf_value() {{ echo {mode}; }}
logger() {{ while [ "$1" != -- ]; do shift; done; echo "LOG $2"; }}
_check_split_account "$@"
echo RAN
"""
    env = {k: v for k, v in os.environ.items() if k != "DOAS_USER"}
    if user:
        env["DOAS_USER"] = user
    return subprocess.run(
        ["sh", "-c", script, "sh", *args], env=env, capture_output=True, text=True
    )


def _allowed(user: str | None, *args: str) -> bool:
    result = _check(user, *args)
    if result.returncode == 0:
        assert result.stdout == "RAN\n"
        return True
    assert "may not run" in result.stderr, result.stderr
    return False


@pytest.mark.parametrize(
    "args",
    [
        ("nft_apply",),
        ("nft_list", "table", "inet", "gadnet"),
        ("lbu_commit",),
        ("ip", "neigh", "show"),
        ("ip", "-6", "route"),
        ("hostapd_cli", "-i", "wlan0", "all_sta"),
        ("sysctl", "-n", "net.ipv4.ip_forward"),
        ("tc", "-s", "qdisc", "show"),
        ("ethtool", "-S", "eth0"),
        ("read", "/var/lib/dhcp/dhcpd.leases"),
        ("chown", "gadnet:gadnet", "/var/lib/gadnet/encrypted"),
        ("chmod", "2770", "/var/lib/gadnet/encrypted/users"),
    ],
)
@pytest.mark.parametrize("user", [WORKER, ENFORCER])
def test_both_accounts_keep_what_their_code_does(user, args):
    assert _allowed(user, *args)


@pytest.mark.parametrize(
    "args",
    [
        ("reboot",),
        ("poweroff",),
        ("fed_signer",),
        ("wireguard",),
        ("nightly_backup",),
        ("tls_capture", "eth0", "dual"),
        ("a_subcommand_added_later",),
        ("ip", "link", "set", "eth0", "down"),
        ("ip", "-4", "route", "add", "default"),
        ("hostapd_cli", "get_config"),
        ("sysctl", "-w", "net.ipv4.ip_forward=0"),
        ("tc", "qdisc", "del", "dev", "eth0", "root"),
        ("ethtool", "-s", "eth0", "autoneg", "off"),
        ("write", "/etc/gadnet/system.conf"),
        ("write", "/etc/gadnet/ca/root_ca.key"),
        ("write", "/etc/hostapd/hostapd.conf"),
        ("read", "/etc/hostapd/hostapd.conf"),
        ("read", "/etc/gadnet/ca/intermediate_ca.key"),
        ("move", "/tmp/x", "/etc/gadnet/system.conf"),
        ("move", "/etc/gadnet/system.conf", "/etc/dnsmasq.d/x.conf"),
        ("copy", "/etc/hostapd/hostapd.conf", "/etc/dnsmasq.d/x.conf"),
        ("chown", "gadnet:gadnet", "-R", "/etc/gadnet"),
        ("remove", "-f", "/etc/gadnet/ca/root_ca.crt"),
        ("kill", "1"),
        ("kill", "-9", "not-a-pid"),
    ],
)
@pytest.mark.parametrize("user", [WORKER, ENFORCER])
def test_neither_account_does_the_web_process_work(user, args):
    assert not _allowed(user, *args)
    assert _allowed("gadnet", *args)
    assert _allowed(None, *args)


def test_each_account_writes_its_own_files():
    crl = ("write", "/etc/gadnet/ca/intermediate_ca.crl")
    ledger = ("write", "/etc/gadnet/ca/certificates.json")
    keyset_install = (
        "release_keyset_install",
        "/var/lib/gadnet/updates/.k.json",
        "/var/lib/gadnet/updates/.k.sig",
    )
    legacy_keyset_write = (
        "move",
        "/etc/gadnet/release-keys/.a",
        "/etc/gadnet/release-keys/a",
    )
    rpz = ("move", "/var/tmp/.z", "/var/lib/unbound/rpz/z.rpz")
    rpz_owner = ("chown", "unbound:unbound", "-R", "/var/lib/unbound/rpz")
    for args in (crl, ledger, keyset_install):
        assert _allowed(WORKER, *args) and not _allowed(ENFORCER, *args)
    assert not _allowed(WORKER, *legacy_keyset_write)
    assert not _allowed(ENFORCER, *legacy_keyset_write)
    for args in (rpz, rpz_owner, ("write", "/etc/dnsmasq.conf")):
        assert _allowed(ENFORCER, *args) and not _allowed(WORKER, *args)


@pytest.mark.parametrize("mode", ["observe", "nonsense"])
def test_observe_runs_the_call_and_logs_one_clean_line(mode):
    result = _check(ENFORCER, "write", "/etc/gadnet/a\nLOG fake", mode=mode)
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        "LOG OBSERVE: gadnet-enforcer is not listed for: "
        "write /etc/gadnet/a?LOG fake\nRAN\n"
    )


def test_the_shipped_mode_is_observe():
    conf = (REPO / "config/system.conf").read_text(encoding="utf-8")
    assert '\nexport GADNET_PRIV_SPLIT_MODE="observe"\n' in conf
