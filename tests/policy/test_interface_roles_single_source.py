from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"
CONFIG = REPO / "config"
RESOLVER = SCRIPTS / "lib" / "interface-roles.sh"
SYSTEM_CONF = CONFIG / "system.conf"

PHANTOM_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:-\s*(eth|end|enx|usb)\d")

SHELL_SUFFIXES = (".sh", ".conf")


def _shell_files() -> list[Path]:
    files: list[Path] = []
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "scripts"], cwd=REPO
    )
    for name in tracked.decode("utf-8").split("\0"):
        if not name:
            continue
        path = REPO / name
        if "node_modules" in path.parts:
            continue
        if not path.is_file():
            continue
        if path.suffix in SHELL_SUFFIXES or path.parent.name == "init.d":
            if path.suffix in {".md", ".json", ".py", ".js"}:
                continue
            files.append(path)
    return files


def _code_lines(path: Path) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:  # pragma: no cover
        return out
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append((number, raw))
    return out


def test_resolver_exists_and_is_posix_sh() -> None:
    assert RESOLVER.is_file(), "the interface role resolver must ship"
    head = RESOLVER.read_text(encoding="utf-8").splitlines()[0]
    assert head.startswith("#!/bin/sh"), (
        "the resolver is sourced by OpenRC init scripts under busybox ash; "
        "a bash shebang would be a lie about what it may use"
    )


def test_no_lan_interface_is_ever_invented() -> None:
    offenders: list[str] = []
    for path in _shell_files():
        for number, raw in _code_lines(path):
            if "LAN_INTERFACE" not in raw and "lan_iface" not in raw:
                continue
            if PHANTOM_DEFAULT.search(raw):
                offenders.append(f"{path.relative_to(REPO)}:{number}: {raw.strip()}")
    assert not offenders, (
        "LAN membership must never be defaulted to a port name - an empty set "
        "is a real answer on single-NIC hardware:\n  " + "\n  ".join(offenders)
    )


def test_wan_placeholders_are_only_inert_firewall_names() -> None:
    allowed = {
        "router/system/init.d/iptables-base",
        "router/system/init.d/iptables-zones",
        "router/scripts/validation/health-check.sh",
        "router/scripts/validation/post-reboot-health-check.sh",
    }
    offenders: list[str] = []
    for path in _shell_files():
        rel = path.relative_to(REPO).as_posix()
        if rel in allowed:
            continue
        for number, raw in _code_lines(path):
            if re.search(r"\$\{WAN_IFACE:-\s*(eth|end|enx|usb)\d", raw):
                offenders.append(f"{rel}:{number}: {raw.strip()}")
    assert (
        not offenders
    ), "WAN must come from the resolver, not a guess:\n  " + "\n  ".join(offenders)


def test_firewall_reapplies_a_name_after_sourcing_the_role_file() -> None:
    for name in ("iptables-base", "iptables-zones"):
        text = (SCRIPTS.parent / "router" / "system" / "init.d" / name).read_text(
            encoding="utf-8"
        )
        sourced = len(
            re.findall(
                r"^\s*\.\s+/etc/gadnet/network-interfaces\.conf\s*$", text, re.MULTILINE
            )
        )
        guards = text.count('if [ -z "${WAN_IFACE:-}" ]; then')
        assert guards >= sourced, (
            f"{name} sources the role file {sourced} time(s) but re-applies a "
            f"WAN name only {guards} time(s); an empty WAN_IFACE would emit "
            "`iptables -i` with no argument and fail the ruleset at boot"
        )


def test_resolver_publishes_the_detection_status() -> None:
    text = RESOLVER.read_text(encoding="utf-8")
    for key in (
        "IFACE_SCHEMA",
        "IFACE_DETECT_STATUS",
        "IFACE_TOPOLOGY",
        "WAN_STATE",
        "LAN_COUNT",
        "WIRED_INTERFACES",
        "WIRELESS_INTERFACES",
        "SETUP_AP_INTERFACE",
    ):
        assert f"{key}=" in text, f"resolver must publish {key}"
    for legacy in ("WAN_IFACE=", "LAN_INTERFACES=", "ALL_INTERFACES="):
        assert legacy in text, f"schema 2 must stay a superset ({legacy})"


def test_saved_lan_only_wins_when_detection_is_not_authoritative() -> None:
    text = (
        SCRIPTS.parent / "router" / "system" / "init.d" / "bridge-interfaces"
    ).read_text(encoding="utf-8")
    assert 'IFACE_DETECT_STATUS:-}" != "ok"' in text, (
        "the resurrection branch must consult IFACE_DETECT_STATUS; without it "
        "a phantom LAN written once survives every later boot"
    )
    saved = text.index("_bi_saved_lan=$(")
    detect = text.index("detect_interfaces >")
    assert saved < detect, "saved roles must be read before detect_interfaces runs"


def test_interface_tunables_live_in_system_conf() -> None:
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    for key in (
        "IFACE_ROLE_AUTO_DETECT",
        "TOPOLOGY_PROFILE",
        "WAN_PROBE_PREFERRED",
        "WAN_PROBE_EXCLUDE",
        "WAN_PROBE_CARRIER_TIMEOUT_SEC",
        "WAN_PROBE_DHCP_TIMEOUT_SEC",
        "WAN_PROBE_TOTAL_BUDGET_SEC",
        "WAN_PROBE_REQUIRE_INTERNET",
        "LAN_INTERFACES_PIN",
        "SINGLE_NIC_NO_WIFI_ROLE",
        "NETWORK_REQUIRE_WAN_AT_FIRST_BOOT",
        "IFACE_USB_SETTLE_GRACE_SEC",
        "USB_ETHERNET_MODULES",
        "IFACE_HOTPLUG_MODE",
        "WAN_CARRIER_WAIT_SECONDS",
        "WAN_LATE_ADAPTER_WAIT_SECONDS",
    ):
        assert re.search(
            rf"^export {key}=", conf, re.MULTILINE
        ), f"{key} must be declared in config/system.conf (rule 50)"


def test_vlan_base_interface_names_no_port() -> None:
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    match = re.search(r'^export VLAN_BASE_INTERFACE="([^"]*)"', conf, re.MULTILINE)
    assert match, "VLAN_BASE_INTERFACE must exist"
    assert match.group(1) == "", (
        "empty means 'the first resolved LAN port'; naming one here brings back "
        "the assumption that eth1 exists"
    )


@pytest.mark.parametrize(
    "path",
    [
        "router/system/first-boot/lib/lbu/operations.sh",
        "router/system/init.d/bridge-interfaces",
        "router/system/first-boot/lib/network/config.sh",
    ],
)
def test_role_consumers_go_through_the_resolver(path: str) -> None:
    text = (REPO / path).read_text(encoding="utf-8")
    assert (
        "interface-roles.sh" in text or "gadnet_iface_resolve_roles" in text
    ), f"{path} decides interface roles and must delegate to the resolver"
