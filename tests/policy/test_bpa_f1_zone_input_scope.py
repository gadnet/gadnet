from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "router/system/init.d/iptables-zones"

_ZONES = {
    "admin": "true",
    "trusted": "true",
    "guest": "true",
    "seg40": "true",
    "iot": "false",
    "isolation": "false",
}


def _bash() -> str:
    if os.name == "nt":
        candidate = (
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
            / "Git/bin/bash.exe"
        )
        bash = str(candidate) if candidate.is_file() else None
    else:
        bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash not available")
    return bash


def _render(*, flat: bool, setup: bool) -> list[str]:
    text = SCRIPT.read_text(encoding="utf-8")
    library = text[text.index("_ZN_IFNAME_RE=") : text.index("# _zn_delete_by_comment")]
    lines = "\n".join(
        f"printf '{zone}\\t192.168.{n}.0/24\\t{net}\\tbr-{zone}\\n'"
        for n, (zone, net) in enumerate(_ZONES.items(), 10)
    )
    up = " ".join(f"{zone}=br-{zone}" for zone in _ZONES)
    script = (
        library
        + f'_zn_zone_lines() {{ [ "$FLAT_MODE" = "true" ] && return 0\n{lines}\n}}\n'
        + 'ewarn() { echo "$*" >&2; }\neerror() { echo "$*" >&2; }\n'
        + f"SETUP_MODE={str(setup).lower()}\nFLAT_MODE={str(flat).lower()}\n"
        + "BR_LAN_IP=192.168.1.1\nBR_LAN_NAME=br-lan\nWAN_IFACE=eth0\n"
        + "CAPTIVE_PORTAL_HTTP_PORT=80\n"
        + f'ZN_UP_BRIDGES="{"" if flat else up}"\n'
        + "_zones_nft_render\n"
    )
    out = subprocess.run(
        [_bash(), "-s"],
        input=script,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return out.stdout.splitlines()


def _ports(rules: list[str], bridge: str) -> set[str]:
    found: set[str] = set()
    for rule in rules:
        if " GADNET_ZONES_INPUT " not in rule or " counter accept" not in rule:
            continue
        match = re.search(r"tcp dport (\{[^}]*\}|\d+)", rule)
        assert match, f"accept without a port: {rule}"
        assert 'iifname "' in rule, rule
        if f'iifname "{bridge}"' in rule:
            found |= set(re.findall(r"\d+", match.group(1)))
    return found


@pytest.mark.parametrize(
    ("zone", "expected"),
    [
        ("admin", {"80", "8080", "8443"}),
        ("trusted", set()),
        ("guest", {"80", "8080"}),
        ("isolation", {"80", "8080", "8443"}),
        ("iot", set()),
        ("seg40", {"80", "8080"}),
    ],
)
def test_vlan_zone_ports_after_setup(zone, expected):
    assert _ports(_render(flat=False, setup=False), f"br-{zone}") == expected


@pytest.mark.parametrize("zone", ["admin", "trusted", "guest", "isolation", "seg40"])
def test_vlan_zones_reach_the_portal_during_setup(zone):
    ports = _ports(_render(flat=False, setup=True), f"br-{zone}")
    assert ports == {"80", "443", "8080", "8443"}


def test_flat_mode_opens_the_shared_bridge_only_during_setup():
    assert _ports(_render(flat=True, setup=False), "br-lan") == set()
    assert _ports(_render(flat=True, setup=True), "br-lan") == {
        "80",
        "443",
        "8080",
        "8443",
    }


def _intra_zone(rules: list[str], zone: str) -> list[str]:
    subnet = f"192.168.{10 + list(_ZONES).index(zone)}.0/24"
    return [
        rule
        for rule in rules
        if f"ip saddr {subnet} ip daddr {subnet} " in rule and "accept" in rule
    ]


def test_isolation_peers_get_no_intra_zone_accept():
    rules = _render(flat=False, setup=False)
    assert _intra_zone(rules, "isolation") == []
    assert len(_intra_zone(rules, "iot")) == 1


def test_status_uses_the_start_topology_and_bridge_list():
    text = SCRIPT.read_text(encoding="utf-8")
    body = text[text.index("_zones_nft_status() {") : text.index("\nstatus() {")]
    assert "_zn_flat_mode" in body
    assert "_zn_zone_bridges" in body
    assert "ip link show br-admin" not in body
    assert "br-trusted br-isolation br-iot br-admin br-guest" not in body
    assert "_zn_input_ports" in body
