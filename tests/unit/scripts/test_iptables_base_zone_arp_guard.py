from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "router/system/init.d/iptables-base"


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


def _top_function(name: str) -> str:
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.DOTALL | re.MULTILINE)
    assert match, f"{name} not found"
    return match.group(0)


def _guards(prelude: str, skip_ip: str = "192.168.1.1") -> list[str]:
    script = (
        "ip() { :; }\n"
        "WAN_IFACE=eth0\nBR_LAN_NAME=br-lan\n"
        "ADMIN_GATEWAY=192.168.5.1\nTRUSTED_GATEWAY=192.168.20.1\n"
        "GUEST_GATEWAY=192.168.25.1\nIOT_GATEWAY=192.168.30.1\n"
        "ISOLATION_GATEWAY=192.168.10.1\n"
        + prelude
        + _top_function("household_zone_bridges")
        + _top_function("zone_arp_guards")
        + f'zone_arp_guards "{skip_ip}"\n'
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


def test_builtin_gateways_are_guarded_before_the_bridges_exist(tmp_path):
    lines = _guards(f"ZONES_CONFIG_DIR={tmp_path.as_posix()}/none\n")
    assert sorted(lines) == sorted(
        [
            "br-admin 192.168.5.1 -",
            "br-trusted 192.168.20.1 -",
            "br-guest 192.168.25.1 -",
            "br-iot 192.168.30.1 -",
            "br-isolation 192.168.10.1 -",
        ]
    )


def test_zone_files_cover_custom_segments_and_drop_bad_entries(tmp_path):
    zones = tmp_path / "zones"
    zones.mkdir()
    for name in ("a", "b", "c", "d", "e"):
        (zones / f"{name}.json").write_text("{}", encoding="utf-8")
    stub = (
        "jq() {\n"
        '    case "$3" in\n'
        '        */a.json) echo "br-seg40 192.168.40.1" ;;\n'
        '        */b.json) echo "br-lan 192.168.1.1" ;;\n'
        '        */c.json) echo "br-bad\\"x 192.168.41.1" ;;\n'
        '        */d.json) echo "br-noip " ;;\n'
        '        */e.json) echo "br-flat 192.168.1.1" ;;\n'
        "    esac\n"
        "}\n"
    )
    lines = _guards(f"ZONES_CONFIG_DIR={zones.as_posix()}\n" + stub)
    assert lines == ["br-seg40 192.168.40.1 -"]


def test_nft_engine_takes_the_guard_list_from_zone_arp_guards():
    text = SCRIPT.read_text(encoding="utf-8")
    assert text.count('$(zone_arp_guards "$br_ip")') == 2
    nft_ip_only = (
        '"iifname != $W $arp_hdr arp operation reply arp saddr ip $_arp_ip" drop'
    )
    assert text.index(nft_ip_only) < text.index("_ibn_arp arp_002 ")
    assert "for _arp_br in $(household_zone_bridges)" not in text
