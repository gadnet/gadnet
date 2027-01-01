from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from api.network.netfilter import names

_ROOT = Path(__file__).resolve().parents[3]
_BASE = _ROOT / "router" / "system" / "init.d" / "iptables-base"
_SKELETON = _ROOT / "router" / "system" / "nftables" / "gadnet.nft"
_SYSTEM_CONF = _ROOT / "config" / "system.conf"
_E2E = _ROOT / "scripts" / "dev" / "nft-e2e-netns.sh"

_VLAN_MARK = (
    "# ---------------- tagged frames between bridge ports (was ebtables FORWARD)"
)
_DHCP_MARK = "# ---------------- rogue DHCP containment (was ebtables FORWARD)"
_ARP_MARK = "    # The arp INPUT hook protects the router's cache"


def _text() -> str:
    return _BASE.read_text(encoding="utf-8")


def _nft_block() -> str:
    text = _text()
    start = text.index(_VLAN_MARK)
    return text[start : text.index(_ARP_MARK, start)]


def _ibn_br_def() -> str:
    m = re.search(r"^_ibn_br\(\) \{.*\}$", _text(), re.MULTILINE)
    assert m, "_ibn_br helper not found"
    return m.group(0)


def _render(flag: str | None) -> str:
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("bash not available")
    preset = "" if flag is None else f"BRIDGE_DROP_TAGGED_FRAMES={flag}\n"
    script = (
        "set -e\n"
        '_IBN_OUT="$(mktemp)"\n'
        f"{_ibn_br_def()}\n"
        f"{preset}"
        + next(
            ln
            for ln in _text().splitlines()
            if ln.startswith("BRIDGE_DROP_TAGGED_FRAMES=")
        )
        + "\n"
        + _nft_block()
        + '\ncat "$_IBN_OUT"; rm -f "$_IBN_OUT"\n'
    )
    out = subprocess.run(
        [bash, "-c", script], capture_output=True, text=True, timeout=30, check=False
    )
    assert out.returncode == 0, out.stderr
    return out.stdout


def test_nft_rule_drops_both_tag_types_with_a_counter() -> None:
    rendered = _render(None).strip().splitlines()
    assert rendered == [
        "add rule bridge gadnet_br GADNET_BR_BASE ether type { 0x8100, 0x88a8 } "
        'counter drop comment "gadnet:fw:base:br_vlan"'
    ]


def test_nft_rule_names_no_port() -> None:
    rule = _render(None)
    assert "iifname" not in rule and "oifname" not in rule


def test_knob_false_renders_nothing() -> None:
    assert _render("false").strip() == ""
    assert "br_vlan" in _render("true")


def test_nft_drop_is_not_gated_on_the_router_mac() -> None:
    block = _nft_block()
    assert "router_mac" not in block
    text = _text()
    render = text[text.index("_ib_nft_render() {") :]
    assert render.index(_VLAN_MARK) < render.index(_DHCP_MARK)


def test_nft_rule_lives_in_a_chain_the_skeleton_dispatches() -> None:
    assert names.BRIDGE_BASE_RULES in names.BRIDGE_FORWARD_DISPATCH
    skeleton = _SKELETON.read_text(encoding="utf-8")
    assert "add chain bridge gadnet_br GADNET_BR_BASE" in skeleton
    assert re.search(
        r"^add chain bridge gadnet_br br_forward \{ type filter hook forward ",
        skeleton,
        re.MULTILINE,
    ), "the drop must sit in the bridge FORWARD hook, never prerouting/input"
    assert "add rule bridge gadnet_br br_forward jump GADNET_BR_BASE" in skeleton
    assert "flush chain bridge gadnet_br GADNET_BR_BASE" in _text()


def test_knob_is_documented_with_the_script_default() -> None:
    conf = _SYSTEM_CONF.read_text(encoding="utf-8")
    assert 'export BRIDGE_DROP_TAGGED_FRAMES="true"' in conf
    assert 'BRIDGE_DROP_TAGGED_FRAMES="${BRIDGE_DROP_TAGGED_FRAMES:-true}"' in _text()


def test_e2e_checks_the_rule_in_a_real_kernel() -> None:
    assert "grep -q br_vlan" in _E2E.read_text(encoding="utf-8")


def test_init_script_still_has_no_crlf() -> None:
    assert b"\r" not in _BASE.read_bytes()
