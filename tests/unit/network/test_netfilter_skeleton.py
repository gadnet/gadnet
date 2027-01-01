from __future__ import annotations

import re
from pathlib import Path

from api.network.netfilter import names

SKELETON = (
    Path(__file__).resolve().parents[3]
    / "router"
    / "system"
    / "nftables"
    / "gadnet.nft"
)


def _lines() -> list[str]:
    return [
        ln.strip()
        for ln in SKELETON.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def _dispatch(family: str, table: str, base: str) -> list[str]:
    pat = re.compile(rf"^add rule {family} {table} {base} jump (\S+)$")
    return [m.group(1) for ln in _lines() if (m := pat.match(ln))]


def _declared_chains(family: str, table: str) -> set[str]:
    pat = re.compile(rf"^add chain {family} {table} (\S+)")
    return {m.group(1) for ln in _lines() if (m := pat.match(ln))}


def test_skeleton_has_lf_line_endings() -> None:
    assert b"\r" not in SKELETON.read_bytes()


def test_inet_dispatch_order_matches_names() -> None:
    t = (names.FAMILY, names.TABLE)
    assert _dispatch(*t, names.BASE_INPUT) == list(names.INPUT_DISPATCH)
    assert _dispatch(*t, names.BASE_FORWARD) == list(names.FORWARD_DISPATCH)
    assert _dispatch(*t, names.BASE_OUTPUT) == list(names.OUTPUT_DISPATCH)
    assert _dispatch(*t, names.BASE_MANGLE_FORWARD) == list(
        names.MANGLE_FORWARD_DISPATCH
    )
    assert _dispatch(*t, names.BASE_WG_PREROUTING) == list(names.WG_PREROUTING_DISPATCH)
    assert _dispatch(*t, names.BASE_PREROUTING) == list(names.PREROUTING_DISPATCH)
    assert _dispatch(*t, names.BASE_NAT_OUTPUT) == list(names.NAT_OUTPUT_DISPATCH)
    assert _dispatch(*t, names.BASE_POSTROUTING) == list(names.POSTROUTING_DISPATCH)


def test_bridge_and_arp_dispatch_match_names() -> None:
    assert _dispatch(
        names.BRIDGE_FAMILY, names.BRIDGE_TABLE, names.BRIDGE_BASE_FORWARD
    ) == list(names.BRIDGE_FORWARD_DISPATCH)
    assert _dispatch(names.ARP_FAMILY, names.ARP_TABLE, names.ARP_BASE_INPUT) == list(
        names.ARP_INPUT_DISPATCH
    )


def test_every_owner_chain_is_declared() -> None:
    declared = _declared_chains(names.FAMILY, names.TABLE)
    for chain in names.all_filter_owner_chains():
        assert chain in declared, chain
    assert declared - set(names.all_filter_owner_chains()) == {
        names.BASE_INPUT,
        names.BASE_FORWARD,
        names.BASE_OUTPUT,
        names.BASE_PREROUTING,
        names.BASE_NAT_OUTPUT,
        names.BASE_POSTROUTING,
        names.BASE_MANGLE_FORWARD,
        names.BASE_WG_PREROUTING,
        names.BASE_DHCP_SOURCE,
    }


def test_broadcast_dhcp_from_a_factory_address_reaches_the_server() -> None:
    lines = _lines()
    base = f"{names.FAMILY} {names.TABLE} {names.BASE_DHCP_SOURCE}"
    (decl,) = [ln for ln in lines if ln.startswith(f"add chain {base} ")]
    assert "hook prerouting priority raw; policy accept;" in decl
    (rule,) = [ln for ln in lines if ln.startswith(f"add rule {base} ")]
    assert lines.index(f"flush chain {base}") < lines.index(rule)
    assert 'iifname "br-*"' in rule and "ip daddr 255.255.255.255" in rule
    assert "udp sport 68 udp dport 67" in rule
    assert rule.endswith("counter ip saddr set 0.0.0.0")


def test_image_build_refuses_a_skeleton_without_the_dhcp_rewrite() -> None:
    check = SKELETON.parents[3] / "image/build-lib/verification.sh"
    (pattern,) = re.findall(
        r"grep -q '(\^add rule inet gadnet dhcp_source [^']+)' \"\$nft_skel\"",
        check.read_text(encoding="utf-8"),
    )
    text = SKELETON.read_text(encoding="utf-8")
    assert re.search(pattern, text, re.MULTILINE)
    without = text.replace(" ip saddr set 0.0.0.0", "")
    assert not re.search(pattern, without, re.MULTILINE)


def test_base_chains_are_flushed_before_dispatch() -> None:
    lines = _lines()
    for family, table, base in (
        (names.FAMILY, names.TABLE, names.BASE_INPUT),
        (names.FAMILY, names.TABLE, names.BASE_FORWARD),
        (names.FAMILY, names.TABLE, names.BASE_MANGLE_FORWARD),
        (names.BRIDGE_FAMILY, names.BRIDGE_TABLE, names.BRIDGE_BASE_FORWARD),
    ):
        flush = lines.index(f"flush chain {family} {table} {base}")
        first_jump = next(
            i
            for i, ln in enumerate(lines)
            if ln.startswith(f"add rule {family} {table} {base} ")
        )
        assert flush < first_jump


def test_owner_chains_are_never_flushed_by_the_skeleton() -> None:
    owners = set(names.all_filter_owner_chains())
    for ln in _lines():
        if ln.startswith("flush chain "):
            assert ln.split()[4] not in owners, ln


def test_dns_guard_precedes_every_input_accept_owner() -> None:
    dispatch = _dispatch(names.FAMILY, names.TABLE, names.BASE_INPUT)
    assert dispatch[0] == names.DNS_GUARD
    assert dispatch.index(names.DNS_GUARD) < dispatch.index(names.FW_INPUT)
    assert dispatch.index(names.DNS_GUARD) < dispatch.index(names.ZONE_INPUT_DISPATCH)


def test_dns_policy_precedes_zone_fallback_in_prerouting() -> None:
    dispatch = _dispatch(names.FAMILY, names.TABLE, names.BASE_PREROUTING)
    assert dispatch.index(names.DNS_FRONT_DNAT) < dispatch.index(names.ZONES_PREROUTING)


def test_static_sets_match_names() -> None:
    pat = re.compile(
        r"^add set inet gadnet (\S+) \{ type (\S+); (?:flags ([a-z, ]+);)?"
    )
    found = {m.group(1): m for ln in _lines() if (m := pat.match(ln))}
    assert set(found) == set(names.STATIC_SETS)
    for name, (type_, flags) in names.STATIC_SETS.items():
        assert found[name].group(2) == type_
        assert (
            tuple(f.strip() for f in (found[name].group(3) or "").split(",") if f)
            == flags
        )


def test_mss_clamp_hook_runs_before_every_filter_owner() -> None:
    decl = next(
        ln
        for ln in _lines()
        if ln.startswith(f"add chain inet gadnet {names.BASE_MANGLE_FORWARD} ")
    )
    assert "type filter hook forward priority mangle;" in decl
    assert "policy accept;" in decl
    assert names.MSS_CLAMP not in names.FORWARD_DISPATCH
