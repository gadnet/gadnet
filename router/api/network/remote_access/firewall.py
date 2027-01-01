from __future__ import annotations

from ..netfilter import expr as E
from ..netfilter import names
from ..netfilter.nft import NftRule
from .models import AccessRule, ServerPlan

INTERFACE = "gdnwgs0"
INPUT = "G_WGS_INPUT"
FORWARD = "G_WGS_FORWARD"
NAT = "G_WGS_NAT"
CHAINS = (INPUT, FORWARD, NAT)
NFT_DISPATCH = (
    (names.BASE_INPUT, INPUT, names.INPUT_DISPATCH),
    (names.BASE_FORWARD, FORWARD, names.FORWARD_DISPATCH),
    (names.BASE_POSTROUTING, NAT, names.POSTROUTING_DISPATCH),
)


def has_nft_dispatch(parent: str, rules: list[NftRule]) -> bool:
    for base, owner, dispatch in NFT_DISPATCH:
        if parent == base:
            prefix = dispatch[: dispatch.index(owner) + 1]
            return len(rules) >= len(prefix) and all(
                [part for part in rule.expr if "counter" not in part]
                == [{"jump": {"target": target}}]
                for rule, target in zip(rules, prefix)
            )
    return False


def nft_rules(
    plan: ServerPlan, rules: list[AccessRule], wan: str, expires: int
) -> dict[str, list[str]]:
    tunnel = E.ifname(INTERFACE)
    output = {INPUT: [], FORWARD: [], NAT: []}
    if plan.settings.enabled:
        output[INPUT].append(
            f"meta nfproto ipv4 iifname {E.ifname(wan)} udp dport {E.port(plan.settings.listen_port)} counter accept"
        )
        valid = {peer.address for peer in plan.peers}
        for rule in rules:
            if rule.source not in valid:
                raise ValueError("Access rule has no peer")
            src, dst = E.ipv4(rule.source), E.ipv4(rule.destination)
            port = E.port(rule.port)
            live = f"meta time < {int(expires)}"
            output[FORWARD].extend(
                [
                    f"iifname {tunnel} ip saddr {src} ip daddr {dst} {rule.protocol} dport {port} {live} counter accept",
                    f"oifname {tunnel} ip daddr {src} ip saddr {dst} {rule.protocol} sport {port} ct state established {live} counter accept",
                ]
            )
            output[NAT].append(
                f"iifname {tunnel} ip saddr {src} ip daddr {dst} {rule.protocol} dport {port} {live} counter masquerade"
            )
    output[INPUT].append(f"iifname {tunnel} counter drop")
    output[FORWARD].extend(
        [f"iifname {tunnel} counter drop", f"oifname {tunnel} counter drop"]
    )
    return output
