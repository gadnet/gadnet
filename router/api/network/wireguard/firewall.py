from __future__ import annotations

from typing import Any

from ..netfilter import expr as E
from ..netfilter import nft
from .models import KernelPlan

INTERFACE = "gdnwg0"
MARK = "0x470001"
BYPASS = "0x470002"
CHAINS = ("G_WG_MARK", "G_WG_FORWARD", "G_WG_OUTPUT", "G_WG_NAT")


def native_hook_rules(data: dict[str, Any]) -> dict[str, list[list]] | None:
    chains = {
        item["chain"]["name"]: item["chain"]
        for item in data["nftables"]
        if "chain" in item
    }
    rules: dict[str, list[list]] = {}
    for row in nft.rules_from(data):
        rules.setdefault(row.chain, []).append(row.expr)
    for parent, child, hook, priority, kind, prefixes in (
        ("wg_prerouting", "G_WG_MARK", "prerouting", -150, "filter", ((),)),
        ("mangle_forward", "G_WG_FORWARD", "forward", -150, "filter", ((),)),
        ("output", "G_WG_OUTPUT", "output", 0, "filter", ((), ("G_IPSEC_OUTPUT",))),
        (
            "postrouting",
            "G_WG_NAT",
            "postrouting",
            100,
            "nat",
            ((), ("G_WGS_NAT",), ("G_IPSEC_NAT", "G_WGS_NAT")),
        ),
    ):
        chain = chains.get(parent, {})
        if (chain.get("hook"), chain.get("prio"), chain.get("type")) != (
            hook,
            priority,
            kind,
        ):
            return None
        parent_rules = rules.get(parent, [])
        if not any(
            parent_rules[: len(prefix) + 1]
            == [[{"jump": {"target": target}}] for target in (*prefix, child)]
            for prefix in prefixes
        ):
            return None

    if rules["output"][0] == [{"jump": {"target": "G_IPSEC_OUTPUT"}}] and (
        "G_IPSEC_OUTPUT" not in chains
        or any(
            not row
            or row[-1] != {"drop": None}
            or any(set(expr) not in ({"match"}, {"counter"}) for expr in row[:-1])
            for row in rules.get("G_IPSEC_OUTPUT", [])
        )
    ):
        return None
    return rules


def nft_rules(
    plan: KernelPlan, bridges: list[str], *, quarantine: bool = False
) -> dict[str, list[str]]:
    rules: dict[str, list[str]] = {chain: [] for chain in CHAINS}
    if not plan.config.enabled:
        return rules
    local = E.anon_set([E.ifname(i) for i in ["lo", *bridges]])
    tunnel = E.ifname(INTERFACE)
    rules["G_WG_OUTPUT"] = [
        f"oifname {local} counter return",
        "udp sport 68 udp dport 67 counter return",
        "ip6 daddr { fe80::/10, ff02::1:2 } udp sport 546 udp dport 547 counter return",
        "ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } counter return",
        "meta nfproto ipv6 counter drop",
        f"oifname != {tunnel} counter drop",
    ]
    if plan.config.endpoint_ip:
        rules["G_WG_OUTPUT"].insert(
            1,
            f"meta mark {BYPASS} ip daddr {E.ipv4(plan.config.endpoint_ip)} udp dport {plan.config.endpoint_port} counter return",
        )
    selectors = (
        [f"iifname != {tunnel}"]
        if plan.config.scope == "all" or quarantine
        else [f"ether saddr {E.mac(mac)}" for mac in plan.macs]
    )
    for selector in selectors:
        rules["G_WG_MARK"].append(
            f"{selector} meta nfproto ipv4 counter meta mark set {MARK}"
        )
        rules["G_WG_FORWARD"].extend(
            [
                f"{selector} oifname {local} counter return",
                f"{selector} meta nfproto ipv6 counter drop",
                f"{selector} oifname != {tunnel} counter drop",
            ]
        )
    rules["G_WG_NAT"] = [f"meta nfproto ipv4 oifname {tunnel} counter masquerade"]
    return rules
