import asyncio
from collections import defaultdict
from dataclasses import dataclass

from ...core.config import (
    MDNS_IPV4_MULTICAST_GROUP,
    MDNS_IPV6_MULTICAST_GROUP,
    MDNS_PORT,
)
from ..netfilter import backend, names, nft


@dataclass(frozen=True)
class ChainObservation:
    state: str
    rules: int | None = None


@dataclass(frozen=True)
class FirewallObservation:
    scope: str
    input: ChainObservation
    forward: ChainObservation
    input_membership: dict[str, tuple[bool | None, ...]] | None = None


_PATHS = ((names.BASE_INPUT, names.MDNS_INPUT), (names.BASE_FORWARD, names.MDNS_FILTER))
_GROUPS = {"ip": MDNS_IPV4_MULTICAST_GROUP, "ip6": MDNS_IPV6_MULTICAST_GROUP}
_FAMILIES = {"ip": "IPv4", "ip6": "IPv6"}
Peer = tuple[str, str]
_NFT_PEER = {
    "concat": [
        {"meta": {"key": "iifname"}},
        {"payload": {"protocol": "ether", "field": "saddr"}},
    ]
}


def _chain(present: bool, attached: bool, count: int) -> ChainObservation:
    if not present:
        return ChainObservation("absent")
    return ChainObservation("attached" if attached else "unverified", count)


def _unavailable(scope: str) -> FirewallObservation:
    missing = ChainObservation("unavailable")
    return FirewallObservation(scope, missing, missing)


def _nft_match(protocol: str, field: str, value: str | int) -> dict:
    return {
        "match": {
            "op": "==",
            "left": {"payload": {"protocol": protocol, "field": field}},
            "right": value,
        }
    }


def _nft_input_rule(rule: nft.NftRule) -> tuple[str, set[Peer]] | None:
    expressions = [expr for expr in rule.expr if "counter" not in expr]
    if len(expressions) != 4 or expressions[-1] != {"accept": None}:
        return None
    peer_match, port_match, address_match, _ = expressions
    if port_match != _nft_match("udp", "dport", MDNS_PORT):
        return None
    family = next(
        (
            key
            for key, group in _GROUPS.items()
            if address_match == _nft_match(key, "daddr", group)
        ),
        None,
    )
    match = peer_match.get("match")
    if (
        family is None
        or not isinstance(match, dict)
        or match.get("left") != _NFT_PEER
        or match.get("op") not in {"==", "in"}
    ):
        return None
    right = match.get("right")
    elements = right.get("set") if isinstance(right, dict) else None
    if not isinstance(elements, list) or not elements:
        return None
    peers = set()
    for element in elements:
        values = element.get("concat") if isinstance(element, dict) else None
        if (
            not isinstance(values, list)
            or len(values) != 2
            or not all(isinstance(value, str) for value in values)
        ):
            return None
        bridge, mac = values
        peers.add((bridge, mac.lower()))
    return family, peers


def _membership(
    targets: tuple[Peer, ...],
    present: set[Peer],
    *,
    complete: bool,
) -> tuple[bool | None, ...]:
    return tuple(
        True if (bridge, mac.lower()) in present else False if complete else None
        for bridge, mac in targets
    )


def _nft_input_membership(
    chain: ChainObservation, rules: list[nft.NftRule], peers: tuple[Peer, ...]
) -> dict[str, tuple[bool | None, ...]]:
    entries: dict[str, set[Peer]] = defaultdict(set)
    complete = chain.state in {"absent", "attached"}
    if chain.state == "attached":
        for rule in rules:
            result = _nft_input_rule(rule)
            if result is None:
                complete = False
            else:
                family, members = result
                entries[family].update(members)
    return {
        label: _membership(peers, entries[family], complete=complete)
        for family, label in _FAMILIES.items()
    }


async def _observe_nft(peers: tuple[Peer, ...] = ()) -> FirewallObservation:
    table = await nft.list_table(terse=True)
    chains = {
        row["chain"]["name"]: row["chain"]
        for row in table.get("nftables", [])
        if "chain" in row
        and row["chain"].get("family") == names.FAMILY
        and row["chain"].get("table") == names.TABLE
    }
    by_chain: dict[str, list[nft.NftRule]] = defaultdict(list)
    for rule in nft.rules_from(table):
        if rule.family == names.FAMILY and rule.table == names.TABLE:
            by_chain[rule.chain].append(rule)
    paths = []
    for parent, child in _PATHS:
        base = chains.get(parent, {})
        if base.get("hook") != parent or base.get("type") != "filter":
            paths.append(ChainObservation("unavailable"))
            continue
        attached = any(
            [expr for expr in rule.expr if "counter" not in expr]
            == [{"jump": {"target": child}}]
            for rule in by_chain[parent]
        )
        paths.append(_chain(child in chains, attached, len(by_chain[child])))
    input_chain, forward_chain = paths
    membership = (
        _nft_input_membership(input_chain, by_chain[names.MDNS_INPUT], peers)
        if peers
        else None
    )
    return FirewallObservation("IPv4 + IPv6", input_chain, forward_chain, membership)


async def observe_mdns_firewall(
    peers: tuple[Peer, ...] = (),
) -> tuple[str | None, list[FirewallObservation]]:
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        return engine, [await _observe_nft(peers)]
    return None, []
