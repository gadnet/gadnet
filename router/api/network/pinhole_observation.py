from __future__ import annotations

import asyncio
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal

from ..monitoring.nft_state import TableView, read_table
from .firewall_order import _unconditional_jump
from .netfilter import backend, names
from .netfilter.nft import NftRule

_SOURCE_MATCH = ("ether", "saddr")
_PORT_MATCH = ("tcp", "dport")


@dataclass(frozen=True)
class PinholeRuleSet:
    chain: str
    tag: str


CAMERA_RULES = PinholeRuleSet(names.CAMERA_PINHOLE, "gadnet:camera_pinhole")
PRINTER_RULES = PinholeRuleSet(names.PRINTER_PINHOLE, "gadnet:printer_pinhole")


@dataclass(frozen=True)
class PinholeObservation:
    status: Literal["installed", "no_standard_rule", "detached"]
    tcp_ports: tuple[int, ...] = ()
    tcp_port_ranges: tuple[tuple[int, int], ...] = ()
    engine: backend.Backend = "nftables"


def _result(engine: backend.Backend, spans: set[tuple[int, int]]) -> PinholeObservation:
    return PinholeObservation(
        "installed" if spans else "no_standard_rule",
        tuple(sorted(lo for lo, hi in spans if lo == hi)),
        tuple(sorted((lo, hi) for lo, hi in spans if lo != hi)),
        engine,
    )


def _port_span(lo: object, hi: object) -> tuple[int, int] | None:
    if type(lo) is int and type(hi) is int and 1 <= lo <= hi <= 65535:
        return lo, hi
    return None


def _literal_members(value: Any) -> list:
    if isinstance(value, dict):
        members = value.get("set")
        if set(value) != {"set"} or not isinstance(members, list):
            return []
        return members
    return [value]


def _nft_rule_ports(
    rule: NftRule,
    ruleset: PinholeRuleSet,
    source_mac: str,
    destination_field: tuple[str, str],
    addresses: set[str],
) -> set[tuple[int, int]]:
    if (
        rule.chain != ruleset.chain
        or rule.comment != ruleset.tag
        or rule.verdict != "accept"
    ):
        return set()
    matches: dict[tuple[str, str], list] = {}
    accepted = False
    expected = {destination_field, _SOURCE_MATCH, _PORT_MATCH}
    for expr in rule.expr:
        if not isinstance(expr, dict) or len(expr) != 1 or accepted:
            return set()
        if "counter" in expr:
            continue
        if "accept" in expr:
            if expr["accept"] is not None:
                return set()
            accepted = True
            continue
        match = expr.get("match")
        if not isinstance(match, dict) or match.get("op") not in {"==", "in"}:
            return set()
        left = match.get("left")
        if not isinstance(left, dict) or set(left) != {"payload"}:
            return set()
        payload = left["payload"]
        if not isinstance(payload, dict) or set(payload) != {"protocol", "field"}:
            return set()
        key = (payload["protocol"], payload["field"])
        if key not in expected or key in matches:
            return set()
        matches[key] = _literal_members(match.get("right"))
    if (
        not accepted
        or matches.keys() != expected
        or len(destination := matches[destination_field]) != 1
        or not isinstance(destination[0], str)
        or destination[0] not in addresses
        or source_mac not in matches[_SOURCE_MATCH]
    ):
        return set()
    spans = set()
    for value in matches[_PORT_MATCH]:
        if isinstance(value, dict) and set(value) != {"range"}:
            return set()
        bounds = value.get("range") if isinstance(value, dict) else [value, value]
        if not isinstance(bounds, list) or len(bounds) != 2:
            return set()
        span = _port_span(*bounds)
        if span is None:
            return set()
        spans.add(span)
    return spans


def nft_pinhole_observation(
    view: TableView,
    ruleset: PinholeRuleSet,
    source_mac: str,
    address: IPv4Address | IPv6Address,
    *other_addresses: IPv4Address | IPv6Address,
) -> PinholeObservation:
    jumps = [
        _unconditional_jump(rule)
        for rule in view.rules
        if rule.chain == names.BASE_FORWARD
    ]
    if ruleset.chain not in view.chains or jumps.count(ruleset.chain) != 1:
        return PinholeObservation("detached")
    destination_field = ("ip" if address.version == 4 else "ip6", "daddr")
    addresses = {str(candidate) for candidate in (address, *other_addresses)}
    spans = {
        span
        for rule in view.rules
        for span in _nft_rule_ports(
            rule, ruleset, source_mac, destination_field, addresses
        )
    }
    return _result("nftables", spans)


async def observe_pinhole(
    ruleset: PinholeRuleSet,
    source_mac: str,
    address: IPv4Address | IPv6Address,
    *other_addresses: IPv4Address | IPv6Address,
) -> PinholeObservation | None:
    if any(other.version != address.version for other in other_addresses):
        return None
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        result = nft_pinhole_observation(
            await read_table(max_age=0), ruleset, source_mac, address, *other_addresses
        )
    else:
        return None
    return (
        result if engine == await asyncio.to_thread(backend.recorded_backend) else None
    )
