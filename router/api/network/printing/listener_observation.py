import asyncio
from dataclasses import dataclass
from typing import Any, Literal

from ...infrastructure.system.privileged import priv_ipp_listener_async
from ..firewall_order import _unconditional_jump
from ..netfilter import backend, names, nft

ListenerRule = Literal["linked_rule", "missing_rule", "detached", "unavailable"]
_STATES = {"new", "established"}
_INPUT = names.BASE_INPUT
_LISTENER = names.PRINTER_LISTEN


@dataclass(frozen=True)
class ListenerObservation:
    engine: backend.Backend
    ipv4: ListenerRule
    ipv6: ListenerRule


async def observe_proxy_socket(port: int) -> tuple[int, ...] | Literal["missing"]:
    lines = (await priv_ipp_listener_async(port)).splitlines()
    if lines == [b"missing"]:
        return "missing"
    if not set(lines) <= {b"4", b"6"}:
        raise ValueError("Invalid IPP listener status")
    return tuple(sorted({int(family) for family in lines}))


def _nft_listener_matches(rule: nft.NftRule, bridge: str, port: int) -> bool:
    if rule.comment != "gadnet:printer_listen":
        return False
    expressions = [
        expression for expression in rule.expr if "counter" not in expression
    ]
    if len(expressions) != 4 or expressions[-1] != {"accept": None}:
        return False
    bridge_expr, port_expr, states_expr, _ = expressions
    bridge_match = bridge_expr.get("match", {})
    states_match = states_expr.get("match", {})
    right = bridge_match.get("right")
    interfaces = right.get("set") if isinstance(right, dict) else [right]
    states = states_match.get("right")
    return (
        bridge_match.get("op") == "=="
        and bridge_match.get("left") == {"meta": {"key": "iifname"}}
        and isinstance(interfaces, list)
        and bridge in interfaces
        and port_expr
        == {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": port,
            }
        }
        and states_match.get("op") == "in"
        and states_match.get("left") == {"ct": {"key": "state"}}
        and isinstance(states, list)
        and sorted(states) == sorted(_STATES)
    )


def nft_listener_rule(table: dict[str, Any], bridge: str, port: int) -> ListenerRule:
    chains = {
        chain["name"]: chain
        for item in table.get("nftables", [])
        if (chain := item.get("chain"))
        and (chain.get("family"), chain.get("table")) == (names.FAMILY, names.TABLE)
    }
    parent = chains.get(_INPUT, {})
    if parent.get("hook") != _INPUT or parent.get("type") != "filter":
        return "unavailable"
    rules = [
        rule
        for rule in nft.rules_from(table)
        if (rule.family, rule.table) == (names.FAMILY, names.TABLE)
    ]
    jumps = [_unconditional_jump(rule) for rule in rules if rule.chain == _INPUT]
    if _LISTENER not in chains or jumps.count(_LISTENER) != 1:
        return "detached"
    return (
        "linked_rule"
        if any(
            _nft_listener_matches(rule, bridge, port)
            for rule in rules
            if rule.chain == _LISTENER
        )
        else "missing_rule"
    )


async def observe_listener(bridge: str, port: int) -> ListenerObservation | None:
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        state = nft_listener_rule(await nft.list_table(terse=True), bridge, port)
        ipv4 = ipv6 = state
    else:
        return None
    if engine != await asyncio.to_thread(backend.recorded_backend):
        return None
    return ListenerObservation(engine, ipv4, ipv6)
