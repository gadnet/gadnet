import asyncio
from dataclasses import dataclass
from typing import Any

from ..netfilter import backend, names, nft
from .firewall import FORWARD, INTERFACE, has_nft_dispatch

Service = tuple[str, str, str, int]
_TimedService = tuple[Service, str]


@dataclass(frozen=True)
class ForwardingObservation:

    backend: str
    dispatch: bool
    services: frozenset[Service]


def _match(left: dict, right: object, operator: str = "==") -> dict:
    return {"match": {"left": left, "op": operator, "right": right}}


def _interface(incoming: bool) -> dict:
    return _match({"meta": {"key": "iifname" if incoming else "oifname"}}, INTERFACE)


def _nft_service(parts: list[dict], incoming: bool) -> _TimedService | None:
    if len(parts) != (6 if incoming else 7):
        return None
    source_field, destination_field, port_field = (
        ("saddr", "daddr", "dport") if incoming else ("daddr", "saddr", "sport")
    )
    source = parts[1].get("match", {}).get("right")
    destination = parts[2].get("match", {}).get("right")
    port_match = parts[3].get("match", {})
    protocol = port_match.get("left", {}).get("payload", {}).get("protocol")
    port = port_match.get("right")
    deadline = parts[-2].get("match", {}).get("right")
    if (
        not isinstance(source, str)
        or not isinstance(destination, str)
        or protocol not in ("tcp", "udp")
        or type(port) is not int
        or not isinstance(deadline, str)
    ):
        return None
    expected = [
        _interface(incoming),
        _match({"payload": {"protocol": "ip", "field": source_field}}, source),
        _match(
            {"payload": {"protocol": "ip", "field": destination_field}}, destination
        ),
        _match({"payload": {"protocol": protocol, "field": port_field}}, port),
    ]
    if not incoming:
        expected.append(_match({"ct": {"key": "state"}}, "established", "in"))
    expected.extend(
        [_match({"meta": {"key": "time"}}, deadline, "<"), {"accept": None}]
    )
    return (
        ((source, destination, protocol, port), deadline) if parts == expected else None
    )


def nft_forwarding(table: dict[str, Any]) -> ForwardingObservation | None:
    parent = names.BASE_FORWARD
    if not any(
        chain.get("name") == parent
        and chain.get("family") == names.FAMILY
        and chain.get("table") == names.TABLE
        and chain.get("hook") == parent
        and chain.get("type") == "filter"
        for item in table.get("nftables", [])
        if (chain := item.get("chain"))
    ):
        return None
    rules = [
        rule
        for rule in nft.rules_from(table)
        if (rule.family, rule.table) == (names.FAMILY, names.TABLE)
    ]
    dispatch = has_nft_dispatch(
        parent, [rule for rule in rules if rule.chain == parent]
    )
    owner = [
        [part for part in rule.expr if "counter" not in part]
        for rule in rules
        if rule.chain == FORWARD
    ]
    return _nft_pairs(dispatch, owner)


def _nft_pairs(dispatch: bool, owner: list[list[dict]]) -> ForwardingObservation:
    incoming: set[_TimedService] = set()
    returning: set[_TimedService] = set()
    if dispatch:
        for direction, found in ((True, incoming), (False, returning)):
            for parts in owner:
                if parts == [_interface(direction), {"drop": None}]:
                    break
                if service := _nft_service(parts, direction):
                    found.add(service)
    return ForwardingObservation(
        "nftables", dispatch, frozenset(service for service, _ in incoming & returning)
    )


async def installed_forwarding() -> ForwardingObservation | None:
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        return nft_forwarding(await nft.list_table(terse=True))
    return None
