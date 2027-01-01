import asyncio
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from ..netfilter import backend, nft
from .conditional_forwarding import nft_attached_drops


@dataclass(frozen=True)
class DestinationDrops:
    address: bool
    port_protocols: tuple[str, ...]


def _address_matches(address: IPv4Address, value: str) -> bool:
    first, separator, last = value.partition("-")
    if separator:
        return IPv4Address(first) <= address <= IPv4Address(last)
    return address in IPv4Network(value, strict=False)


def _port_matches(port: int, value: int | str | dict) -> bool:
    if isinstance(value, dict):
        if "set" in value:
            return any(_port_matches(port, member) for member in value["set"])
        start, end = value["range"]
        return start <= port <= end
    first, separator, last = str(value).partition(":")
    return int(first) <= port <= int(last if separator else first)


def _nft_conditions(rule: nft.NftRule) -> tuple[dict, dict]:
    conditions = [
        part for part in rule.expr if "counter" not in part and "drop" not in part
    ]
    first, second = (part["match"] for part in conditions)
    if any(match["op"] not in {"==", "in"} for match in (first, second)):
        raise ValueError("Unsupported conditional comparison")
    return first, second


def _nft_source_matches(source: IPv4Address, match: dict) -> bool:
    payload = match["left"]["payload"]
    if payload == {"protocol": "ip6", "field": "saddr"}:
        return False
    if payload != {"protocol": "ip", "field": "saddr"}:
        raise ValueError("Unsupported conditional source")
    right = match["right"]
    if isinstance(right, dict):
        prefix = right["prefix"]
        right = f"{prefix['addr']}/{prefix['len']}"
    return _address_matches(source, right)


async def _nft_matches(
    source: IPv4Address, destination: IPv4Address, port: int
) -> DestinationDrops | None:
    rules = nft_attached_drops(await nft.list_table(terse=True))
    if rules is None:
        return None
    sets = set()
    protocols = set()
    for rule in rules:
        first, second = _nft_conditions(rule)
        if not _nft_source_matches(source, first):
            continue
        payload = second["left"]["payload"]
        value = second["right"]
        if rule.comment == f"gadnet:cond:{rule.chain}" and payload == {
            "protocol": "ip",
            "field": "daddr",
        }:
            if not isinstance(value, str) or not value.startswith("@"):
                return None
            sets.add(value[1:])
        elif (
            rule.comment == f"gadnet:rd:{rule.chain}"
            and payload["field"] == "dport"
            and payload["protocol"] in {"tcp", "udp"}
        ):
            if _port_matches(port, value):
                protocols.add(payload["protocol"])
        else:
            return None
    blocked = False
    for name in sorted(sets):
        result = await nft.list_set(name)
        if result is None or result.type != "ipv4_addr":
            return None
        blocked |= any(
            _address_matches(destination, item) for item in nft.element_values(result)
        )
    return DestinationDrops(blocked, tuple(sorted(protocols)))


async def observe_destination_drops(
    source: IPv4Address, destination: IPv4Address, port: int
) -> DestinationDrops | None:
    engine = await asyncio.to_thread(backend.recorded_backend)
    try:
        if engine == "nftables":
            return await _nft_matches(source, destination, port)
    except (ValueError, KeyError, TypeError):
        return None
    return None
