import asyncio
import json
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Any

from .netfilter import backend, names, nft

_DNAT = "GADNET_DNAT"
_TRANSPORTS = {"tcp", "udp", "sctp"}


@dataclass(frozen=True)
class PortMapping:
    protocol: str
    port: int
    address: str
    translated_port: int
    ingress: str | None
    constrained: bool

    def matches(self, selector: tuple[int, str | None] | None) -> bool:
        if selector is None:
            return True
        port, protocol = selector
        return self.port == port and (protocol is None or self.protocol == protocol)


def _mapping(
    protocol: str,
    port: Any,
    address: Any,
    translated_port: Any,
    ingress: str | None,
    constrained: bool,
) -> PortMapping | None:
    if protocol not in _TRANSPORTS or type(port) is not int or not 1 <= port <= 65535:
        return None
    if not isinstance(address, str):
        return None
    translated_port = port if translated_port is None else translated_port
    if type(translated_port) is not int or not 1 <= translated_port <= 65535:
        return None
    try:
        address = str(IPv4Address(address))
    except ValueError:
        return None
    return PortMapping(protocol, port, address, translated_port, ingress, constrained)


def _nft_mapping(expressions: list[dict]) -> PortMapping | None:
    protocol = ""
    port = None
    ingress = None
    target: dict = {}
    constrained = False
    for expr in expressions:
        if "dnat" in expr:
            target = expr["dnat"]
        elif "counter" not in expr:
            match = expr.get("match", {})
            left = match.get("left")
            if not isinstance(left, dict):
                constrained = True
                continue
            meta, payload = left.get("meta", {}), left.get("payload", {})
            right = match.get("right")
            equal = match.get("op") == "=="
            if meta.get("key") == "iifname":
                if not equal or not isinstance(right, str) or "*" in right or ingress:
                    return None
                ingress = right
            elif equal and meta.get("key") == "l4proto":
                protocol = (
                    {6: "tcp", 17: "udp", 132: "sctp"}.get(right, "")
                    if type(right) is int
                    else right if isinstance(right, str) else ""
                )
            elif (
                equal
                and type(right) is int
                and (
                    payload.get("field") == "dport"
                    or payload == {"base": "transport header", "offset": 16, "len": 16}
                )
            ):
                port = right
                proto = payload.get("protocol")
                if isinstance(proto, str) and proto in _TRANSPORTS:
                    protocol = proto
            else:
                constrained = True
    return _mapping(
        protocol, port, target.get("addr"), target.get("port"), ingress, constrained
    )


def _flag(words: list[str], key: str) -> str:
    try:
        return words[words.index(key) + 1]
    except (ValueError, IndexError):
        return ""


def _number(text: str) -> int | None:
    return int(text) if text.isascii() and text.isdigit() and len(text) <= 5 else None


def _nft_dnat(payload: dict) -> tuple[list[PortMapping], int] | None:
    rules = nft.rules_from(payload)
    if not any(
        chain.get("name") == "prerouting"
        and chain.get("type") == "nat"
        and chain.get("hook") == "prerouting"
        for item in payload.get("nftables", [])
        if (chain := item.get("chain"))
    ):
        return None
    transitions = {
        (rule.chain, expr[0].get("jump", {}).get("target"))
        for rule in rules
        if len(expr := [part for part in rule.expr if "counter" not in part]) == 1
    }
    if (
        not {("prerouting", names.NAT_PREROUTING), (names.NAT_PREROUTING, _DNAT)}
        <= transitions
    ):
        return None
    return _recognized(
        _nft_mapping(rule.expr)
        for rule in rules
        if rule.chain == _DNAT
        and (rule.comment or "").startswith("gadnet:")
        and not (rule.comment or "").startswith("gadnet:hairpin_")
        and any("dnat" in expr for expr in rule.expr)
    )


def _recognized(rows: Iterable[PortMapping | None]) -> tuple[list[PortMapping], int]:
    mappings = []
    unrecognized = 0
    for row in rows:
        if row is None:
            unrecognized += 1
        else:
            mappings.append(row)
    return mappings, unrecognized


async def installed_port_mappings() -> tuple[str, list[PortMapping], int] | None:
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine != "nftables":
        return None
    result = _nft_dnat(await nft.list_table(terse=True))
    return (engine, *result) if result is not None else None


async def saved_port_mapping_counts(
    selector: tuple[int, str | None] | None = None,
) -> tuple[int, int]:
    from ..core.database import get_db

    storage = get_db()
    seen: set[str] = set()
    enabled = disabled = 0
    async for keys in storage.iter_confirmed_key_batches("nat_rules:*", 1000):
        unique = list(dict.fromkeys(key for key in keys if key not in seen))
        seen.update(unique)
        for offset in range(0, len(unique), 100):
            batch = unique[offset : offset + 100]
            for row in await storage.mget_confirmed_records(batch):
                if row is None:
                    continue
                if isinstance(row, str):
                    row = json.loads(row)
                if not isinstance(row, dict):
                    raise ValueError("Invalid saved NAT rule")
                if row.get("nat_type") != "DNAT":
                    continue
                mapping = _mapping(
                    row.get("protocol") or "",
                    row.get("destination_port"),
                    row.get("translated_address"),
                    row.get("translated_port"),
                    row.get("in_interface"),
                    False,
                )
                if mapping is None or not mapping.matches(selector):
                    continue
                if row.get("enabled", True) is True:
                    enabled += 1
                elif row.get("enabled") is False:
                    disabled += 1
    return enabled, disabled
