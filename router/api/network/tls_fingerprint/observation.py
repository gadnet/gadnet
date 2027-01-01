import asyncio
from ipaddress import ip_address

from ..netfilter import backend, names, nft
from .enforcer import NFT_SET_V4, NFT_SET_V6

_NFT_FAMILIES = (
    ("ip", NFT_SET_V4, "ipv4_addr", 4),
    ("ip6", NFT_SET_V6, "ipv6_addr", 6),
)


def _result(
    engine: str, path: str, ipv4: int | None = None, ipv6: int | None = None
) -> dict:
    return {"backend": engine, "path": path, "ipv4_sources": ipv4, "ipv6_sources": ipv6}


def _expressions(rule: nft.NftRule) -> list[dict]:
    return [expression for expression in rule.expr if "counter" not in expression]


def _matching_set(rule: nft.NftRule) -> str | None:
    expressions = _expressions(rule)
    if len(expressions) != 2 or expressions[1] != {"drop": None}:
        return None
    match = expressions[0].get("match")
    if not isinstance(match, dict) or match.get("op") not in {"==", "in"}:
        return None
    for protocol, set_name, _, _ in _NFT_FAMILIES:
        if (
            match.get("left") == {"payload": {"protocol": protocol, "field": "saddr"}}
            and match.get("right") == f"@{set_name}"
        ):
            return set_name
    return None


async def _nft_count(set_name: str, set_type: str, version: int) -> int | None:
    info = await nft.list_set(set_name)
    if info is None or info.name != set_name or info.type != set_type:
        return None
    try:
        sources = {ip_address(value) for value in nft.element_values(info)}
    except (ValueError, TypeError, KeyError):
        return None
    if any(source.version != version or "%" in str(source) for source in sources):
        return None
    return len(sources)


async def _observe_nft() -> dict:
    table = await nft.list_table(terse=True)
    chains = {
        row["chain"]["name"]: row["chain"]
        for row in table.get("nftables", [])
        if "chain" in row
    }
    forward = chains.get(names.BASE_FORWARD, {})
    if not chains:
        return _result("nftables", "unavailable")
    if names.TLS_FP not in chains:
        return _result("nftables", "absent")
    rules = nft.rules_from(table)
    if (
        forward.get("hook") != "forward"
        or forward.get("type") != "filter"
        or not any(
            rule.chain == names.BASE_FORWARD
            and _expressions(rule) == [{"jump": {"target": names.TLS_FP}}]
            for rule in rules
        )
    ):
        return _result("nftables", "detached")
    sets = {_matching_set(rule) for rule in rules if rule.chain == names.TLS_FP}
    if None in sets:
        return _result("nftables", "attached")
    present = [spec for spec in _NFT_FAMILIES if spec[1] in sets]
    counts = await asyncio.gather(
        *(
            _nft_count(name, set_type, version)
            for _, name, set_type, version in present
        ),
        return_exceptions=True,
    )
    by_name: dict[str, int | None] = {NFT_SET_V4: 0, NFT_SET_V6: 0}
    for (_, name, _, _), count in zip(present, counts, strict=True):
        by_name[name] = count if isinstance(count, int) else None
    return _result("nftables", "attached", by_name[NFT_SET_V4], by_name[NFT_SET_V6])


async def observe_tls_firewall() -> dict | None:
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        return await _observe_nft()
    return None
