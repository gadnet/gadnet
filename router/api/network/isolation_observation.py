import asyncio

from ..infrastructure.validation.validators.unified import validate_mac_address
from .netfilter import backend, names, nft

_FORWARD = "forward"


async def _nft_state(mac: str) -> str:
    from .zones.services.firewall_nft import ISOLATION_MAC_SET

    table, members = await asyncio.gather(
        nft.list_table(terse=True), nft.list_set(ISOLATION_MAC_SET)
    )
    chain_entries = [
        item["chain"] for item in table.get("nftables", []) if "chain" in item
    ]
    has_forward_hook = any(
        chain.get("name") == _FORWARD
        and chain.get("hook") == _FORWARD
        and chain.get("type") == "filter"
        for chain in chain_entries
    )
    has_dispatch = has_drop = False
    expected_jump = [{"jump": {"target": names.ISOLATION}}]
    expected_drop = [
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ether", "field": "saddr"}},
                "right": f"@{ISOLATION_MAC_SET}",
            }
        },
        {"drop": None},
    ]
    for rule in nft.rules_from(table):
        if rule.chain not in {_FORWARD, names.ISOLATION}:
            continue
        conditions = [
            expression for expression in rule.expr if "counter" not in expression
        ]
        if rule.chain == _FORWARD and conditions == expected_jump:
            has_dispatch = True
        if rule.chain == names.ISOLATION and conditions == expected_drop:
            has_drop = True
    if not (
        has_forward_hook
        and has_dispatch
        and has_drop
        and members
        and members.type == "ether_addr"
    ):
        return "incomplete"
    return (
        "loaded"
        if mac.lower() in {entry.lower() for entry in nft.element_values(members)}
        else "not_listed"
    )


async def observe_forward_isolation(mac: str) -> dict[str, str] | None:
    identifier = validate_mac_address(mac)
    if identifier is None:
        return None
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine != "nftables":
        return None
    ipv4 = ipv6 = await _nft_state(identifier)
    if ipv4 == ipv6 == "unavailable":
        return None
    return {"backend": engine, "ipv4": ipv4, "ipv6": ipv6}
