import asyncio
import re
from collections import Counter
from typing import Any

from ..netfilter import backend, names, nft

_XT_RULE = re.compile(r"^\[(\d+):\d+\] -A (\S+) (.+)$")


def nft_attached_drops(table: dict[str, Any]) -> list[nft.NftRule] | None:
    if not any(
        row.get("chain", {}).get("name") == names.BASE_FORWARD
        and row["chain"].get("hook") == "forward"
        and row["chain"].get("type") == "filter"
        for row in table.get("nftables", [])
    ):
        return None
    dispatch: set[str] = set()
    attached = False
    drops = []
    for rule in nft.rules_from(table):
        body = [part for part in rule.expr if "counter" not in part]
        if rule.chain in {names.BASE_FORWARD, names.COND_DISPATCH}:
            target = rule.verdict.removeprefix("jump ")
            if body != [{"jump": {"target": target}}]:
                continue
            if rule.chain == names.BASE_FORWARD:
                attached |= target == names.COND_DISPATCH
            else:
                dispatch.add(target)
        elif rule.verdict == "drop" and rule.comment in {
            f"gadnet:cond:{rule.chain}",
            f"gadnet:rd:{rule.chain}",
        }:
            drops.append(rule)
    return [rule for rule in drops if rule.chain in dispatch] if attached else []


async def _nft_drops() -> Counter[str] | None:
    rules = nft_attached_drops(await nft.list_table(terse=True))
    if rules is None:
        return None
    counters: Counter[str] = Counter()
    for rule in rules:
        counters[rule.chain] += rule.packets
    return counters


async def observe_conditional_forwarding() -> Counter[str] | None:
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        return await _nft_drops()
    return None
