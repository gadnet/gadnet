from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Literal

from ..network.netfilter import names, nft

NAT_CHAINS: frozenset[str] = frozenset(
    {
        names.BASE_PREROUTING,
        names.BASE_NAT_OUTPUT,
        names.BASE_POSTROUTING,
        *names.PREROUTING_DISPATCH,
        *names.NAT_OUTPUT_DISPATCH,
        *names.POSTROUTING_DISPATCH,
    }
)


@dataclass(frozen=True)
class TableView:

    chains: list[str]
    rules: list[nft.NftRule]
    input_policy: Literal["accept", "drop"] | None = None
    observed_at: float | None = None


@dataclass(frozen=True)
class DispatchStatus:

    present: bool
    rule_count: int
    in_order: int
    missing: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)

    @property
    def intact(self) -> bool:
        return (
            self.present
            and self.in_order == len(names.FORWARD_DISPATCH)
            and not self.unexpected
        )


_cache: tuple[float, int, TableView] | None = None
_inflight: tuple[int, asyncio.Task[TableView]] | None = None
_CACHE_SECONDS_DEFAULT = 25


def _cache_seconds() -> float:
    from ..core.config import _get_system_value

    try:
        return max(
            0.0,
            float(
                _get_system_value(
                    "NFT_STATE_CACHE_SECONDS", _CACHE_SECONDS_DEFAULT, int
                )
            ),
        )
    except (TypeError, ValueError):
        return float(_CACHE_SECONDS_DEFAULT)


def clear_cache() -> None:
    global _cache, _inflight
    _cache = None
    _inflight = None


async def read_table(*, max_age: float | None = None) -> TableView:
    global _inflight

    limit = _cache_seconds() if max_age is None else max(0.0, float(max_age))
    generation = nft.write_generation()
    now = time.monotonic()
    if (
        _cache is not None
        and limit > 0
        and _cache[1] == generation
        and now - _cache[0] < limit
    ):
        return _cache[2]
    pending = _inflight
    if (
        pending is None
        or pending[0] != generation
        or pending[1].done()
        or pending[1].get_loop() is not asyncio.get_running_loop()
    ):
        task = asyncio.create_task(_read_view(generation, now))
        _inflight = (generation, task)
        task.add_done_callback(
            lambda done: None if done.cancelled() else done.exception()
        )
    else:
        task = pending[1]
    try:
        return await asyncio.shield(task)
    finally:
        if task.done() and _inflight is not None and _inflight[1] is task:
            _inflight = None


async def _read_view(generation: int, started: float) -> TableView:
    global _cache

    data = await nft.list_table(terse=True)
    chains = [
        item["chain"]
        for item in data.get("nftables", [])
        if isinstance(item, dict) and isinstance(item.get("chain"), dict)
    ]
    policy = next(
        (
            chain.get("policy")
            for chain in chains
            if chain.get("family") == names.FAMILY
            and chain.get("table") == names.TABLE
            and chain.get("name") == names.BASE_INPUT
            and chain.get("hook") == "input"
            and chain.get("type") == "filter"
        ),
        None,
    )
    view = TableView(
        chains=[chain["name"] for chain in chains],
        rules=nft.rules_from(data),
        input_policy=policy if policy in ("accept", "drop") else None,
        observed_at=started,
    )
    if (
        nft.write_generation() == generation
        and _inflight is not None
        and _inflight[1] is asyncio.current_task()
    ):
        _cache = (started, generation, view)
    return view


def is_filter_chain(chain: str) -> bool:
    return chain not in NAT_CHAINS


def filter_summary(view: TableView) -> dict[str, Any]:
    chains: dict[str, dict[str, int]] = {
        c: {"rule_count": 0, "packets": 0, "bytes": 0}
        for c in view.chains
        if is_filter_chain(c)
    }
    total = 0
    for rule in view.rules:
        if not is_filter_chain(rule.chain):
            continue
        entry = chains.setdefault(
            rule.chain, {"rule_count": 0, "packets": 0, "bytes": 0}
        )
        entry["rule_count"] += 1
        entry["packets"] += rule.packets
        entry["bytes"] += rule.bytes
        total += 1
    return {"rule_count": total, "chains": chains}


def filter_rule_count(view: TableView) -> int:
    return sum(1 for r in view.rules if is_filter_chain(r.chain))


def forward_dispatch(view: TableView) -> DispatchStatus:
    present = names.BASE_FORWARD in view.chains
    targets = [
        r.verdict.split(" ", 1)[1] if r.verdict.startswith("jump ") else r.verdict
        for r in view.rules
        if r.chain == names.BASE_FORWARD
    ]
    expected = names.FORWARD_DISPATCH
    in_order = 0
    for got, want in zip(targets, expected):
        if got != want:
            break
        in_order += 1
    return DispatchStatus(
        present=present,
        rule_count=len(targets),
        in_order=in_order,
        missing=[c for c in expected if c not in targets],
        unexpected=[t or "(no verdict)" for t in targets if t not in expected],
    )


def zone_chain_name(zone_id: str) -> str:
    return f"ZONE_{zone_id.upper().replace('-', '_')}"


def has_masquerade(view: TableView) -> bool:
    return any(r.verdict == "masquerade" for r in view.rules)


__all__ = [
    "NAT_CHAINS",
    "DispatchStatus",
    "TableView",
    "filter_rule_count",
    "filter_summary",
    "forward_dispatch",
    "has_masquerade",
    "is_filter_chain",
    "read_table",
    "zone_chain_name",
]
