from __future__ import annotations

from typing import TYPE_CHECKING

from .netfilter import names

if TYPE_CHECKING:
    from ..monitoring.nft_state import TableView
    from .netfilter.nft import NftRule


def _unconditional_jump(rule: NftRule) -> str | None:
    target = None
    for expression in rule.expr:
        if not isinstance(expression, dict) or len(expression) != 1:
            return None
        if "counter" in expression:
            continue
        jump = expression.get("jump")
        if (
            target is not None
            or not isinstance(jump, dict)
            or set(jump) != {"target"}
            or not isinstance(jump["target"], str)
        ):
            return None
        target = jump["target"]
    return target


def mismatched_forward_owners(view: TableView) -> list[str]:
    from .firewall_nft import DISPATCH

    owners = (names.FW_FORWARD_EARLY, names.FW_FORWARD, names.FW_FORWARD_POST)
    present = set(view.chains)
    actual: dict[str, list[str | None]] = {owner: [] for owner in owners}
    for rule in view.rules:
        if rule.chain in actual:
            actual[rule.chain].append(_unconditional_jump(rule))
    return [
        owner
        for owner in owners
        if owner not in present
        or not set(DISPATCH[owner]).issubset(present)
        or actual[owner] != list(DISPATCH[owner])
    ]
