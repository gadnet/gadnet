from dataclasses import replace

import pytest

from api.monitoring.nft_state import TableView
from api.network.firewall_nft import DISPATCH
from api.network.firewall_order import mismatched_forward_owners
from api.network.netfilter import names, nft

OWNERS = (names.FW_FORWARD_EARLY, names.FW_FORWARD, names.FW_FORWARD_POST)


@pytest.fixture
def view():
    return TableView(
        chains=list(DISPATCH)
        + [target for targets in DISPATCH.values() for target in targets],
        rules=[
            nft.NftRule(
                family="inet",
                table="gadnet",
                chain=owner,
                handle=index,
                comment="",
                packets=0,
                bytes=0,
                expr=[{"jump": {"target": target}}],
            )
            for owner, targets in DISPATCH.items()
            for index, target in enumerate(targets)
        ],
    )


def test_production_dispatch_matches(view):
    assert mismatched_forward_owners(view) == []


@pytest.mark.parametrize("owner", OWNERS)
@pytest.mark.parametrize(
    "defect",
    [
        "missing_owner",
        "missing_target",
        "missing_jump",
        "reversed",
        "duplicate",
        "accept",
        "conditional",
        "goto",
    ],
)
def test_dispatch_corruption_is_detected(view, owner, defect):
    indices = [index for index, rule in enumerate(view.rules) if rule.chain == owner]
    first, second = indices[:2]
    if defect == "missing_owner":
        view.chains.remove(owner)
    elif defect == "missing_target":
        view.chains.remove(DISPATCH[owner][0])
    elif defect == "missing_jump":
        view.rules.pop(first)
    elif defect == "reversed":
        view.rules[first], view.rules[second] = view.rules[second], view.rules[first]
    elif defect == "duplicate":
        view.rules.insert(first, view.rules[first])
    elif defect == "accept":
        view.rules.insert(first, replace(view.rules[first], expr=[{"accept": None}]))
    elif defect == "conditional":
        view.rules[first].expr.insert(
            0,
            {
                "match": {
                    "op": "==",
                    "left": {"meta": {"key": "iifname"}},
                    "right": "br-lan",
                }
            },
        )
    elif defect == "goto":
        view.rules[first] = replace(
            view.rules[first], expr=[{"goto": {"target": DISPATCH[owner][0]}}]
        )
    assert mismatched_forward_owners(view) == [owner]


def test_counters_do_not_change_dispatch_order(view):
    for rule in view.rules:
        rule.expr.insert(0, {"counter": {"packets": 10, "bytes": 200}})
    assert mismatched_forward_owners(view) == []


def test_leaf_rule_contents_and_input_order_are_outside_scope(view):
    view.rules[:] = [rule for rule in view.rules if rule.chain != names.FW_INPUT]
    view.rules.append(
        nft.NftRule(
            family="inet",
            table="gadnet",
            chain=DISPATCH[names.FW_FORWARD][0],
            handle=999,
            comment="",
            packets=0,
            bytes=0,
            expr=[{"drop": None}],
        )
    )
    assert mismatched_forward_owners(view) == []
