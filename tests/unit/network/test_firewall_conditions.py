from copy import deepcopy
from datetime import UTC, datetime

import pytest

from api.network.firewall_conditions import compare_rule_conditions
from api.network.firewall_models import FirewallRule
from api.network.netfilter.nft import NftRule


@pytest.fixture
def pair():
    record = FirewallRule(
        rule_id="printer",
        chain="FORWARD",
        action="ACCEPT",
        created_at=datetime.now(UTC),
        created_by="admin",
        family="ipv4",
        source_mac="AA:BB:CC:DD:EE:01",
        dest_ip="192.0.2.20",
        protocol="tcp",
        dest_port="631",
        interface_in="br-lan",
    )
    expressions = [
        {
            "match": {
                "op": "==",
                "left": {"meta": {"key": "iifname"}},
                "right": "br-lan",
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                "right": "192.0.2.20",
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "ether", "field": "saddr"}},
                "right": "aa:bb:cc:dd:ee:01",
            }
        },
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": 631,
            }
        },
        {"counter": {"packets": 3, "bytes": 180}},
        {"accept": None},
    ]
    live = NftRule(
        family="inet",
        table="gadnet",
        chain="GADNET_FW_FORWARD_RULES",
        handle=1,
        comment="gadnet:printer",
        packets=3,
        bytes=180,
        expr=expressions,
    )
    return record, live


def test_kernel_elimination_of_redundant_family_is_equivalent(pair):
    assert compare_rule_conditions(*pair) == "matches"


def test_browser_marker_checks_both_conntrack_direction_and_mark(pair):
    record, live = pair
    record = record.model_copy(update={"browser_exception": "reply"})
    direction = {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "reply"}
    state = {"op": "in", "left": {"ct": {"key": "state"}}, "right": "established"}
    field = {"meta": {"key": "mark"}}
    mark = {"key": field, "value": {"|": [field, 0x40000000]}}
    live.expr[-1:] = [{"match": direction}, {"match": state}, {"mangle": mark}]
    assert compare_rule_conditions(record, live) == "matches"
    direction["right"] = "original"
    assert compare_rule_conditions(record, live) == "mismatch"
    direction["right"] = "reply"
    mark["value"]["|"][1] = 0x80000000
    assert compare_rule_conditions(record, live) == "mismatch"


def test_single_port_range_is_equivalent_to_port(pair):
    record, live = pair
    assert (
        compare_rule_conditions(
            record.model_copy(update={"dest_port": "631:631"}), live
        )
        == "matches"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_mac", "aa:bb:cc:dd:ee:02"),
        ("dest_ip", "192.0.2.21"),
        ("protocol", "udp"),
        ("dest_port", "9100"),
        ("interface_in", "br-iot"),
        ("interface_out", "br-guest"),
        ("source_ip", "192.0.2.5"),
        ("source_port", "9000"),
    ],
)
def test_condition_drift_is_detected(pair, field, value):
    record, live = pair
    assert (
        compare_rule_conditions(record.model_copy(update={field: value}), live)
        == "mismatch"
    )


def test_removed_condition_is_detected(pair):
    record, live = pair
    live.expr.pop(2)
    assert compare_rule_conditions(record, live) == "mismatch"


def test_extra_recognized_condition_is_detected(pair):
    record, live = pair
    live.expr.insert(
        0,
        {
            "match": {
                "op": "==",
                "left": {"meta": {"key": "oifname"}},
                "right": "br-iot",
            }
        },
    )
    assert compare_rule_conditions(record, live) == "mismatch"


def test_contradictory_family_is_not_normalized_away(pair):
    record, live = pair
    live.expr.insert(
        0,
        {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}},
    )
    assert compare_rule_conditions(record, live) == "mismatch"


def test_missing_verdict_is_unknown(pair):
    record, live = pair
    live.expr.pop()
    assert compare_rule_conditions(record, live) == "unknown"


@pytest.mark.parametrize(
    "expression",
    [
        {"limit": {"rate": 1}},
        {
            "match": {
                "op": "!=",
                "left": {"meta": {"key": "iifname"}},
                "right": "br-lan",
            }
        },
        {"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": "new"}},
        {
            "match": {
                "op": "==",
                "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                "right": {"set": [631, 9100]},
            }
        },
        {"match": None},
        {"accept": None, "drop": None},
        {"goto": {"target": "OTHER"}},
    ],
)
def test_unrecognized_conditions_are_unknown(pair, expression):
    record, live = pair
    live.expr.insert(0, deepcopy(expression))
    assert compare_rule_conditions(record, live) == "unknown"


def test_condition_after_verdict_is_unknown(pair):
    record, live = pair
    live.expr.append(live.expr[0])
    assert compare_rule_conditions(record, live) == "unknown"


def test_counters_and_match_order_do_not_change_conditions(pair):
    record, live = pair
    live.expr[:4] = reversed(live.expr[:4])
    live.expr[-2]["counter"]["packets"] = 100000
    assert compare_rule_conditions(record, live) == "matches"
