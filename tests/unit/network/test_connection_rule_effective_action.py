from __future__ import annotations

import re
from pathlib import Path

import pytest

from api.network.firewall import FirewallAction
from api.network.ui.network_map import (
    ConnectionRuleView,
    ConnectionType,
    _action_for_connection_type,
    effective_action_for,
)

_EXPECTED = {
    FirewallAction.ACCEPT: "allow",
    FirewallAction.LOG: "log",
    FirewallAction.DROP: "block",
}
_BUILDER_JS = (
    Path(__file__).resolve().parents[3] / "router/api/static/js/connection-builder.js"
)


@pytest.mark.parametrize("rule_type", list(ConnectionType))
def test_effective_action_follows_the_firewall_mapping(rule_type):
    firewall = _action_for_connection_type(rule_type, warn=False)
    assert effective_action_for(rule_type) == _EXPECTED[firewall]


def test_see_network_is_a_block_and_log_only_is_a_log():
    assert effective_action_for(ConnectionType.SEE_NETWORK) == "block"
    assert effective_action_for(ConnectionType.LOG_ONLY) == "log"


def test_view_serialises_the_verdict_but_the_stored_rule_does_not():
    data = {
        "rule_id": "r1",
        "from_device": "aa:bb:cc:dd:ee:01",
        "to_device": "aa:bb:cc:dd:ee:02",
        "rule_type": "see_network",
        "ports": [],
        "created_by": "admin",
    }
    assert ConnectionRuleView(**data).model_dump()["effective_action"] == "block"
    from api.network.ui.network_map import ConnectionRule

    assert "effective_action" not in ConnectionRule(**data).model_dump()


def test_builder_offers_exactly_the_types_the_firewall_implements():
    source = _BUILDER_JS.read_text(encoding="utf-8")
    match = re.search(r"IMPLEMENTED_TYPES\s*=\s*\[([^\]]*)\]", source)
    assert match, "connection-builder.js lost IMPLEMENTED_TYPES"
    offered = set(re.findall(r"'([a-z_]+)'", match.group(1)))
    implemented = {
        t.value
        for t in ConnectionType
        if t in (ConnectionType.BLOCK_COMMUNICATION, ConnectionType.QUARANTINE)
        or _action_for_connection_type(t, warn=False) != FirewallAction.DROP
    }
    assert offered == implemented


def test_two_way_log_rule_logs_new_connections_both_ways():
    from datetime import UTC, datetime

    from api.network.firewall import FirewallAction
    from api.network.ui.network_map import (
        ConnectionRule,
        ConnectionType,
        NetworkMapService,
        Protocol,
        TrafficDirection,
    )

    def halves(rule_type, action):
        rule = ConnectionRule(
            rule_id="conn_log",
            from_device="aa:00:00:00:00:01",
            to_device="aa:00:00:00:00:02",
            rule_type=rule_type,
            ports=[445],
            protocols=[Protocol.TCP],
            direction=TrafficDirection.BIDIRECTIONAL,
            created_by="admin",
            created_at=datetime.now(UTC),
        )
        return {h[2] for h in NetworkMapService._connection_halves(rule, action)}

    assert halves(ConnectionType.LOG_ONLY, FirewallAction.LOG) == {"from_to", "to_from"}
    assert halves(ConnectionType.ALLOW_COMMUNICATION, FirewallAction.ACCEPT) == {
        "from_to",
        "to_from",
    }
