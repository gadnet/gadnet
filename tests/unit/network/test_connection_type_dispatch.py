import pytest

from api.network.firewall import FirewallAction
from api.network.ui.network_map import (
    ConnectionType,
    _action_for_connection_type,
)


@pytest.mark.parametrize(
    "rt, expected",
    [
        (ConnectionType.ALLOW_COMMUNICATION, FirewallAction.ACCEPT),
        (ConnectionType.LOG_ONLY, FirewallAction.LOG),
        (ConnectionType.BLOCK_COMMUNICATION, FirewallAction.DROP),
        (ConnectionType.QUARANTINE, FirewallAction.DROP),
    ],
)
def test_dispatch_distinct_semantics(rt, expected):
    assert _action_for_connection_type(rt) == expected


@pytest.mark.parametrize(
    "rt",
    [
        ConnectionType.SEE_NETWORK,
        ConnectionType.PRIORITY_TRAFFIC,
        ConnectionType.RATE_LIMITED,
        ConnectionType.SCHEDULED_ACCESS,
        ConnectionType.INTERNET_ONLY,
        ConnectionType.HUB_ONLY,
    ],
)
def test_unsupported_types_default_to_drop(rt):
    assert _action_for_connection_type(rt) == FirewallAction.DROP


def test_log_only_does_not_drop_traffic():
    assert _action_for_connection_type(ConnectionType.LOG_ONLY) != FirewallAction.DROP
    assert _action_for_connection_type(ConnectionType.LOG_ONLY) == FirewallAction.LOG


def test_dispatch_covers_every_connection_type():
    for rt in ConnectionType:
        result = _action_for_connection_type(rt)
        assert isinstance(result, FirewallAction)
