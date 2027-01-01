from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from api.network import connection_rule_flows as flows
from api.network import connection_rule_scope as scope
from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    Protocol,
    TrafficDirection,
)

A = "aa:00:00:00:00:01"
B = "aa:00:00:00:00:02"


def grant(**overrides):
    data = {
        "rule_id": "conn_test",
        "from_device": A,
        "to_device": B,
        "rule_type": ConnectionType.ALLOW_COMMUNICATION,
        "ports": [443],
        "protocols": [Protocol.TCP],
        "direction": TrafficDirection.FROM_TO,
        "created_by": "admin",
        "created_at": datetime.now(UTC),
        "scoped": True,
        "scoped_addresses": {
            A: ["192.168.1.20", "fd00::20"],
            B: ["192.168.1.30", "fd00::30"],
        },
    }
    data.update(overrides)
    return ConnectionRule(**data)


@pytest.fixture
def runner(monkeypatch):
    monkeypatch.setattr(scope, "resolve_peer_addresses", AsyncMock(return_value={}))
    command = AsyncMock(return_value=(0, b"", b""))
    monkeypatch.setattr(flows, "run_command_with_timeout", command)
    return command


@pytest.mark.asyncio
async def test_cuts_saved_lease_addresses_in_both_families_and_only_granted_port(
    runner,
):
    await flows.cut_connection_flows(grant())
    commands = [call.args[0] for call in runner.await_args_list]
    from api.infrastructure.validation.validators.command_validator import (
        CommandValidator,
    )

    assert all(CommandValidator().validate_command(cmd).is_valid for cmd in commands)
    assert commands == [
        [
            "doas",
            "/usr/sbin/conntrack",
            "-D",
            "-f",
            "ipv4",
            "-s",
            "192.168.1.20",
            "-d",
            "192.168.1.30",
            "-p",
            "tcp",
            "--dport",
            "443",
        ],
        [
            "doas",
            "/usr/sbin/conntrack",
            "-D",
            "-f",
            "ipv6",
            "-s",
            "fd00::20",
            "-d",
            "fd00::30",
            "-p",
            "tcp",
            "--dport",
            "443",
        ],
    ]


@pytest.mark.asyncio
async def test_reverse_direction_matches_original_tuple(runner):
    await flows.cut_connection_flows(grant(direction=TrafficDirection.TO_FROM))
    cmd = runner.await_args_list[0].args[0]
    assert cmd[cmd.index("-s") + 1] == "192.168.1.30"
    assert cmd[cmd.index("-d") + 1] == "192.168.1.20"


@pytest.mark.asyncio
async def test_bidirectional_allow_has_one_initiating_tuple_per_family(runner):
    await flows.cut_connection_flows(grant(direction=TrafficDirection.BIDIRECTIONAL))
    assert runner.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind", [ConnectionType.BLOCK_COMMUNICATION, ConnectionType.LOG_ONLY]
)
async def test_removing_a_block_or_log_does_not_cut_sessions(runner, kind):
    await flows.cut_connection_flows(grant(rule_type=kind))
    runner.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rc, err, fails",
    [
        (1, b"conntrack: 0 flow entries have been deleted.", False),
        (1, b"Operation failed: must be root", True),
        (2, b"bad arguments", True),
    ],
)
async def test_empty_match_is_idempotent_but_errors_require_retry(
    runner, rc, err, fails
):
    runner.return_value = (rc, b"", err)
    if fails:
        with pytest.raises(RuntimeError, match="withdraw"):
            await flows.cut_connection_flows(grant())
    else:
        await flows.cut_connection_flows(grant())


@pytest.mark.asyncio
async def test_all_ports_never_widens_the_peer_addresses(runner):
    await flows.cut_connection_flows(grant(ports=[]))
    assert all("--dport" not in call.args[0] for call in runner.await_args_list)
    assert all(
        "-s" in call.args[0] and "-d" in call.args[0] for call in runner.await_args_list
    )
