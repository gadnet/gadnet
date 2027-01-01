import time
from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Network
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.routes import traffic_destinations
from api.admin.voice import assistant_actions as actions
from api.admin.voice import device_ipv6
from api.admin.voice import device_pair_traffic as traffic
from api.admin.voice.assistant_context import Clarification, Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.device_network_state import DnsLeaseEvidence
from api.network.connection_rule_scope import IPv6Neighbor
from api.network.conntrack_broker import Snapshot
from api.network.zones.models import DeviceZoneAssignment

_A = "192.0.2.1"
_B = "192.0.2.2"
_A6 = "fd00:1::1"
_B6 = "fd00:2::2"


@pytest.mark.parametrize(
    ("question", "family"),
    [
        ("Czy widać ruch między Laptop a Drukarka?", None),
        ("Is there traffic between Laptop and Drukarka?", None),
        ("Czy Laptop i Drukarka wymieniają pakiety?", None),
        ("Are Laptop and Drukarka communicating?", None),
        ("Czy widać ruch między Laptop a Drukarka po IPv6?", "ipv6"),
        ("Czy Laptop i Drukarka wymieniają pakiety przez IPv6?", "ipv6"),
        ("Is there traffic between Laptop and Drukarka over IPv6?", "ipv6"),
        ("Are Laptop and Drukarka communicating over IPv4?", "ipv4"),
    ],
)
def test_intent_distinguishes_live_observation_from_policy(question, family):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.target, command.peer) == (
        "get_device_pair_traffic",
        "Laptop",
        "Drukarka",
    )
    assert command.name == family


async def test_pair_read_uses_two_resolved_devices_and_current_admin(monkeypatch):
    reader = AsyncMock(return_value={"success": True, "message": "Observed"})
    monkeypatch.setattr(traffic, "device_pair_traffic_snapshot", reader)
    laptop = {"name": "Laptop", "mac": "02:00:00:00:00:01"}
    printer = {"name": "Printer", "mac": "02:00:00:00:00:02"}
    inventory = Inventory(
        devices=[{"id": "laptop", **laptop}, {"id": "printer", **printer}]
    )
    user = SimpleNamespace(username="alice")
    command = quick_plan_request(
        "Is there traffic between Laptop and Printer over IPv6?", user.username
    )
    step = await actions.prepare(command, inventory, {}, None, user)
    assert (await actions.execute(step, inventory, None, user))["success"]
    reader.assert_awaited_once_with(
        laptop, printer, "en", requester="alice", family="ipv6"
    )
    same = command.model_copy(update={"peer": "Laptop"})
    with pytest.raises(Clarification, match="different devices"):
        await actions.prepare(same, inventory, {}, None, user)


def _row(source, peer, out, reply, identifier, *, reply_to=None, family="ipv4"):
    return (
        f"{family} 2 tcp 6 0 src={source} dst={peer} sport=9876 dport=1234 bytes={out} "
        f"src={peer} dst={reply_to or source} sport=1234 dport=9876 bytes={reply} "
        f"id={identifier} zone=0\n"
    ).encode()


@pytest.mark.parametrize("lease_changes", [True, False])
async def test_live_sample_requires_same_untranslated_flow_and_stable_leases(
    monkeypatch, lease_changes
):
    observed_at = time.time() - 10
    pair = DnsLeaseEvidence(_A, observed_at, "a"), DnsLeaseEvidence(
        _B, observed_at, "b"
    )
    after = (pair[0], pair[1]._replace(revision="renewed")) if lease_changes else pair
    monkeypatch.setattr(traffic, "_leases", AsyncMock(side_effect=[pair, after]))
    monkeypatch.setattr(traffic, "_SAMPLE_INTERVAL", 0.001)
    old = (
        _row(_A, _B, 100, 100, 1)
        + _row(_B, _A, 100, 100, 2)
        + _row(_B, _A, 100, 100, 4)
        + _row(_B, _A, 100, 100, 5, reply_to="192.0.2.9")
    )
    new = (
        _row(_A, _B, 120, 110, 1)
        + _row(_B, _A, 150, 150, 3)
        + _row(_B, _A, 99, 120, 4)
        + _row(_B, _A, 150, 150, 5, reply_to="192.0.2.9")
    )
    read = AsyncMock(side_effect=[Snapshot(1, old), Snapshot(2, new)])
    monkeypatch.setattr(traffic, "snapshot", read)
    assert await traffic._sample_exchange("first", "second") == (
        ("identity_unavailable", None)
        if lease_changes
        else ("observed", {"ipv4": (True, False)})
    )
    assert [call.args for call in read.await_args_list] == [("all",), ("all",)]


async def test_one_dual_stack_sample_keeps_unchanged_identities_only(monkeypatch):
    a6, b6, temporary = _A6.encode(), _B6.encode(), b"fd00:1::9"
    v4 = ({_A.encode(): "first-v4"}, {_B.encode(): "second-v4"})
    v6_before = ({a6: "first-v6", temporary: "old-owner"}, {b6: "second-v6"})
    v6_after = ({a6: "first-v6", temporary: "new-owner"}, {b6: "second-v6"})
    monkeypatch.setattr(traffic, "_ipv4_pair", AsyncMock(return_value=v4))
    monkeypatch.setattr(
        traffic, "_ipv6_pair", AsyncMock(side_effect=[v6_before, v6_after])
    )
    monkeypatch.setattr(traffic, "_SAMPLE_INTERVAL", 0.001)
    old = (
        _row(_A, _B, 100, 100, 1)
        + _row(_A6, _B6, 100, 100, 2, family="ipv6")
        + _row(_B6, temporary.decode(), 100, 100, 3, family="ipv6")
    )
    new = (
        _row(_A, _B, 100, 100, 1)
        + _row(_A6, _B6, 160, 170, 2, family="ipv6")
        + _row(_B6, temporary.decode(), 160, 170, 3, family="ipv6")
    )
    read = AsyncMock(side_effect=[Snapshot(1, old), Snapshot(2, new)])
    monkeypatch.setattr(traffic, "snapshot", read)
    assert await traffic._sample_exchange("first", "second", ("ipv4", "ipv6")) == (
        "observed",
        {"ipv4": (False, False), "ipv6": (True, False)},
    )
    assert read.await_count == 2


async def test_ipv6_identity_requires_reachable_unique_neighbour_on_assigned_bridge(
    monkeypatch,
):
    a_mac = "02:00:00:00:00:01"
    b_mac = "02:00:00:00:00:02"
    stamp = datetime.now(UTC) - timedelta(minutes=5)
    a = device_ipv6.IPv6Identity("first", "br1", "first-assignment", stamp)
    b = device_ipv6.IPv6Identity("second", "br2", "second-assignment", stamp)
    neighbours = [
        IPv6Neighbor(a_mac, _A6, "br1", "REACHABLE"),
        IPv6Neighbor(a_mac, "fd00:1::3", "br1", "REACHABLE"),
        IPv6Neighbor(a_mac, "fd00:1::4", "br1", "STALE"),
        IPv6Neighbor(a_mac, "fd00:1::5", "br1", "REACHABLE"),
        IPv6Neighbor(b_mac, "fd00:1::5", "br2", "STALE"),
        IPv6Neighbor(a_mac, "fd00:1::6", "br2", "REACHABLE"),
        IPv6Neighbor(a_mac, "fd00:2::7", "br1", "REACHABLE"),
        IPv6Neighbor(a_mac, "fe80::a", "br1", "REACHABLE"),
        IPv6Neighbor(b_mac, _B6, "br2", "REACHABLE"),
    ]
    read = AsyncMock(return_value=neighbours)
    monkeypatch.setattr(device_ipv6, "read_ipv6_neighbor_entries", read)
    monkeypatch.setattr(
        device_ipv6,
        "_ipv6_zone_identity",
        AsyncMock(
            side_effect=[
                (a, (IPv6Network("fd00:1::/64"),)),
                (b, (IPv6Network("fd00:2::/64"),)),
            ]
        ),
    )
    assert await device_ipv6.read_ipv6_pair_identities(a_mac, b_mac) == (
        {_A6.encode(): a, b"fd00:1::3": a},
        {_B6.encode(): b},
    )
    read.assert_awaited_once()


async def test_ipv6_zone_identity_requires_current_primary_redis_match(monkeypatch):
    mac = "02:00:00:00:00:01"
    stamp = datetime.now(UTC) - timedelta(minutes=5)
    assignment = DeviceZoneAssignment(
        assignment_id="020000000001_trusted",
        zone_id="trusted",
        device_mac=mac,
        device_name="Laptop",
        assigned_by="admin",
        assigned_at=stamp,
    )
    service = SimpleNamespace(
        find_active_device_by_mac=AsyncMock(return_value=("trusted", assignment))
    )
    zone = SimpleNamespace(bridge_name="br-trusted", subnet_v6="fd00:1::/64")
    import api.network.zones.manager as zones

    monkeypatch.setattr(
        zones,
        "zone_manager",
        SimpleNamespace(device_service=service, zones={"trusted": zone}),
    )
    primary = AsyncMock(return_value=[assignment.model_dump(mode="json")])
    monkeypatch.setattr(
        device_ipv6, "get_db", lambda: SimpleNamespace(mget_primary=primary)
    )
    identity, prefixes = await device_ipv6._ipv6_zone_identity(mac)
    assert identity == device_ipv6.IPv6Identity(
        "trusted", "br-trusted", assignment.assignment_id, stamp
    )
    assert prefixes == (IPv6Network("fd00:1::/64"),)
    primary.assert_awaited_once_with([f"zone_assignment:{assignment.assignment_id}"])
    primary.return_value = [None]
    assert await device_ipv6._ipv6_zone_identity(mac) is None


@pytest.mark.parametrize("mode", ["off", "aggregate", "per-device"])
async def test_pair_observation_respects_privacy_mode_and_limit(monkeypatch, mode):
    settings = SimpleNamespace(
        TRAFFIC_ACCT_MODE=mode,
        TRAFFIC_ACCT_VIEW_RATE_PER_MIN=12,
        traffic_acct_mode_revision="initial",
    )
    monkeypatch.setattr(
        traffic, "get_config", lambda: SimpleNamespace(monitoring=settings)
    )
    limit = AsyncMock()
    monkeypatch.setattr(traffic_destinations, "_limit_traffic_destination_view", limit)
    monkeypatch.setattr(traffic, "ipv6_scoping_enabled", lambda: True)
    sample = AsyncMock(return_value=("observed", {"ipv4": (True, False)}))
    monkeypatch.setattr(traffic, "_sample_exchange", sample)
    from api.infrastructure.logging.audit_logger import audit_logger

    audit = AsyncMock()
    monkeypatch.setattr(audit_logger, "log_security_event", audit)
    result = await traffic.device_pair_traffic_snapshot(
        {"name": "Laptop", "mac": "first"},
        {"name": "Printer", "mac": "second"},
        "en",
        requester="admin",
    )
    if mode == "per-device":
        assert result["data"]["source_initiated"] is True
        assert result["data"]["destination_initiated"] is False
        limit.assert_awaited_once_with("admin", 12)
        sample.assert_awaited_once_with("first", "second", ("ipv4", "ipv6"))
        audit.assert_awaited_once()
    else:
        assert not result["success"]
        limit.assert_not_awaited()
        sample.assert_not_awaited()
        audit.assert_not_awaited()
