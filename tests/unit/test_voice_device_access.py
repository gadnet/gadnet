from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock, call

import pytest

from api.admin.voice import device_access
from api.network import firewall_verification
from api.network.internet_access import learning, service
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
)
from api.network.internet_access.planner import ActiveRule, Plan
from api.network.reachability import PeerInfo, ReachabilityContext, ZonePolicy


async def test_named_firewall_evidence_rejects_missing_device_identifier(monkeypatch):
    check = AsyncMock()
    monkeypatch.setattr(firewall_verification, "check_forward_structure", check)
    answer = await device_access.device_firewall_snapshot("Laptop", "", "en")
    assert not answer["success"]
    check.assert_not_awaited()


@pytest.mark.parametrize(
    ("status", "rule_status", "condition_status", "success", "label"),
    [
        ("matches", "present", "matches", True, "checked rule conditions match"),
        ("matches", "present", "mismatch", True, "Some rule conditions differ"),
        ("mismatch", "mismatch", "unknown", True, "missing or differ"),
        (
            "matches",
            "not_applicable",
            "not_applicable",
            True,
            "no recorded identifiers",
        ),
        ("matches", "unknown", "unknown", True, "could not be compared"),
        ("unknown", None, None, False, "could not be verified"),
        ("unsupported", None, None, False, "requires an active nftables"),
        ("not_applicable", None, None, True, "after first-time setup"),
    ],
)
async def test_named_firewall_evidence_reports_distinct_results(
    monkeypatch, status, rule_status, condition_status, success, label
):
    mac = "02:00:00:00:00:01"
    records = (
        firewall_verification.ConnectionRuleRecordCheck(
            status=rule_status,
            condition_status=condition_status,
            checked_rules=2 if rule_status in {"present", "mismatch"} else 0,
            missing_rule_ids=["internal-id"] if rule_status == "mismatch" else [],
        )
        if rule_status
        else None
    )
    check = AsyncMock(
        return_value=firewall_verification.FirewallStructureCheck(
            status=status,
            owner_dispatch_status="mismatch",
            connection_rules=records,
        )
    )
    monkeypatch.setattr(firewall_verification, "check_forward_structure", check)
    enforced = status != "not_applicable"
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=enforced)
    )

    answer = await device_access.device_firewall_snapshot("Laptop", mac, "en")

    check.assert_awaited_once_with(enforced=enforced, device_mac=mac)
    assert answer["success"] is success
    assert label in answer["message"]
    assert answer["data"]["dispatch"] == status
    assert "internal-id" not in repr(answer)
    if records:
        assert answer["data"]["owner_order"] == "mismatch"
        assert answer["data"]["rule_records"] == rule_status
        assert answer["data"]["rule_conditions"] == condition_status
        assert answer["data"]["missing_rules"] == len(records.missing_rule_ids)


@pytest.mark.parametrize("missing", [False, True])
async def test_device_access_reports_direction_and_never_guesses_from_partial_state(
    monkeypatch, missing
):
    a = "02:AA:00:00:00:01"
    b = "02:00:00:00:00:02"
    context = ReachabilityContext(
        enforced=True,
        zones={
            "guest": ZonePolicy("guest", True, {"trusted": False}),
            "trusted": ZonePolicy("trusted", True, {"guest": True}),
        },
        peers={
            a: PeerInfo(a, "Laptop", "192.0.2.1", "guest", "guest"),
            b: PeerInfo(b, "Printer", "192.0.2.2", "trusted", "trusted"),
        },
        notes={"connection_rules_unknown"} if missing else set(),
    )
    read = AsyncMock(return_value=context)
    monkeypatch.setattr(device_access, "build_reachability_context", read)
    result = await device_access.device_access_snapshot(
        {"name": "Laptop", "mac": a.lower()},
        {"name": "Printer", "mac": b},
        "en",
    )
    assert result["success"] is not missing
    if not missing:
        directions = result["data"]["directions"]
        assert [row["access"] for row in directions] == ["none", "full"]
        assert [row["reason_codes"] for row in directions] == [
            ["zone_matrix_denies"],
            ["zone_matrix_allows"],
        ]
    assert a not in str(result) and b not in str(result)
    read.assert_awaited_once_with(peer_macs=frozenset({a, b}))


@pytest.mark.parametrize(
    ("mode", "zone_allowed", "expected"),
    [
        ("block_all", True, "blocked"),
        ("allowlist", True, "limited"),
        ("allow_all", True, "allowed"),
        (None, True, None),
        (None, False, "blocked"),
    ],
)
async def test_device_internet_uses_applied_plan_over_zone_defaults(
    monkeypatch, mode, zone_allowed, expected
):
    mac = "02:AA:00:00:00:01"
    context = ReachabilityContext(
        enforced=True,
        zones={"trusted": ZonePolicy("trusted", zone_allowed, {})},
        peers={mac: PeerInfo(mac, "Laptop", "192.0.2.1", "trusted", "trusted")},
    )
    plan = (
        Plan(devices={mac.lower(): ActiveRule("private-rule-id", mode, ("profile",))})
        if mode
        else None
    )
    read = AsyncMock(return_value=context)
    monkeypatch.setattr(device_access, "build_reachability_context", read)
    monkeypatch.setattr(service, "stable_applied_plan", lambda: plan)

    result = await device_access.device_internet_snapshot("Laptop", mac.lower(), "en")

    assert result["success"] is (expected is not None)
    assert result.get("data", {}).get("access") == expected
    assert "private-rule-id" not in str(result)
    read.assert_awaited_once_with(peer_macs=frozenset({mac}), wan_only=True)


@pytest.mark.parametrize(
    ("language", "expected"),
    [("en", "lacks enough policy evidence"), ("pl", "nie ma wystarczających danych")],
)
async def test_device_internet_reports_missing_firewall_evidence(
    monkeypatch, language, expected
):
    mac = "02:AA:00:00:00:01"
    context = ReachabilityContext(
        enforced=True,
        zones={"trusted": ZonePolicy("trusted", True, {})},
        peers={mac: PeerInfo(mac, "Laptop", "192.0.2.1", "trusted", "trusted")},
        notes={"connection_rules_unknown"},
    )
    monkeypatch.setattr(
        device_access, "build_reachability_context", AsyncMock(return_value=context)
    )

    result = await device_access.device_internet_snapshot("Laptop", mac, language)

    assert result["success"] is False
    assert expected in result["message"]


async def test_applied_plan_is_unavailable_during_enforcement(monkeypatch):
    monkeypatch.setattr(service, "_last_plan", Plan())
    assert service.stable_applied_plan() is service.last_plan()
    async with service._lock:
        assert service.stable_applied_plan() is None


@pytest.mark.parametrize("confirmed", [True, False])
async def test_installed_internet_policy_requires_current_ingress(
    monkeypatch, confirmed
):
    from api.admin.voice import device_routing
    from api.network.internet_access import observation
    from api.network.zones import manager

    mac = "02:00:00:00:00:09"
    address = IPv4Address("192.0.2.9")
    read = AsyncMock(return_value=(address, "br-guest") if confirmed else None)
    monkeypatch.setattr(device_routing, "_device_ingress", read)
    zone = AsyncMock(return_value="guest")
    monkeypatch.setattr(manager, "zone_manager", SimpleNamespace(get_zone_for_ip=zone))
    rules = AsyncMock(
        return_value={
            "backend": "nftables",
            "path": "attached",
            "scope": "device",
            "accept_rules": 0,
            "reject_rules": 2,
        }
    )
    monkeypatch.setattr(observation, "observe_ipv4_policy", rules)

    result = await device_access.device_internet_runtime_snapshot("Laptop", mac, "en")

    assert result["success"] is confirmed
    if confirmed:
        assert result["data"]["basis"] == "installed_ipv4_internet_access"
        assert "2 reject rules" in result["message"]
        rules.assert_awaited_once_with(mac, address, "br-guest", "guest")
    else:
        rules.assert_not_awaited()


@pytest.mark.parametrize(
    ("case", "expected_state", "count"),
    [
        ("recorded", "recorded", 2),
        ("no_rows", "recorded", 0),
        ("retention", "recorded", 1),
        ("no_rule", "no_device_rule", None),
        ("learning_off", "learning_off", None),
        ("disabled", "learning_off", None),
        ("moved", None, None),
        ("bad_timestamp", None, None),
        ("future_timestamp", None, None),
        ("redis_unavailable", None, None),
    ],
)
async def test_device_refusals_reads_own_rule_revision_without_exposing_targets(
    monkeypatch, case, expected_state, count
):
    mac = "02:00:00:00:00:09"
    now = datetime(2026, 12, 3, 10, tzinfo=UTC)
    revised_at = now - timedelta(days=2 if case == "retention" else 0, minutes=2)
    rule = InternetRule(
        scope="device",
        target=mac,
        mode="block_all",
        learn=case != "learning_off",
        enabled=case != "disabled",
        updated_at=revised_at,
    )
    shared = InternetRule(scope="zone", target="guest", mode="block_all", learn=True)

    def policy(rules):
        return InternetPolicy(rules=[shared, *rules]).model_dump(mode="json")

    raw = policy([] if case == "no_rule" else [rule])
    moved = rule.model_copy(update={"target": "02:00:00:00:00:11", "updated_at": now})
    last_observed = int(now.timestamp()) - 31
    records = {
        "192.0.2.2:443/tcp": last_observed,
        "192.0.2.3:443/tcp": last_observed - (86400 if case == "retention" else 10),
        "192.0.2.4:53/udp": int(revised_at.timestamp()),
    }
    if case == "bad_timestamp":
        records["private"] = True
    if case == "future_timestamp":
        records["private"] = int(now.timestamp()) + 1
    read = AsyncMock(
        side_effect=(
            OSError("private path")
            if case == "redis_unavailable"
            else [
                [raw],
                [
                    policy([moved]) if case == "moved" else raw,
                    None if case == "no_rows" else records,
                ],
            ]
        )
    )
    monkeypatch.setattr(
        "api.core.database.get_db", lambda: SimpleNamespace(mget_primary=read)
    )
    monkeypatch.setattr(learning, "time", SimpleNamespace(time=now.timestamp))
    monkeypatch.setattr(learning, "learn_days", lambda: 1)

    result = await device_access.device_internet_refusals_snapshot("Laptop", mac, "en")

    assert result["success"] is (expected_state is not None)
    assert "private" not in repr(result) and "192.0.2." not in repr(result)
    assert mac not in repr(result) and rule.rule_id not in repr(result)
    expected_calls = [call([service.POLICY_KEY])]
    if case not in {"no_rule", "learning_off", "disabled", "redis_unavailable"}:
        expected_calls.append(
            call([service.POLICY_KEY, learning.refused_key(rule.rule_id)])
        )
    assert read.await_args_list == expected_calls
    if expected_state is not None:
        assert result["data"]["state"] == expected_state
        assert result["data"]["basis"] == "recorded_internet_access_refusals"
    if count is not None:
        assert result["data"]["distinct_destinations"] == count
        assert result["data"]["last_observed_at"] == (
            datetime.fromtimestamp(last_observed, UTC).isoformat() if count else None
        )


@pytest.mark.parametrize(
    (
        "destination",
        "port",
        "zone_enabled",
        "member",
        "has_ingress",
        "verdict",
        "reason",
    ),
    [
        ("8.8.8.8", 443, True, True, True, "allowed", "profile_matches"),
        ("8.8.8.8", 80, True, True, True, "blocked", "outside_profiles"),
        ("8.8.8.8", 443, True, None, True, None, None),
        ("8.8.8.8", 443, False, True, True, "blocked", "zone_off"),
        ("8.8.8.8", 443, True, True, False, None, None),
        ("8.8.8.8", None, True, True, True, None, None),
        ("192.0.2.9", 443, True, True, True, None, None),
        ("224.0.0.1", 443, True, True, True, None, None),
    ],
)
async def test_device_internet_destination_reads_applied_policy_and_live_sets(
    monkeypatch, destination, port, zone_enabled, member, has_ingress, verdict, reason
):
    from api.admin.voice import device_routing
    from api.network.dns_filter import conditional_destination
    from api.network.zones import manager

    mac = "02:00:00:00:00:09"
    profile = InternetProfile(
        name="private profile", domains=["example.com"], ports=[443]
    )
    plan = Plan(
        devices={mac: ActiveRule("private-rule", "allowlist", (profile.profile_id,))},
        profiles={profile.profile_id: profile},
    )
    ingress = AsyncMock(
        return_value=(IPv4Address("192.0.2.5"), "br-guest") if has_ingress else None
    )
    zone = AsyncMock(return_value="guest")
    monkeypatch.setattr(device_routing, "_device_ingress", ingress)
    monkeypatch.setattr(manager, "zone_manager", SimpleNamespace(get_zone_for_ip=zone))
    monkeypatch.setattr(
        service,
        "_zones",
        AsyncMock(
            return_value={"guest": SimpleNamespace(internet_access=zone_enabled)}
        ),
    )
    monkeypatch.setattr(service, "last_plan", lambda: plan)
    set_lookup = AsyncMock(return_value=member)
    monkeypatch.setattr(service.sets, "ipv4_set_contains", set_lookup)
    monkeypatch.setattr(
        conditional_destination,
        "observe_destination_drops",
        AsyncMock(return_value=None),
    )

    result = await device_access.device_internet_destination_snapshot(
        "Laptop", mac, destination, port, "en"
    )

    assert result["success"] is (verdict is not None)
    assert "private" not in repr(result) and profile.profile_id not in repr(result)
    assert mac not in repr(result) and "192.0.2.5" not in repr(result)
    if verdict is not None:
        assert result["data"] == {
            "basis": "applied_ipv4_internet_access",
            "destination": destination,
            "port": port,
            "verdict": verdict,
            "reason": reason,
        }
        assert "Connectivity remains unverified" in result["message"]
    if port == 443 and has_ingress and zone_enabled and destination == "8.8.8.8":
        set_lookup.assert_awaited_once_with(
            profile.profile_id, IPv4Address(destination)
        )
    else:
        set_lookup.assert_not_awaited()


@pytest.mark.parametrize(
    ("stable", "protocol", "address_match", "expected_port_protocols"),
    [
        (True, None, True, ["tcp"]),
        (True, "tcp", False, ["tcp"]),
        (True, "udp", True, []),
        (True, "udp", False, []),
        (False, None, True, []),
    ],
)
async def test_device_destination_requires_stable_identity_for_live_conditional_drop(
    monkeypatch, stable, protocol, address_match, expected_port_protocols
):
    from api.admin.voice import device_routing
    from api.network.dns_filter import conditional_destination
    from api.network.zones import manager

    ingress = (IPv4Address("192.0.2.5"), "br-guest")
    monkeypatch.setattr(
        device_routing,
        "_device_ingress",
        AsyncMock(side_effect=[ingress, ingress if stable else None]),
    )
    monkeypatch.setattr(
        manager,
        "zone_manager",
        SimpleNamespace(get_zone_for_ip=AsyncMock(return_value="guest")),
    )
    monkeypatch.setattr(service, "preview_destination", AsyncMock(return_value=None))
    observe = AsyncMock(
        return_value=conditional_destination.DestinationDrops(address_match, ("tcp",))
    )
    monkeypatch.setattr(conditional_destination, "observe_destination_drops", observe)

    result = await device_access.device_internet_destination_snapshot(
        "Laptop", "02:00:00:00:00:09", "8.8.8.8", 443, "en", protocol=protocol
    )
    observe.assert_awaited_once_with(ingress[0], IPv4Address("8.8.8.8"), 443)
    assert result["success"] is stable
    if stable:
        assert result["data"]["conditional_forwarding"] == {
            "address_match": address_match,
            "port_protocols": expected_port_protocols,
        }
        assert result["data"].get("protocol") == protocol
        assert (
            "matches this device and destination port for TCP" in result["message"]
        ) is bool(expected_port_protocols)
        assert "Connectivity remains unverified" in result["message"]
    else:
        assert "data" not in result
