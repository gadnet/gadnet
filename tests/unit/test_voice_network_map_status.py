from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin import dashboard_prewarm
from api.admin.routes import _audit_query, voice
from api.admin.voice import (
    assistant_actions,
    assistant_session,
    device_observations,
    network_map_status,
)
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status
from api.core.database_keys import DatabaseKeys
from api.network.ui import network_map


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Kto jest online?", None),
        ("Which devices are online?", None),
        ("Which devices are online in my network?", None),
        ("Kto jest online w gościnnej?", "gościnnej"),
        ("Which devices are online in the guest zone?", "guest"),
    ],
)
def test_online_list_questions_select_list_and_optional_zone(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_online_device_list"
    assert command.target == target


async def test_real_cache_shape_and_refresh_boundary(monkeypatch):
    service = network_map.network_map_service
    topology = network_map.NetworkTopology()
    current = network_map.NetworkMapResponse(
        devices=[], connections=[], topology=topology
    )
    record = current.model_dump(mode="json")
    read = AsyncMock(return_value=[record])
    panel_read = AsyncMock(return_value=record)
    monkeypatch.setattr(network_map, "db", SimpleNamespace(mget_primary=read))
    monkeypatch.setattr(dashboard_prewarm, "db", SimpleNamespace(get=panel_read))
    monkeypatch.setattr(service, "_network_map_cache_ttl", lambda: 60)
    monkeypatch.setattr(
        dashboard_prewarm, "_network_map_refresh_margin_seconds", lambda: 10
    )

    answer = await read_status("get_network_map_overview", "en")
    assert answer.success and answer.details["devices"] == 0
    assert answer.details["snapshot_at"] == current.last_updated.isoformat()
    read.assert_awaited_once_with([network_map.DEFAULT_NETWORK_MAP_CACHE_KEY])
    assert not await dashboard_prewarm._network_map_due_for_refresh()
    panel_read.assert_awaited_once_with(network_map.DEFAULT_NETWORK_MAP_CACHE_KEY)

    record["last_updated"] = (datetime.now(UTC) - timedelta(seconds=55)).isoformat()
    assert await dashboard_prewarm._network_map_due_for_refresh()
    assert (await read_status("get_network_map_overview", "en")).success
    record["last_updated"] = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    assert not (await read_status("get_network_map_overview", "en")).success
    record["last_updated"] = (datetime.now(UTC) + timedelta(seconds=30)).isoformat()
    assert not (await read_status("get_network_map_overview", "en")).success


@pytest.mark.parametrize(
    "prompt",
    [
        *READ_EXAMPLES["get_zone_online_devices"],
        "Ile urządzeń online w każdej strefie?",
        "Ile jest online w każdej strefie?",
        "How many online devices are in each zone?",
        "How many devices are now online in every zone?",
    ],
)
def test_online_counts_intent(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == ("get_zone_online_devices", None)


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Ile urządzeń jest online w strefie gościnnej?", "gościnnej"),
        ("Ile jest online w gościnnej?", "gościnnej"),
        ("Ile online w strefie «Biuro i dom»?", "Biuro i dom"),
        ("How many devices are online in the guest zone?", "guest"),
        ("How many devices are online in zone Guest?", "Guest"),
        ("How many online devices in Guests?", "Guests"),
    ],
)
def test_named_zone_online_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == ("get_zone_online_devices", target)


async def test_named_zone_read_preserves_following_wan_request():
    prompt = "How many devices are online in the guest zone and what is my WAN IP?"
    assert quick_read_request(prompt, "admin") is None
    plan = quick_plan_request(prompt, "admin")
    assert plan is not None
    assert [(step.operation, step.target) for step in plan.steps] == [
        ("get_zone_online_devices", "guest"),
        ("get_wan_address", None),
    ]
    prepared = await assistant_actions.prepare(
        plan.steps[0], Inventory(), {}, None, None
    )
    assert prepared.operation == "get_zone_online_devices"
    assert prepared.params["target"] == "guest"


@pytest.mark.parametrize(
    "prompt",
    [
        *READ_EXAMPLES["get_online_device_count"],
        "Ile mam urządzeń online?",
        "Ile urządzeń jest teraz w sieci?",
        "Ile jest online?",
        "How many are online?",
        "How many devices are currently online?",
        "How many devices are online in my network?",
    ],
)
def test_total_online_count_intent(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_online_device_count"


async def test_online_counts_use_fresh_primary_snapshot(monkeypatch):
    current = network_map.NetworkMapResponse(
        devices=[
            network_map.NetworkMapDevice(
                name=name, mac_address=mac, zone=zone, online=online
            )
            for name, mac, zone, online in (
                ("Tablet", "02:00:00:00:00:01", "trusted", True),
                ("Phone", "02:00:00:00:00:02", "trusted", False),
                ("Switch", "02:00:00:00:00:03", "infrastructure", True),
            )
        ],
        connections=[],
        topology=network_map.NetworkTopology(
            zones={
                "trusted": network_map.ZoneInfo(
                    name="Trusted", subnet="192.0.2.0/25", interface="br-trusted"
                ),
                "guest": network_map.ZoneInfo(
                    name="Guest", subnet="192.0.2.128/25", interface="br-guest"
                ),
            }
        ),
    )
    record = current.model_dump(mode="json")
    read = AsyncMock(return_value=[record])
    rebuild = AsyncMock()
    service = network_map.network_map_service
    monkeypatch.setattr(network_map, "db", SimpleNamespace(mget_primary=read))
    monkeypatch.setattr(service, "_network_map_cache_ttl", lambda: 45)
    monkeypatch.setattr(service, "get_network_map", rebuild)
    observations = AsyncMock(return_value=None)
    monkeypatch.setattr(
        network_map_status, "_recent_online_device_counts", observations
    )

    answer = await read_status("get_zone_online_devices", "en")
    assert answer.success
    assert answer.details == {
        "snapshot_at": current.last_updated.isoformat(),
        "online_devices": 2,
        "zone_online_counts": [
            {"id": "guest", "name": "Guest", "online_count": 0},
            {"id": "infrastructure", "name": "infrastructure", "online_count": 1},
            {"id": "trusted", "name": "Trusted", "online_count": 1},
        ],
    }
    assert "Guest — 0" in answer.speech_text
    read.assert_awaited_once_with([network_map.DEFAULT_NETWORK_MAP_CACHE_KEY])
    named = await read_status("get_zone_online_devices", "pl", target="gościnnej")
    assert named.success and named.details == {
        "snapshot_at": current.last_updated.isoformat(),
        "zone_id": "guest",
        "online_devices": 0,
        "zone_online_counts": [{"id": "guest", "name": "Guest", "online_count": 0}],
    }
    assert "Guest" in named.message and "Trusted" not in named.message
    unknown = await read_status("get_zone_online_devices", "en", target="unknown")
    assert not unknown.success and unknown.details == {}
    assert unknown.message == "Specify an exact zone ID or name."
    total = await read_status("get_online_device_count", "pl")
    assert total.success and total.details == {
        "snapshot_at": current.last_updated.isoformat(),
        "online_devices": 2,
    }
    devices = await read_status("get_online_device_list", "pl")
    assert devices.success
    assert devices.details["online_device_rows"] == [
        {"name": "Switch", "zone": "infrastructure"},
        {"name": "Tablet", "zone": "trusted"},
    ]
    in_guest = await read_status("get_online_device_list", "en", target="Guest")
    assert in_guest.success and in_guest.details["online_device_rows"] == []
    assert in_guest.details["online_devices"] == 0
    for device in record["devices"]:
        device["online"] = False
    total = await read_status("get_online_device_count", "en")
    assert total.success and total.details["online_devices"] == 0
    observations.assert_not_awaited()

    for offset in (-60, 30):
        record["last_updated"] = (
            datetime.now(UTC) + timedelta(seconds=offset)
        ).isoformat()
        answer = await read_status("get_zone_online_devices", "en")
        assert not answer.success and answer.details == {}
    read.return_value = [None]
    answer = await read_status("get_zone_online_devices", "pl")
    assert not answer.success and answer.details == {}
    assert "niedostępna" in answer.message
    total = await read_status("get_online_device_count", "en")
    assert not total.success and total.details == {}
    rebuild.assert_not_awaited()


async def test_online_counts_fall_back_to_recent_primary_observations(monkeypatch):
    from api.network.zones.manager import zone_manager

    def observation(minutes_ago, zone, online=True):
        return {
            "last_seen": (
                datetime.now(UTC) - timedelta(minutes=minutes_ago)
            ).isoformat(),
            "is_online": online,
            "zone": zone,
        }

    records = [
        {**observation(1, "trusted"), "hostname": "Observed laptop"},
        observation(6, "guest"),
        observation(1, "guest", online=False),
        observation(-1, "guest"),
        {**observation(1, "deleted-zone"), "name": "Other device"},
    ]
    keys = [
        DatabaseKeys.device_info_key(f"02:00:00:00:00:{i:02x}")
        for i in range(len(records))
    ]
    read = AsyncMock(return_value=records)
    members = AsyncMock(return_value=set(keys))
    monkeypatch.setattr(
        device_observations,
        "get_db",
        lambda: SimpleNamespace(mget_primary=read, smembers_confirmed=members),
    )
    monkeypatch.setattr(
        device_observations,
        "get_config",
        lambda: SimpleNamespace(
            network=SimpleNamespace(DEVICE_ONLINE_FRESHNESS_MINUTES=30)
        ),
    )
    monkeypatch.setattr(
        network_map_status, "_fresh_map_overview", AsyncMock(return_value=None)
    )
    definitions = AsyncMock(
        return_value=[
            SimpleNamespace(zone_id="trusted", zone_name="Trusted"),
            SimpleNamespace(zone_id="guest", zone_name="Guest"),
        ],
    )
    monkeypatch.setattr(zone_manager, "list_primary_zone_definitions", definitions)

    result = await read_status("get_zone_online_devices", "en")
    assert result.success and "grouped by recorded zone" in result.message
    data = result.details
    assert data["basis"] == "recent_device_discovery"
    assert data["observation_window_minutes"] == 5
    assert data["online_devices"] == 2
    assert data["zone_online_counts"] == [
        {"id": "guest", "name": "Guest", "online_count": 0},
        {"id": "trusted", "name": "Trusted", "online_count": 1},
        {"id": None, "name": "Zone unconfirmed", "online_count": 1},
    ]
    assert datetime.fromisoformat(data["checked_at"]) <= datetime.now(UTC)
    read.assert_awaited_once_with(keys)
    members.assert_awaited_once_with("index:device_info", primary_only=True)
    assert (
        "Strefa niepotwierdzona"
        in (await read_status("get_zone_online_devices", "pl")).speech_text
    )
    named = await read_status("get_zone_online_devices", "en", target="Trusted")
    assert named.success and named.details["basis"] == "recent_device_discovery"
    assert "last 5 min" in named.message
    assert named.details["zone_online_counts"] == [
        {"id": "trusted", "name": "Trusted", "online_count": 1}
    ]
    assert named.details["online_devices"] == 1
    definitions.return_value.append(
        SimpleNamespace(zone_id="other", zone_name="Trusted")
    )
    ambiguous = await read_status("get_zone_online_devices", "en", target="Trusted")
    assert not ambiguous.success and ambiguous.details == {}

    definitions.reset_mock()
    definitions.side_effect = OSError("Redis zone data unavailable")
    total = await read_status("get_online_device_count", "en")
    assert total.success and "last 5 min" in total.message
    assert total.details["online_devices"] == 2
    assert "zone_online_counts" not in total.details
    devices = await read_status("get_online_device_list", "en")
    assert devices.success and devices.details["basis"] == "recent_device_discovery"
    assert devices.details["online_device_rows"] == [
        {"name": "Observed laptop", "zone": "trusted"},
        {"name": "Other device", "zone": "deleted-zone"},
    ]
    assert "last 5 min" in devices.message
    definitions.assert_not_awaited()
    assert not (await read_status("get_zone_online_devices", "en")).success

    read.return_value = [observation(6, "guest")] * len(keys)
    assert not (await read_status("get_zone_online_devices", "pl")).success

    read.reset_mock()
    members.return_value = {"network_zone:guest"}
    assert not (await read_status("get_zone_online_devices", "pl")).success
    read.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "opening", "count", "names", "all_zones", "wan"),
    [
        (
            "pl",
            "Kto jest online w gościnnej?",
            "A ile?",
            "A które?",
            "A w każdej?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "Which devices are online in the guest zone?",
            "And how many?",
            "Which ones?",
            "And in each zone?",
            "What is the WAN IP?",
        ),
    ],
)
async def test_named_online_list_followups_preserve_zone_and_reread(
    monkeypatch, language, opening, count, names, all_zones, wan
):
    user = SimpleNamespace(username="presence-followup")
    identifier = uuid4()
    snapshot = network_map.NetworkMapResponse(
        devices=[
            network_map.NetworkMapDevice(
                name=device,
                mac_address=f"02:00:00:00:00:0{index}",
                zone=zone,
                online=index == 2,
            )
            for index, (device, zone) in enumerate(
                [("Console", "guest"), ("Tablet", "guest"), ("Printer", "trusted")]
            )
        ],
        connections=[],
        topology=network_map.NetworkTopology(
            zones={
                "guest": network_map.ZoneInfo(
                    name="Guest", subnet="192.0.2.0/25", interface="br-guest"
                ),
            }
        ),
    )
    live = AsyncMock(side_effect=lambda: snapshot)
    monkeypatch.setattr(network_map_status, "_fresh_map_overview", live)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    async def status(operation, selected_language, **kwargs):
        if operation == "get_wan_address":
            return ExecutionResult(
                action=operation, success=True, message="WAN", speech_text="WAN"
            )
        return await read_status(operation, selected_language, **kwargs)

    monkeypatch.setattr(assistant_session, "read_status", status)

    async def ask(prompt, *, conversation=identifier, proof="first"):
        payload = voice.AssistantRequest(prompt=prompt, conversation_id=conversation)
        request = Request(
            {
                "type": "http",
                "headers": [],
                "client": ("192.0.2.9", 1234),
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "presence-scope",
                        "username": user.username,
                        "auth_proof_id": proof,
                    }
                },
            }
        )
        return await voice.plan_assistant_action(payload, request, user)

    def data(reply):
        assert reply["success"] and not reply.get("requires_confirmation")
        return reply["details"]["results"][0]["data"]

    assert data(await ask(opening))["online_device_rows"] == []
    assert (await ask(count, conversation=uuid4()))["needs_clarification"]
    assert (await ask(names, proof="second"))["needs_clarification"]
    live.assert_awaited_once()

    snapshot.devices[0].online = True
    snapshot.devices[1].online = True
    selected = data(await ask(count))
    assert selected["zone_id"] == "guest" and selected["online_devices"] == 2
    snapshot.devices[0].online = False
    assert data(await ask(names))["online_device_rows"] == [
        {"name": "Tablet", "zone": "guest"}
    ]
    assert data(await ask(all_zones))["online_devices"] == 2
    assert data(await ask(count))["online_devices"] == 2
    assert live.await_count == 5

    assert data(await ask(opening))["zone_id"] == "guest"
    assert (await ask(wan))["message"] == "WAN"
    assert (await ask(names))["needs_clarification"]


async def test_rule_summary_uses_real_storage_filtering_and_stable_uuid(monkeypatch):
    fields = {
        "from_device": "02:00:00:00:00:01",
        "to_device": "02:00:00:00:00:02",
        "from_device_uuid": "Stable-Id",
        "ports": [443],
        "created_by": "private-user",
    }
    keys = [
        DatabaseKeys.connection_rule_key(name) for name in ("allow", "log", "expired")
    ]
    values = [
        {**fields, "rule_id": "allow", "rule_type": "allow_communication"},
        {**fields, "rule_id": "log", "rule_type": "log_only"},
        {
            **fields,
            "rule_id": "expired",
            "rule_type": "block_communication",
            "temporary": True,
            "expires_at": (datetime.now(UTC) - timedelta(days=1)).isoformat(),
        },
    ]
    read = AsyncMock(
        side_effect=lambda batch: [
            dict(zip(keys, values, strict=True))[key] for key in batch
        ]
    )
    scan = AsyncMock()
    cleanup = AsyncMock()
    monkeypatch.setattr(
        network_map, "db", SimpleNamespace(scan_primary=scan, mget_primary=read)
    )
    monkeypatch.setattr(
        network_map.network_map_service, "_cleanup_expired_rule", cleanup
    )
    scan.side_effect = [(7, keys[:1]), (0, keys)]
    counts = await read_status("get_saved_connection_rules", "en")
    assert counts.success and counts.details == {
        "active_saved_rules": 2,
        "allow": 1,
        "block": 0,
        "log": 1,
    }
    assert "private" not in counts.model_dump_json()
    assert sum(len(call.args[0]) for call in read.call_args_list) == len(keys)
    cleanup.assert_not_awaited()

    scan.side_effect = [(0, keys)]
    read.reset_mock()
    result = await network_map_status.describe_device_connection_rules(
        "Laptop", "stable-id", "02:00:00:00:00:ff", "pl"
    )
    assert result["success"] and result["data"] == {
        "active_saved_rules": 2,
        "source_endpoint": 2,
        "destination_endpoint": 0,
    }
    scan.side_effect = [(7, []), (7, [])]
    assert not (await read_status("get_saved_connection_rules", "pl")).success


@pytest.mark.parametrize(
    "prompt",
    [
        "Historia reguły połączeń Conn_1_ADMIN",
        "Connection rule history for Conn_1_ADMIN",
    ],
)
def test_connection_rule_history_preserves_identifier_case(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == (
        "get_connection_rule_audit",
        "Conn_1_ADMIN",
    )


async def test_rule_audit_probes_retained_history_after_deletion(monkeypatch):
    rule_id = "conn_1"
    index = AsyncMock(return_value=[("item", 1)])
    read = AsyncMock(
        side_effect=[
            [None],
            [
                {
                    "rule_id": rule_id,
                    "audit_id": "item",
                    "action": "delete",
                    "performed_by": "private-user",
                    "timestamp": "2026-12-01T10:00:00+00:00",
                }
            ],
        ]
    )
    absent = AsyncMock(return_value=True)
    monkeypatch.setattr(_audit_query, "read_scored_index", index)
    monkeypatch.setattr(
        network_map_status,
        "db",
        SimpleNamespace(mget_primary=read, absence_confirmed_primary=absent),
    )
    result = await read_status("get_connection_rule_audit", "en", target=rule_id)
    assert result.success and result.details["latest_action"] == "delete"
    assert result.details["retained_events_examined"] == 1
    assert "private-user" not in result.model_dump_json()
    assert index.await_args.kwargs == {"offset": 0, "count": 50, "primary_only": True}

    read.side_effect = None
    read.return_value = [None]
    index.return_value = []
    missing = await read_status("get_connection_rule_audit", "pl", target=rule_id)
    assert not missing.success and missing.details == {"state": "not_found"}
    index.side_effect = RuntimeError("private storage failure")
    failure = await read_status("get_connection_rule_audit", "pl", target=rule_id)
    assert not failure.success and not failure.details
