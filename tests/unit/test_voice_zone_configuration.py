from types import SimpleNamespace
from unittest.mock import AsyncMock, call

import pytest

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status
from api.network.zones.services.device_service import zone_count_key


def zone_record(zone_id="guest", name="Goście"):
    return {
        "zone_id": zone_id,
        "zone_name": name,
        "zone_type": "guest",
        "vlan_id": 30,
        "subnet": "192.0.2.0/24",
        "subnet_v6": "fd00:30::/64",
        "interface_name": "br-test",
        "bridge_name": "br-test",
        "dhcp_enabled": True,
        "ipv6_enabled": True,
        "internet_access": False,
        "created_at": "2026-01-01T10:00:00+00:00",
        "last_modified": "2026-01-01T10:00:00+00:00",
    }


@pytest.mark.parametrize("language, name", [("pl", "gościnnej"), ("en", "guest")])
def test_zone_configuration_help_is_a_named_read(language, name):
    prompt = READ_EXAMPLES["get_zone_configuration"][language == "en"]
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == ("get_zone_configuration", name)


def test_zone_configuration_does_not_consume_a_compound_command():
    assert (
        quick_read_request("Show configuration for zone Guest and reboot", "admin")
        is None
    )
    command = quick_read_request("Pokaż konfigurację strefy «Biuro i dom»", "admin")
    assert (command.operation, command.target) == (
        "get_zone_configuration",
        "Biuro i dom",
    )


@pytest.mark.parametrize("language, target", [("pl", "gościnnej"), ("en", "guest")])
async def test_zone_configuration_reads_current_primary_record(
    monkeypatch, language, target
):
    record = zone_record()
    read = AsyncMock(side_effect=lambda keys: [record.copy() for _ in keys])
    index = AsyncMock(return_value={b"network_zone:guest", "network_zone:guest"})
    database = SimpleNamespace(smembers_confirmed=index, mget_primary=read)
    monkeypatch.setattr("api.network.zones.manager.db", database)

    result = await read_status("get_zone_configuration", language, target=target)
    assert result.success and result.details == {
        "zone_id": "guest",
        "zone_name": "Goście",
        "zone_type": "guest",
        "subnet_ipv4": "192.0.2.0/24",
        "subnet_ipv6": "fd00:30::/64",
        "configured_vlan_id": 30,
        "dhcp_enabled": True,
        "ipv6_enabled": True,
        "internet_access_configured": False,
        "last_modified": "2026-01-01T10:00:00+00:00",
    }
    assert "br-test" not in result.model_dump_json()
    record["dhcp_enabled"] = False
    updated = await read_status("get_zone_configuration", language, target=target)
    assert updated.details["dhcp_enabled"] is False
    assert read.await_args_list == [call(["network_zone:guest"])] * 2
    assert index.await_args_list == [call("index:network_zone", primary_only=True)] * 2


async def test_zone_configuration_handles_legacy_index_and_ambiguity(monkeypatch):
    scan = AsyncMock(
        side_effect=[(7, ["network_zone:guest"]), (0, ["network_zone:visit"])]
    )
    database = SimpleNamespace(
        smembers_confirmed=AsyncMock(return_value=set()),
        scan_primary=scan,
        mget_primary=AsyncMock(return_value=[zone_record(), zone_record("visit")]),
    )
    monkeypatch.setattr("api.network.zones.manager.db", database)
    answer = await read_status("get_zone_configuration", "en", target="Goście")
    assert not answer.success
    assert answer.message == "Specify an exact zone ID or name."
    assert scan.await_args_list == [
        call(0, match="network_zone:*", count=2000),
        call(7, match="network_zone:*", count=2000),
    ]


@pytest.mark.parametrize("data", [None, zone_record("other")])
async def test_zone_configuration_rejects_missing_or_mismatched_record(
    monkeypatch, data
):
    database = SimpleNamespace(
        smembers_confirmed=AsyncMock(return_value={"network_zone:guest"}),
        mget_primary=AsyncMock(return_value=[data]),
        absence_confirmed_primary=AsyncMock(return_value=True),
    )
    monkeypatch.setattr("api.network.zones.manager.db", database)
    answer = await read_status("get_zone_configuration", "pl", target="guest")
    assert not answer.success and answer.details == {}


async def test_zone_configuration_distinguishes_unavailable_index(monkeypatch):
    database = SimpleNamespace(
        smembers_confirmed=AsyncMock(side_effect=ConnectionError),
        scan_primary=AsyncMock(),
    )
    monkeypatch.setattr("api.network.zones.manager.db", database)
    answer = await read_status("get_zone_configuration", "en", target="guest")
    assert not answer.success
    assert answer.message == "Stored zone configuration is unavailable."
    database.scan_primary.assert_not_awaited()


async def test_zone_summary_reads_observe_rename_deletion_and_counter_changes(
    monkeypatch,
):
    index = {"network_zone:guest", "network_zone:visit"}
    rows = {
        "network_zone:guest": {**zone_record(), "status": "active"},
        "network_zone:visit": zone_record("visit", "Visitors"),
        zone_count_key("guest"): "3",
    }
    database = SimpleNamespace(
        smembers_confirmed=AsyncMock(
            side_effect=lambda *_args, **_kwargs: index.copy()
        ),
        mget_primary=AsyncMock(
            side_effect=lambda keys: [rows.get(key) for key in keys]
        ),
    )
    monkeypatch.setattr("api.network.zones.manager.db", database)

    labels = await read_status("get_zone_labels", "pl")
    assert labels.details["labels_preview"] == {"guest": "Goście", "visit": "Visitors"}
    stats = await read_status("get_zone_statistics", "pl")
    assert stats.details["total_zones"] == 2
    assert stats.details["active_zones"] == 1
    assert stats.details["total_devices"] is None
    assert stats.details["unconfirmed_zone_counters"] == 1
    assert stats.details["zone_assignment_counts"] == [
        {"id": "guest", "name": "Goście", "device_count": 3},
        {"id": "visit", "name": "Visitors", "device_count": None},
    ]
    assert (
        "Goście — 3." in stats.speech_text
        and "Visitors — brak odczytu." in stats.speech_text
    )

    index.remove("network_zone:visit")
    rows.pop("network_zone:visit")
    rows["network_zone:guest"] = zone_record(name="Wizyty")
    rows[zone_count_key("guest")] = "0"

    labels = await read_status("get_zone_labels", "en")
    assert labels.details["labels_preview"] == {"guest": "Wizyty"}
    stats = await read_status("get_zone_statistics", "en")
    assert stats.details["active_zones"] == 0
    assert stats.details["total_devices"] == 0
    assert stats.details["zone_counts_preview"] == {
        "guest": {"name": "Wizyty", "device_count": 0},
    }


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_zone_assignment_question_includes_all_rows_with_bounded_speech(
    language, monkeypatch
):
    from api.admin.voice.tts import MAX_TTS_LENGTH

    recorded = {
        f"zone-{i:02d}": {"name": f"Zone {i:02d} " + "a" * 32, "device_count": i}
        for i in range(12)
    }
    recorded["zone-01"]["device_count"] = None
    primary = AsyncMock(
        return_value={
            "total_zones": 12,
            "active_zones": 5,
            "zone_details": recorded,
            "total_devices": None,
            "zones_by_type": {"guest": 12},
        }
    )
    monkeypatch.setattr(
        "api.network.zones.manager.zone_manager.get_zone_statistics", primary
    )
    operation = "get_zone_statistics"
    prompt = READ_EXAMPLES[operation][language == "en"]
    assert quick_plan_request(prompt, "admin").operation == operation
    result = await read_status(operation, language)
    rows = result.details["zone_assignment_counts"]
    assert result.success and len(rows) == 12
    assert rows[0]["device_count"] == 0 and rows[1]["device_count"] is None
    assert rows[-1] == {"id": "zone-11", **recorded["zone-11"]}
    assert len(result.details["zone_counts_preview"]) == 8
    assert len(result.speech_text) <= MAX_TTS_LENGTH
    assert result.speech_text.endswith("panel." if language == "en" else "panelu.")
    primary.assert_awaited_once_with(primary_only=True)


@pytest.mark.parametrize("operation", ["get_zone_labels", "get_zone_statistics"])
async def test_zone_summary_reports_unavailable_primary_store(monkeypatch, operation):
    database = SimpleNamespace(
        smembers_confirmed=AsyncMock(side_effect=ConnectionError)
    )
    monkeypatch.setattr("api.network.zones.manager.db", database)
    answer = await read_status(operation, "en")
    assert not answer.success and answer.details == {}
