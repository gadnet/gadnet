import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.routes import websocket
from api.admin.voice import device_inventory_status
from api.admin.voice.assistant_models import RoutinePlan
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.core.database_keys import DatabaseKeys
from api.devices import merge_proposals
from api.devices.scanner import SCAN_RESULT_TTL, NmapScanResult, PortInfo
from api.infrastructure.configuration.config_store import (
    DEFAULT_DEVICE_TAGS,
    get_config_store,
)


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        ("Pokaż dostępne etykiety urządzeń", "get_device_tag_catalog"),
        ("List device tag options", "get_device_tag_catalog"),
        ("Czy są propozycje scalenia urządzeń?", "get_device_merge_proposals"),
        ("Show device merge proposals", "get_device_merge_proposals"),
        ("Pokaż stan strumienia urządzeń", "get_device_stream_status"),
        ("Show device update stream status", "get_device_stream_status"),
    ],
)
def test_device_inventory_intents(prompt, expected):
    command = quick_plan_request(prompt, "admin")
    assert command is not None and command.operation == expected


@pytest.mark.parametrize(
    "question",
    [
        "Co wykazał ostatni skan urządzenia «Laptop Pro»?",
        "What did the last scan find for «Laptop Pro»?",
    ],
)
def test_named_saved_diagnostic_question_is_a_read(question):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.device_view, command.target) == (
        "get_device",
        "saved_diagnostics",
        "Laptop Pro",
    )


async def test_saved_device_diagnostics_use_fresh_matching_primary_evidence(
    monkeypatch,
):
    mac = "02:00:00:00:00:09"
    at = datetime.now(UTC) - timedelta(seconds=2)
    record = NmapScanResult(
        mac=mac,
        scan_timestamp=at.isoformat(),
        open_ports=[PortInfo(port=12345, service="private")],
    ).model_dump()
    read = AsyncMock(return_value=[record])
    absent = AsyncMock(return_value=True)
    monkeypatch.setattr(
        device_inventory_status,
        "db",
        SimpleNamespace(mget_primary=read, absence_confirmed_primary=absent),
    )
    describe = device_inventory_status.describe_device_diagnostics
    result = await describe("Laptop", mac, "pl")
    assert result["success"] and result["data"] == {
        "state": "recorded",
        "observed_at": at.isoformat(),
        "open_port_count": 1,
    }
    read.assert_awaited_once_with([DatabaseKeys.nmap_scan_key(mac)])
    absent.assert_not_awaited()
    assert "private" not in repr(result) and "12345" not in result["message"]

    record["open_ports"] = []
    assert (await describe("Laptop", mac, "en"))["data"]["open_port_count"] == 0
    record["scan_timestamp"] = (at - timedelta(seconds=SCAN_RESULT_TTL)).isoformat()
    assert (await describe("Laptop", mac, "en"))["data"]["state"] == "expired"
    record["mac"] = "02:00:00:00:00:ff"
    assert not (await describe("Laptop", mac, "en"))["success"]
    read.return_value = [None]
    assert (await describe("Laptop", mac, "en"))["data"] == {"state": "no_record"}
    absent.return_value = False
    assert not (await describe("Laptop", mac, "en"))["success"]


@pytest.mark.parametrize(
    "prompt",
    [
        "Etykiety dla «Urządzenie i dom» i Szczegóły źródła kategorii DNS «CERT»",
        "Device tags for «Urządzenie i dom» and Show details for the DNS category source «CERT»",
    ],
)
def test_quoted_tag_target_does_not_consume_the_next_quoted_question(prompt):
    command = quick_plan_request(prompt, "admin")
    assert isinstance(command, RoutinePlan)
    tags, dns_source = command.steps
    assert (tags.device_view, tags.target) == ("device_tags", "Urządzenie i dom")
    assert (dns_source.operation, dns_source.target) == (
        "get_dns_category_source_detail",
        "CERT",
    )


async def test_tags_for_named_device_use_the_canonical_record(monkeypatch):
    read = AsyncMock(return_value=[{"tags": ["work", "critical"], "owner": "private"}])
    absent = AsyncMock(return_value=True)
    monkeypatch.setattr(
        device_inventory_status,
        "db",
        SimpleNamespace(mget_primary=read, absence_confirmed_primary=absent),
    )
    mac = "02:00:00:00:00:09"
    describe = device_inventory_status.describe_device_tags
    result = await describe("Laptop", mac, "pl")
    assert result["success"] and result["data"] == {
        "assigned_count": 2,
        "tags_preview": ["work", "critical"],
    }
    read.assert_awaited_once_with([DatabaseKeys.device_key(mac)])
    absent.assert_not_awaited()
    assert "private" not in repr(result)

    read.return_value = [None]
    empty = await describe("Laptop", mac, "en")
    assert empty["success"] and empty["data"]["assigned_count"] == 0
    absent.return_value = False
    assert not (await describe("Laptop", mac, "en"))["success"]
    read.side_effect = OSError("private")
    message = await describe("Laptop", mac, "en")
    assert not message["success"] and "private" not in repr(message)


async def test_tag_catalog_reads_only_primary_without_seeding(monkeypatch):
    read = AsyncMock(
        return_value=[[{"value": "work", "label": "Office", "color": "#111111"}]]
    )
    absent = AsyncMock(return_value=True)
    seed = AsyncMock()
    monkeypatch.setattr(
        get_config_store(),
        "_get_db",
        AsyncMock(
            return_value=SimpleNamespace(
                mget_primary=read,
                absence_confirmed_primary=absent,
            )
        ),
    )
    monkeypatch.setattr(get_config_store(), "seed_defaults", seed)
    result = await read_status("get_device_tag_catalog", "en")
    assert result.success and result.details == {
        "tag_count": 1,
        "tags_preview": [{"value": "work", "label": "Office"}],
    }
    seed.assert_not_awaited()
    read.return_value = [None]
    assert (await read_status("get_device_tag_catalog", "en")).details[
        "tag_count"
    ] == len(DEFAULT_DEVICE_TAGS)
    read.return_value = [{"broken": "record"}]
    assert not (await read_status("get_device_tag_catalog", "en")).success


async def test_primary_merge_scan_counts_each_retained_proposal_once(monkeypatch):
    scan = AsyncMock(side_effect=[(19, ["one"]), (0, ["one", "expired"])])
    records = {
        "one": {"created_at": "2026-12-01T10:00:00+00:00", "fingerprint": "private"},
        "expired": None,
    }
    read = AsyncMock(side_effect=lambda batch: [records[key] for key in batch])
    monkeypatch.setattr(
        merge_proposals, "db", SimpleNamespace(scan_primary=scan, mget_primary=read)
    )
    result = await read_status("get_device_merge_proposals", "en")
    assert result.success and result.details == {
        "pending_proposals": 1,
        "latest_proposed_at": "2026-12-01T10:00:00+00:00",
    }
    assert "private" not in result.model_dump_json()
    assert [call.args[0] for call in read.call_args_list] == [["one"], ["expired"]]
    scan.side_effect = OSError("private")
    unavailable = await read_status("get_device_merge_proposals", "pl")
    assert not unavailable.success and not unavailable.details


async def test_device_stream_status_counts_multichannel_client_once(monkeypatch):
    from collections import defaultdict

    monkeypatch.setattr(websocket, "_state_lock", asyncio.Lock())
    monkeypatch.setattr(websocket, "_channel_subscribers", defaultdict(set))
    monkeypatch.setattr(websocket, "_total_connections", 0)
    monkeypatch.setattr(websocket, "SSE_REDIS_RELAY_ENABLED", False)
    queue: asyncio.Queue = asyncio.Queue()
    channels = ["devices", "zones"]
    assert await websocket._attach(queue, channels)
    try:
        panel = await websocket.device_stream_status(current_user=SimpleNamespace())
        result = await read_status("get_device_stream_status", "en")
        assert result.success and result.details == {
            "device_channel_subscriptions": panel["per_channel"]["devices"],
            "total_panel_event_connections": panel["active_connections"],
            "redis_relay_configured": False,
        }
        assert panel["active_connections"] == 1
        assert "origin_id" not in result.details
    finally:
        await websocket._detach(queue, channels)
