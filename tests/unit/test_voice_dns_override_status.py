from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.dns_override_status import device_dns_override_snapshot
from api.admin.voice.status_reads import read_status
from api.core.database import db
from api.core.database_keys import DatabaseKeys
from api.network.dns_filter import _storage
from api.network.dns_filter.manager import dns_filter_manager
from api.network.dns_filter.models import DeviceDNSOverride


@pytest.mark.parametrize(
    ("prompt", "operation", "target", "view"),
    [
        ("Pokaż własne wpisy domenowe DNS", "get_dns_custom_domains", None, None),
        ("Show custom DNS domains", "get_dns_custom_domains", None, None),
        ("Pokaż globalne wpisy domenowe DNS", "get_dns_custom_domains", "global", None),
        ("Show block custom DNS domains", "get_dns_custom_domains", "block", None),
        ("Pokaż wyjątki DNS urządzeń", "get_dns_device_overrides", None, None),
        ("Show device DNS overrides", "get_dns_device_overrides", None, None),
        (
            "Wyjątki DNS dla «Laptop i dom»",
            "get_device",
            "Laptop i dom",
            "dns_override",
        ),
        ("DNS overrides for «Laptop»", "get_device", "Laptop", "dns_override"),
    ],
)
def test_custom_dns_and_override_intents(prompt, operation, target, view):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target, command.device_view) == (
        operation,
        target,
        view,
    )


@pytest.mark.asyncio
async def test_custom_domains_primary_filters_and_does_not_remove_expired(monkeypatch):
    now = datetime.now(UTC)
    entries = [
        {"domain": "global.example", "list_type": "whitelist"},
        {"domain": "zone.example", "list_type": "blacklist", "zone_id": "guest"},
        {
            "domain": "expired.example",
            "list_type": "blacklist",
            "expires_at": (now - timedelta(minutes=5)).isoformat(),
        },
    ]
    keys = [DatabaseKeys.dns_custom_domain_key(str(i)) for i in range(len(entries))]
    scan = AsyncMock(return_value=(0, keys))
    read = AsyncMock(return_value=entries)
    delete = AsyncMock(side_effect=AssertionError("Read unexpectedly deleted data"))
    monkeypatch.setattr(_storage.db, "scan_primary", scan)
    monkeypatch.setattr(_storage.db, "mget_primary", read)
    monkeypatch.setattr(db, "delete", delete)
    result = await read_status("get_dns_custom_domains", "pl")
    assert result.success and result.details["total"] == 2
    assert (result.details["allow"], result.details["block"]) == (1, 1)
    assert result.details["global"] == 1
    assert "expired.example" not in result.model_dump_json()
    blocked = await read_status("get_dns_custom_domains", "en", target="block")
    assert blocked.success and blocked.details["preview"][0]["domain"] == "zone.example"
    global_only = await read_status("get_dns_custom_domains", "en", target="global")
    assert global_only.success and global_only.details["zone_specific"] == 0
    delete.assert_not_awaited()


@pytest.mark.asyncio
async def test_global_dns_override_counts_and_unavailability(monkeypatch):
    rows = [
        DeviceDNSOverride(device_uuid="02:00:00:00:00:01", override_zone=True),
        DeviceDNSOverride(
            device_uuid="02:00:00:00:00:02", enabled=False, override_zone=True
        ),
    ]
    read = AsyncMock(side_effect=[rows, OSError("private error")])
    monkeypatch.setattr(dns_filter_manager, "list_device_overrides", read)
    result = await read_status("get_dns_device_overrides", "en")
    read.assert_awaited_once_with(primary_only=True)
    assert result.success and result.details == {
        "total": 2,
        "enabled": 1,
        "disabled": 1,
        "enabled_zone_replacement": 1,
    }
    assert "02:00" not in result.model_dump_json()
    unavailable = await read_status("get_dns_device_overrides", "en")
    assert not unavailable.success and "unavailable" in unavailable.message
    assert "private error" not in unavailable.message


@pytest.mark.asyncio
async def test_named_device_override_returns_both_keys_separately(monkeypatch):
    identifier = "00000000-0000-4000-8000-000000000001"
    mac = "02:00:00:00:00:01"
    read = AsyncMock(
        return_value=[
            {
                "device_uuid": identifier,
                "custom_whitelist": ["private.example"],
                "override_zone": True,
            },
            {
                "device_uuid": mac,
                "enabled": False,
                "custom_blacklist": ["other.example"],
            },
        ],
    )
    monkeypatch.setattr(db, "mget_primary", read)
    result = await device_dns_override_snapshot("Laptop", identifier, mac.upper(), "en")
    read.assert_awaited_once_with(
        [DatabaseKeys.dns_device_override_key(key) for key in (identifier, mac)]
    )
    assert result["success"] and result["data"]["total"] == 2
    uuid_record, mac_record = result["data"]["records"]
    assert uuid_record["key_type"] == "uuid" and uuid_record["allow_count"] == 1
    assert mac_record["key_type"] == "mac" and not mac_record["enabled"]
    assert mac_record["block_count"] == 1 and "private.example" not in str(result)


@pytest.mark.asyncio
async def test_named_dns_override_requires_confirmed_absence(monkeypatch):
    mac = "02:00:00:00:00:01"
    read = AsyncMock(
        side_effect=[
            [None],
            [None],
            [{"device_uuid": "02:00:00:00:00:02"}],
        ]
    )
    absence = AsyncMock(side_effect=[True, False])
    monkeypatch.setattr(db, "mget_primary", read)
    monkeypatch.setattr(db, "absence_confirmed_primary", absence)
    absent = await device_dns_override_snapshot("Laptop", mac, mac, "en")
    unreadable = await device_dns_override_snapshot("Laptop", mac, mac, "en")
    mismatched = await device_dns_override_snapshot("Laptop", mac, mac, "en")
    assert absent["success"] and absent["data"]["total"] == 0
    assert all(
        not reply["success"] and "unavailable" in reply["message"]
        for reply in (unreadable, mismatched)
    )
