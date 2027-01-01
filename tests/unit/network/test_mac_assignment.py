import fnmatch
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.core.exceptions import NetworkError
from api.network.firewall import firewall_manager
from api.network.zones.mac_assignment import (
    active_mac_assignments,
    clear_discovery_isolation,
)

MAC = "0a:29:bb:00:53:f5"


def database(rows):
    return AsyncMock(
        keys=AsyncMock(
            side_effect=lambda pattern: [
                key for key in rows if fnmatch.fnmatchcase(key, pattern)
            ]
        ),
        get=AsyncMock(side_effect=rows.get),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    [
        {"is_active": False},
        {"expires_at": (datetime.now(UTC) - timedelta(seconds=1)).isoformat()},
        {"expires_at": "invalid"},
        {"expires_at": "2030-01-01T00:00:00"},
        {"device_mac": "aa:bb:cc:dd:ee:ff"},
        {"certificate_serial": "shared"},
    ],
)
async def test_invalid_assignment_never_exempts_device(changes):
    row = {"device_mac": MAC, "zone_id": "trusted", "is_active": True, **changes}
    assert (
        await active_mac_assignments(
            database({"zone_assignment:0a29bb0053f5_trusted": row}), MAC
        )
        == []
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("key_mac", ["0a29bb0053f5", "0A29BB0053F5"])
async def test_live_mac_assignment_survives_missing_discovery_marker(key_mac):
    row = {"device_mac": MAC, "zone_id": "trusted", "assigned_by": "admin"}
    assert await active_mac_assignments(
        database({f"zone_assignment:{key_mac}_trusted": row}), MAC.upper()
    ) == [row]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [False, True])
async def test_release_only_discovery_drop_and_preserve_record_on_failure(
    monkeypatch, failure
):
    rule_id = "device_0a29bb0053f5_isolation_1794602407"
    row = {
        "rule_id": rule_id,
        "source_mac": MAC,
        "action": "DROP",
        "created_by": "auto-isolation",
    }
    rows = {
        "firewall_rule:" + rule_id: row,
        "firewall_rule:"
        + rule_id
        + "1": {**row, "rule_id": rule_id + "1", "created_by": "admin"},
        "firewall_rule:"
        + rule_id
        + "2": {**row, "rule_id": rule_id + "2", "source_mac": "aa:bb:cc:dd:ee:ff"},
        "firewall_rule:"
        + rule_id
        + "3": {**row, "rule_id": rule_id + "3", "action": "ACCEPT"},
        "device_discovered:" + MAC: {"isolated": True},
    }
    db = database(rows)
    remove = AsyncMock(return_value=not failure)
    monkeypatch.setattr(firewall_manager, "remove_rule_by_id", remove)
    if failure:
        with pytest.raises(NetworkError):
            await clear_discovery_isolation(db, MAC)
        db.delete.assert_not_awaited()
    else:
        await clear_discovery_isolation(db, MAC)
        db.delete.assert_awaited_once_with("device_discovered:" + MAC)
    remove.assert_awaited_once_with(rule_id)
