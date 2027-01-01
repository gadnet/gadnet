from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import zone_matrix_status
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_session import direct_request
from api.admin.voice.status_reads import read_status


@pytest.fixture
def inventory():
    return Inventory(
        zone_records=[
            SimpleNamespace(
                zone_id="trusted",
                zone_name="Trusted",
                internet_access=True,
                inter_zone_access={"guest": True},
            ),
            SimpleNamespace(
                zone_id="guest",
                zone_name="Guest",
                internet_access=True,
                inter_zone_access={"trusted": False},
            ),
        ]
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "intent", "comparison"),
    [
        ("pl", "Pokaż macierz dostępu między strefami", False),
        ("en", "Show the inter-zone access matrix", False),
        ("pl", "Porównaj macierz stref z symulatorem", True),
        ("en", "Compare the zone matrix with the simulator", True),
    ],
)
async def test_matrix_read_compares_only_when_requested(
    monkeypatch, inventory, language, intent, comparison
):
    reader = AsyncMock(return_value=inventory)
    mget = AsyncMock(
        return_value=[
            {"zone_id": "trusted", "inter_zone_access": {"guest": False}},
            {"zone_id": "guest", "inter_zone_access": {"trusted": False}},
        ]
    )
    monkeypatch.setattr(zone_matrix_status, "load_zone_inventory", reader)
    monkeypatch.setattr(zone_matrix_status.db, "mget_primary", mget)
    identifier = uuid4()
    wan = direct_request("Jaki jest adres WAN?", "test-admin", identifier)
    assert wan and wan.operation == "get_wan_address"
    command = direct_request(intent, "test-admin", identifier)
    assert command and command.operation == "get_zone_matrix"
    assert (command.target == "simulator") is comparison
    result = await read_status(command.operation, language, target=command.target)
    assert result.success
    assert result.details["direction_count"] == 2
    assert result.details["allowed_by_zone"] == {"trusted": ["guest"], "guest": []}
    assert result.details["comparison_requested"] is comparison
    assert "Trusted → Guest" in result.message
    if comparison:
        assert result.details["comparable_count"] == 2
        assert result.details["mismatch_count"] == 1
        by_source = {item["source_zone"]: item for item in result.details["pairs"]}
        assert by_source["trusted"]["allowed"] is True
        assert by_source["trusted"]["simulator_allowed"] is False
        mget.assert_awaited_once_with(["network_zone:trusted", "network_zone:guest"])
    else:
        assert result.details["mismatch_count"] is None
        mget.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [None, RuntimeError("internal provider error")])
async def test_incomplete_redis_keeps_simulator_unknown(monkeypatch, inventory, error):
    monkeypatch.setattr(
        zone_matrix_status, "load_zone_inventory", AsyncMock(return_value=inventory)
    )
    mget = AsyncMock(return_value=[None, None], side_effect=error)
    monkeypatch.setattr(zone_matrix_status.db, "mget_primary", mget)
    result = await read_status("get_zone_matrix", "en", target="simulator")
    assert result.success and result.details["allowed_count"] == 1
    assert result.details["comparable_count"] is None
    assert result.details["mismatch_count"] is None
    assert "unavailable" in result.message
    assert "provider" not in result.message


@pytest.mark.asyncio
async def test_legacy_zone_without_display_name_uses_its_id(monkeypatch, inventory):
    inventory.zone_records[1].zone_name = None
    monkeypatch.setattr(
        zone_matrix_status, "load_zone_inventory", AsyncMock(return_value=inventory)
    )
    result = await read_status("get_zone_matrix", "en")
    assert result.success and "Trusted → guest." in result.message


@pytest.mark.asyncio
async def test_missing_loaded_policy_does_not_invent_static_directions(monkeypatch):
    monkeypatch.setattr(
        zone_matrix_status, "load_zone_inventory", AsyncMock(return_value=Inventory())
    )
    result = await read_status("get_zone_matrix", "pl")
    assert not result.success and result.details == {}
