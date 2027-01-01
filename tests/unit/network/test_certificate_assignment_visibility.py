from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.network.zones.certificate_assignment import active_certificate_assignment

KEY = "zone_assignment:cert:S"


@pytest.mark.parametrize("state", [None, "configured", "not_requested"])
async def test_confirmed_active_records_and_legacy_are_visible(state):
    record = {"is_active": True, "zone_id": "trusted"}
    if state is not None:
        record.update(application_state=state, certificate_serial="S")
    database = fingerprint_db(initial={KEY: record})
    assert await active_certificate_assignment(database, "S") == record
    database.confirm_durable_value.assert_awaited_once_with(KEY, record)


@pytest.mark.parametrize(
    "update",
    [
        {"is_active": False},
        {"is_active": "true"},
        {"is_active": 1},
        {"application_state": "pending"},
        {"application_state": "failed"},
        {"application_state": "revoked"},
        {"certificate_serial": "OTHER"},
        {"certificate_serial": None},
        {"zone_id": " "},
        {"zone_id": True},
        {"expires_at": "garbage"},
        {"expires_at": "2000-01-01T00:00:00+00:00"},
        {"expires_at": "2099-01-01T00:00:00"},
    ],
)
async def test_contradictory_or_invalid_records_never_select_a_zone(update):
    record = {
        "is_active": True,
        "zone_id": "trusted",
        "application_state": "configured",
        "certificate_serial": "S",
    }
    record.update(update)
    database = fingerprint_db(initial={KEY: record})
    assert await active_certificate_assignment(database, "S") is None
    database.confirm_durable_value.assert_not_awaited()


@pytest.mark.parametrize("confirmation", [False, None])
async def test_unconfirmed_copy_never_selects_a_zone(confirmation):
    database = fingerprint_db(initial={KEY: {"is_active": True, "zone_id": "trusted"}})
    database.confirm_durable_value = AsyncMock(return_value=confirmation)
    assert await active_certificate_assignment(database, "S") is None


async def test_aware_future_expiry_remains_visible():
    record = {
        "is_active": True,
        "zone_id": "trusted",
        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }
    database = fingerprint_db(initial={KEY: record})
    assert await active_certificate_assignment(database, "S") == record
