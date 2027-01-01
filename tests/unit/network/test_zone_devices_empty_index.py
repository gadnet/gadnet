from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from api.network.zones.models import DeviceZoneAssignment
from api.network.zones.services import device_service as module


@pytest.fixture
def indexed_db(monkeypatch):
    sets = {}
    records = {}

    async def sadd(key, *members):
        previous = len(sets.get(key, set()))
        sets.setdefault(key, set()).update(members)
        return len(sets[key]) - previous

    db = AsyncMock()
    db.smembers.side_effect = lambda key: sets.get(key, set()).copy()
    db.sadd.side_effect = sadd
    db.mget.side_effect = lambda keys: [records.get(key) for key in keys]
    db.scan.return_value = (0, [])
    monkeypatch.setattr(module, "db", db)
    return db, sets, records


@pytest.mark.asyncio
async def test_zone_device_read_can_distinguish_failure_from_empty_inventory(
    indexed_db,
):
    db, _, _ = indexed_db
    db.smembers.side_effect = RuntimeError("unavailable")
    service = module.DeviceService({"iot": object()})
    assert await service.get_zone_devices("iot") == []
    with pytest.raises(RuntimeError, match="unavailable"):
        await service.get_zone_devices("iot", raise_on_error=True)


@pytest.mark.asyncio
async def test_empty_zones_share_one_complete_rebuild(indexed_db):
    db, sets, _ = indexed_db
    service = module.DeviceService({"iot": object(), "guest": object()})
    assert await service.get_zone_devices("iot") == []
    assert await service.get_zone_devices("guest") == []
    assert await service.get_zone_devices("iot") == []
    db.scan.assert_awaited_once()
    db.mget.assert_not_awaited()
    assert all(module._ZONE_DEVICES_INDEX_READY in values for values in sets.values())


@pytest.mark.asyncio
async def test_new_assignment_visible_to_another_process_after_empty_read(indexed_db):
    db, sets, records = indexed_db
    first = module.DeviceService({"iot": object()})
    assert await first.get_zone_devices("iot") == []
    assignment = DeviceZoneAssignment(
        assignment_id="new-device",
        device_mac="aa:bb:cc:dd:ee:01",
        device_name="Camera",
        zone_id="iot",
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
    )
    key = "zone_assignment:new-device"
    records[key] = assignment.model_dump(mode="json")
    await first._index_assignment("iot", key)
    second = module.DeviceService({"iot": object()})
    assert await second.get_zone_devices("iot") == [assignment]
    db.scan.assert_awaited_once()
    db.mget.assert_awaited_once_with([key])
    assert module._ZONE_DEVICES_INDEX_READY in sets["zone:devices_index:iot"]


@pytest.mark.asyncio
async def test_failed_scan_never_marks_an_empty_index_complete(indexed_db):
    db, sets, _ = indexed_db
    service = module.DeviceService({"iot": object(), "guest": object()})
    db.scan.side_effect = RuntimeError("storage unavailable")
    assert await service.get_zone_devices("iot") == []
    assert sets == {}
    db.scan.side_effect = None
    assert await service.get_zone_devices("guest") == []
    assert db.scan.await_count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [False, True])
async def test_device_lookup_uses_one_batch_for_canonical_keys(indexed_db, legacy):
    db, _, records = indexed_db
    zones = {f"zone-{i}": object() for i in range(20)}
    service = module.DeviceService(zones)
    mac = "aa:bb:cc:dd:ee:01"
    zone_id = "zone-19"
    canonical = "zone_assignment:AABBCCDDEE01_zone-19"
    key = "zone_assignment:old-device-id" if legacy else canonical
    assignment = DeviceZoneAssignment(
        assignment_id=key.removeprefix("zone_assignment:"),
        device_mac=mac,
        device_name="Printer",
        zone_id=zone_id,
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
    )
    records[key] = assignment.model_dump(mode="json")
    records["zone_assignment:aabbccddee01_zone-0"] = assignment.model_dump(
        mode="json"
    ) | {"zone_id": "zone-0", "is_active": False}
    db.scan.return_value = (0, [key])

    assert await service.find_active_device_by_mac(mac.upper()) == (zone_id, assignment)
    db.smembers.assert_not_awaited()
    assert db.scan.await_count == int(legacy)
    assert db.mget.await_count == 1 + int(legacy)
    candidates = db.mget.await_args_list[0].args[0]
    assert len(candidates) == 40 and canonical in candidates
    if legacy:
        db.mget.assert_awaited_with([key])


@pytest.mark.asyncio
async def test_all_scan_pages_are_read_before_marking_empty_zone(indexed_db):
    db, sets, _ = indexed_db
    service = module.DeviceService({"guest": object()})
    db.scan.side_effect = [(123, []), (0, [])]
    assert await service.get_zone_devices("guest") == []
    assert db.scan.await_count == 2
    assert sets["zone:devices_index:guest"] == {module._ZONE_DEVICES_INDEX_READY}


@pytest.mark.asyncio
async def test_failed_reindex_cannot_mark_a_populated_zone_empty(indexed_db):
    db, sets, records = indexed_db
    service = module.DeviceService({"iot": object(), "guest": object()})
    records["zone_assignment:legacy"] = {"zone_id": "guest"}
    db.scan.return_value = (0, ["zone_assignment:legacy"])
    service._index_assignment = AsyncMock()
    assert await service.get_zone_devices("iot") == []
    assert "zone:devices_index:guest" not in sets
    assert sets["zone:devices_index:iot"] == {module._ZONE_DEVICES_INDEX_READY}


@pytest.mark.asyncio
@pytest.mark.parametrize("warm", [True, False])
async def test_zone_device_read_keeps_valid_rows_in_bounded_batches(
    indexed_db, monkeypatch, warm
):
    db, sets, records = indexed_db
    service = module.DeviceService({"iot": object()})
    valid_key = "zone_assignment:valid"
    invalid_key = "zone_assignment:invalid"
    assignment = DeviceZoneAssignment(
        assignment_id="valid",
        device_mac="aa:bb:cc:dd:ee:01",
        device_name="Camera",
        zone_id="iot",
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
    )
    records[valid_key] = assignment.model_dump(mode="json")
    records[invalid_key] = {"zone_id": "iot"}
    monkeypatch.setattr(module, "_ZONE_ASSIGNMENT_MGET_BATCH", 1)
    if warm:
        sets["zone:devices_index:iot"] = {valid_key, invalid_key}
    else:
        db.scan.side_effect = [(123, [valid_key, invalid_key]), (0, [valid_key])]

    assert await service.get_zone_devices("iot") == [assignment]
    assert sorted(call.args[0] for call in db.mget.await_args_list) == [
        [invalid_key],
        [valid_key],
    ]
    assert db.scan.await_count == (0 if warm else 2)
