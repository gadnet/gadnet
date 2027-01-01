from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from api.core.exceptions import ValidationError
from api.network.zones.models import DeviceZoneAssignment
from api.network.zones.services import device_service as ds_module
from api.network.zones.services.device_service import DeviceService


class _Db:
    def __init__(self):
        self.kv: dict = {}
        self.sets: dict[str, set] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        return True

    async def sadd(self, key, *members):
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(members)
        return len(s) - before

    async def scan(self, cursor, match=None, count=None):
        return 0, [
            k for k in self.kv if match is None or k.startswith(match.rstrip("*"))
        ]


def _assignment(mac="aa:bb:cc:dd:ee:01", zone="trusted"):
    return DeviceZoneAssignment(
        assignment_id=f"{mac.replace(':', '')}_{zone}",
        device_mac=mac,
        device_name="phone",
        zone_id=zone,
        assigned_by="admin",
        assigned_at=datetime.now(UTC),
    )


@pytest.fixture
def db():
    fake = _Db()
    with patch.object(ds_module, "db", fake):
        yield fake


def test_the_method_the_capability_routes_call_exists():
    for name in ("save_zone_device", "get_zone_devices"):
        assert callable(getattr(DeviceService, name, None)), name


@pytest.mark.asyncio
async def test_save_rewrites_the_record_in_place_and_keeps_the_index(db):
    svc = DeviceService({"trusted": SimpleNamespace(zone_id="trusted")})
    a = _assignment()
    key = f"zone_assignment:{a.assignment_id}"
    db.kv[key] = a.model_dump(mode="json")

    a.browser_only = True
    a.printer_consumer = True
    await svc.save_zone_device("trusted", a)

    stored = db.kv[key]
    assert stored["browser_only"] is True and stored["printer_consumer"] is True
    assert stored["device_mac"] == a.device_mac
    assert key in db.sets["index:zone_assignment"]
    assert key in db.sets[ds_module.zone_devices_index_key("trusted")]
    assert DeviceZoneAssignment(**stored).browser_only is True


@pytest.mark.asyncio
async def test_save_refuses_a_record_from_another_zone(db):
    svc = DeviceService({"trusted": SimpleNamespace(), "iot": SimpleNamespace()})
    a = _assignment(zone="iot")
    with pytest.raises(ValidationError):
        await svc.save_zone_device("trusted", a)
    assert not db.kv


@pytest.mark.asyncio
async def test_save_of_an_unknown_record_writes_the_canonical_key(db):
    svc = DeviceService({"trusted": SimpleNamespace()})
    a = _assignment()
    await svc.save_zone_device("trusted", a)
    assert f"zone_assignment:{a.assignment_id}" in db.kv


@pytest.mark.asyncio
async def test_flag_survives_a_read_through_get_zone_devices(db):
    svc = DeviceService({"trusted": SimpleNamespace()})
    a = _assignment()
    a.browser_only = True
    await svc.save_zone_device("trusted", a)

    async def _mget(keys):
        return [db.kv.get(k) for k in keys]

    async def _smembers(key):
        return db.sets.get(key, set())

    db.mget = _mget
    db.smembers = _smembers
    devices = await svc.get_zone_devices("trusted")
    assert [d.browser_only for d in devices] == [True]
