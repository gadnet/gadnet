from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.core.exceptions import NetworkError

MAC = "aa:bb:cc:dd:ee:ff"


class _FakeDB:

    def __init__(self, initial: dict | None = None):
        self.store: dict = dict(initial or {})
        self.sets: dict[str, set] = {}
        self.writes: list[tuple[str, dict]] = []

    async def get(self, key, *args, **kwargs):
        return self.store.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.store[key] = value
        self.writes.append((key, value))
        return True

    async def set_durable(self, key, value):
        return await self.set(key, value)

    async def confirm_durable_value(self, key, value):
        return self.store.get(key) == value

    async def confirm_durable_candidates(self, key, candidates):
        return self.store.get(key) in candidates

    async def delete(self, key, *args, **kwargs):
        self.store.pop(key, None)
        return True

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def srem(self, key, *members):
        self.sets.setdefault(key, set()).difference_update(members)
        return len(members)

    async def incr(self, key, amount=1):
        value = int(self.store.get(key, 0)) + amount
        self.store[key] = value
        return value

    async def scan(self, cursor=0, match=None, count=100):
        return 0, []


@pytest.fixture
def service_and_db(monkeypatch, tmp_path):
    from datetime import UTC, datetime

    from api.auth import security_lock
    from api.network.zones.models import NetworkZone, ZoneType
    from api.network.zones.services import device_service as mod

    zone = NetworkZone(
        zone_id="guest",
        zone_name="Guest",
        zone_type=ZoneType.CUSTOM,
        vlan_id=20,
        subnet="192.168.20.0/24",
        interface_name="eth0.20",
        bridge_name="br-guest",
        created_at=datetime.now(UTC),
        last_modified=datetime.now(UTC),
    )
    fake_db = _FakeDB(
        {
            f"device_info:{MAC}": {"mac_address": MAC, "zone": "trusted"},
            f"device_session:{MAC}": {"mac_address": MAC, "zone": "trusted"},
        }
    )
    monkeypatch.setattr(mod, "db", fake_db)
    monkeypatch.setattr(security_lock, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(
        mod, "audit_logger", SimpleNamespace(log_security_event=AsyncMock())
    )
    svc = mod.DeviceService({"guest": zone})
    monkeypatch.setattr(svc, "get_zone_device_count", AsyncMock(return_value=1))
    return svc, fake_db


@pytest.mark.asyncio
async def test_begin_zone_change_writes_the_session_zone_too(
    service_and_db, monkeypatch
):
    svc, fake_db = service_and_db
    monkeypatch.setattr(
        type(svc), "_invalidate_network_map_cache", AsyncMock(), raising=True
    )

    await svc.begin_zone_change(
        device_mac=MAC, device_name="Laptop", zone_id="guest", assigned_by="admin"
    )

    assert fake_db.store[f"device_info:{MAC}"]["zone"] == "guest"
    assert fake_db.store[f"device_session:{MAC}"]["zone"] == "guest", (
        "the Devices list overwrites device_info's zone with the session's, so a "
        "session left on the old zone makes that page contradict the Network Map"
    )


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_failed_assignment_write_preserves_old_zone_and_metadata(
    service_and_db, monkeypatch, ack
):
    svc, fake_db = service_and_db
    compact = MAC.replace(":", "")
    old_key = f"zone_assignment:{compact}_trusted"
    new_key = f"zone_assignment:{compact}_guest"
    old = {"device_mac": MAC, "zone_id": "trusted", "is_active": True}
    fake_db.store[old_key] = old
    fake_db.sets["index:zone_assignment"] = {old_key}
    monkeypatch.setattr(fake_db, "scan", AsyncMock(return_value=(0, [old_key])))
    persist = fake_db.set

    async def write(key, value, **kwargs):
        if key == new_key:
            return ack
        return await persist(key, value, **kwargs)

    monkeypatch.setattr(fake_db, "set", write)

    with pytest.raises(NetworkError, match="Zone assignment write unconfirmed"):
        await svc.begin_zone_change(
            device_mac=MAC, device_name="Laptop", zone_id="guest", assigned_by="admin"
        )

    assert fake_db.store[old_key] == old and new_key not in fake_db.store
    assert fake_db.sets["index:zone_assignment"] == {old_key}
    assert fake_db.store[f"device_info:{MAC}"]["zone"] == "trusted"
    assert fake_db.store[f"device_session:{MAC}"]["zone"] == "trusted"


@pytest.mark.parametrize("reject_alias", [False, True])
async def test_begin_zone_change_synchronizes_or_rolls_back_matching_session_copies(
    service_and_db, monkeypatch, reject_alias
):
    svc, fake_db = service_and_db
    monkeypatch.setattr(type(svc), "_invalidate_network_map_cache", AsyncMock())
    row = {
        "mac_address": MAC,
        "zone": "trusted",
        "username": "original-owner",
        "session_id": "S1",
        "device_uuid": "D1",
        "certificate_serial": "C1",
        "expires_at": "2026-11-20T20:00:00+00:00",
    }
    cert = "device_session:cert:C1"
    keys = (f"device_session:{MAC}", "device_session:device:D1", cert)
    fake_db.store.update({key: dict(row) for key in keys})
    persist = fake_db.set_durable

    async def write(key, value):
        await persist(key, value)
        return not (reject_alias and key == cert and value["zone"] == "guest")

    monkeypatch.setattr(fake_db, "set_durable", write)
    assignment, _ = await svc.begin_zone_change(
        device_mac=MAC, device_name="Laptop", zone_id="guest", assigned_by="admin"
    )

    assert assignment.zone_id == "guest"
    expected_zone = "trusted" if reject_alias else "guest"
    assert all(fake_db.store[key] == {**row, "zone": expected_zone} for key in keys)


@pytest.mark.asyncio
async def test_begin_zone_change_drops_the_network_map_cache(
    service_and_db, monkeypatch
):
    svc, _fake_db = service_and_db
    invalidate = AsyncMock()
    monkeypatch.setattr(type(svc), "_invalidate_network_map_cache", invalidate)

    await svc.begin_zone_change(
        device_mac=MAC, device_name="Laptop", zone_id="guest", assigned_by="admin"
    )

    invalidate.assert_awaited_once()


@pytest.mark.asyncio
async def test_session_sync_survives_a_device_without_one(service_and_db, monkeypatch):
    svc, fake_db = service_and_db
    fake_db.store.pop(f"device_session:{MAC}")
    monkeypatch.setattr(type(svc), "_invalidate_network_map_cache", AsyncMock())

    assignment, _old = await svc.begin_zone_change(
        device_mac=MAC, device_name="Laptop", zone_id="guest", assigned_by="admin"
    )

    assert assignment.zone_id == "guest"
    assert f"device_session:{MAC}" not in fake_db.store


async def test_session_sync_preserves_a_record_for_a_different_mac(service_and_db):
    svc, fake_db = service_and_db
    key = f"device_session:{MAC}"
    row = {"mac_address": "aa:bb:cc:dd:ee:01", "zone": "trusted"}
    fake_db.store[key] = row

    await svc._sync_session_zone(MAC, "guest")

    assert fake_db.store[key] == row
    assert fake_db.writes == []


@pytest.mark.asyncio
async def test_map_cache_failure_is_swallowed(service_and_db, monkeypatch):
    import sys

    svc, _fake_db = service_and_db

    class _Boom:
        @staticmethod
        async def invalidate_cache():
            raise RuntimeError("map service unavailable")

    monkeypatch.setitem(
        sys.modules,
        "api.network.ui.network_map",
        SimpleNamespace(network_map_service=_Boom()),
    )

    await svc._invalidate_network_map_cache()
