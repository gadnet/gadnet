from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from tests.unit.auth.test_transition_token_persistence import (
    native_store as native_store,  # noqa: PLC0414
)

from api.certificates.network import ip_binding

NOW = datetime(2026, 11, 17, 12, tzinfo=UTC)


class FrozenClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW if tz else NOW.replace(tzinfo=None)


@pytest.fixture
def touch_manager(native_store, monkeypatch):
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(ip_binding, "datetime", FrozenClock)
    monkeypatch.setattr(ip_binding, "_touch_persist_interval_sec", lambda: 0)
    return ip_binding.CertificateIPBindingManager()


async def _seed(database, device_uuid, *, expires_at, created_at=NOW):
    binding = ip_binding.CertificateIPBinding(
        certificate_serial="OWN",
        device_uuid=device_uuid,
        ip_address="192.168.5.8",
        created_at=created_at,
        expires_at=expires_at,
    )
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else "cert_ip_binding:OWN"
    )
    await database.set_durable(key, binding.model_dump(mode="json"))
    return key


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
@pytest.mark.parametrize("extend", [False, True])
@pytest.mark.parametrize("defect", ["expired", "naive-expiry", "subsecond"])
async def test_invalid_or_elapsed_touch_has_no_writes(
    native_store, touch_manager, device_uuid, extend, defect
):
    expires = {
        "expired": NOW - timedelta(seconds=1),
        "naive-expiry": NOW.replace(tzinfo=None) + timedelta(hours=1),
        "subsecond": NOW + timedelta(milliseconds=500),
    }[defect]
    await _seed(native_store, device_uuid, expires_at=expires)
    before = [
        deepcopy(b.store)
        for b in (native_store.redis_backend, native_store.file_backend)
    ]
    writes = AsyncMock(wraps=native_store.set)
    native_store.set = writes
    assert await touch_manager.touch(device_uuid or "OWN", extend_ttl=extend) is False
    writes.assert_not_awaited()
    assert [
        b.store for b in (native_store.redis_backend, native_store.file_backend)
    ] == before


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
@pytest.mark.parametrize("extend", [False, True])
async def test_touch_keeps_short_finite_deadline_without_ttl_floor(
    native_store, touch_manager, device_uuid, extend
):
    expires = NOW + timedelta(seconds=5)
    key = await _seed(
        native_store,
        device_uuid,
        expires_at=expires,
        created_at=NOW - timedelta(hours=24),
    )
    writes = AsyncMock(wraps=native_store.set)
    native_store.set = writes
    snapshots = AsyncMock(wraps=native_store.set_durable)
    native_store.set_durable = snapshots
    assert await touch_manager.touch(device_uuid or "OWN", extend_ttl=extend) is True
    assert (await native_store.get(key))["expires_at"] == expires.isoformat()
    calls = writes.await_args_list + snapshots.await_args_list
    for record in (key, "ip_cert_binding:192.168.5.8"):
        call = next(c for c in calls if c.args[0] == record)
        assert call.kwargs["expire"] == 5


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
async def test_touch_does_not_shorten_existing_valid_deadline(
    native_store, touch_manager, device_uuid
):
    expires = NOW + timedelta(hours=20)
    key = await _seed(native_store, device_uuid, expires_at=expires)
    assert await touch_manager.touch(device_uuid or "OWN") is True
    assert (await native_store.get(key))["expires_at"] == expires.isoformat()


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
async def test_touch_refuses_unknown_creation_timezone_before_extension(
    native_store, touch_manager, device_uuid
):
    await _seed(
        native_store,
        device_uuid,
        expires_at=NOW + timedelta(hours=1),
        created_at=NOW.replace(tzinfo=None),
    )
    writes = AsyncMock(wraps=native_store.set)
    native_store.set = writes
    assert await touch_manager.touch(device_uuid or "OWN") is False
    writes.assert_not_awaited()


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
@pytest.mark.parametrize("permanent", [False, True])
async def test_touch_preserves_permanent_or_caps_live_extension(
    native_store, touch_manager, device_uuid, permanent
):
    expires = None if permanent else NOW + timedelta(hours=1)
    key = await _seed(
        native_store,
        device_uuid,
        expires_at=expires,
        created_at=NOW - timedelta(hours=23),
    )
    assert await touch_manager.touch(device_uuid or "OWN") is True
    row = await native_store.get(key)
    assert row["expires_at"] == (None if permanent else expires.isoformat())


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
async def test_touch_preserves_snapshot_throttle(
    native_store, touch_manager, monkeypatch, device_uuid
):
    monkeypatch.setattr(ip_binding, "_touch_persist_interval_sec", lambda: 300)
    monkeypatch.setattr(
        ip_binding, "_touch_persist_throttle", ip_binding.PersistThrottle()
    )
    await _seed(native_store, device_uuid, expires_at=NOW + timedelta(hours=1))
    native_store.redis_backend.set.reset_mock()
    native_store.file_backend.set.reset_mock()
    assert await touch_manager.touch(device_uuid or "OWN") is True
    assert await touch_manager.touch(device_uuid or "OWN") is True
    assert native_store.redis_backend.set.await_count == 4
    assert native_store.file_backend.set.await_count == 2


@pytest.mark.parametrize("device_uuid", [None, "00000000-0000-4000-8000-000000000001"])
async def test_touch_refuses_unrepresentable_lifetime_cap(
    native_store, touch_manager, device_uuid
):
    await _seed(
        native_store,
        device_uuid,
        expires_at=NOW + timedelta(hours=1),
        created_at=datetime.max.replace(tzinfo=UTC),
    )
    writes = AsyncMock(wraps=native_store.set)
    native_store.set = writes
    assert await touch_manager.touch(device_uuid or "OWN") is False
    writes.assert_not_awaited()
