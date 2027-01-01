from __future__ import annotations

import asyncio
from typing import Any

import pytest


class _FakeDB:

    def __init__(self):
        self.store: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def mget_confirmed_records(self, keys: list[str]) -> list[Any]:
        return [self.store.get(key) for key in keys]

    async def set(self, key: str, value: Any, *, expire: int | None = None) -> bool:
        self.store[key] = value
        return True

    async def delete(self, key: str) -> bool:
        return self.store.pop(key, None) is not None

    async def exists(self, key: str) -> bool:
        return key in self.store

    async def get_user_safe(self, username: str) -> dict[str, Any] | None:
        return {"uuid": f"uuid-{username}"}


@pytest.fixture
def fake_db(monkeypatch):
    fake = _FakeDB()
    from api.devices import ownership as ownership_mod

    monkeypatch.setattr(ownership_mod, "db", fake)
    return fake


def _run(coro):
    return asyncio.run(coro)


def test_assign_then_read_agrees_on_lowercase(fake_db):
    from api.devices.ownership import DeviceOwnershipManager

    mgr = DeviceOwnershipManager()

    upper = "AA:BB:CC:DD:EE:FF"
    lower = "aa:bb:cc:dd:ee:ff"

    assert _run(mgr.assign_ownership(upper, "alice", "admin")) is True

    assert f"device_ownership:{lower}" in fake_db.store
    assert f"device_ownership:{upper}" not in fake_db.store

    owner_username, owner_uuid = _run(mgr.get_device_owner(lower))
    assert owner_username == "alice"
    assert owner_uuid == "uuid-alice"

    owner_username, owner_uuid = _run(mgr.get_device_owner(upper))
    assert owner_username == "alice"


def test_stored_payload_carries_normalized_mac(fake_db):
    from api.devices.ownership import DeviceOwnershipManager

    mgr = DeviceOwnershipManager()

    assert _run(mgr.assign_ownership("Aa:Bb:Cc:Dd:Ee:Ff", "bob", "admin")) is True

    record = fake_db.store["device_ownership:aa:bb:cc:dd:ee:ff"]
    assert record["mac_address"] == "aa:bb:cc:dd:ee:ff"


def test_remove_finds_record_written_with_different_case(fake_db):
    from api.devices.ownership import DeviceOwnershipManager

    mgr = DeviceOwnershipManager()

    _run(mgr.assign_ownership("AA:BB:CC:DD:EE:FF", "carol", "admin"))
    assert "device_ownership:aa:bb:cc:dd:ee:ff" in fake_db.store

    assert _run(mgr.remove_ownership("AA:BB:CC:DD:EE:FF", "admin")) is True
    assert "device_ownership:aa:bb:cc:dd:ee:ff" not in fake_db.store


def test_invalid_mac_does_not_crash_logger(fake_db, monkeypatch):
    from api.auth.models import User
    from api.devices.ownership import DeviceOwnershipManager

    mgr = DeviceOwnershipManager()

    class _AdminUser:
        username = "admin"

        def is_admin(self) -> bool:  # noqa: D401
            return True

    _run(mgr._log_device_access("not-a-mac", "admin", "view", "allowed_admin"))
    assert any(
        k.startswith("device_access_audit:") and "not-a-mac" in k for k in fake_db.store
    )
    _ = (User, _AdminUser)
