from __future__ import annotations

from unittest.mock import patch

import pytest


class FakeDb:

    def __init__(self, users: dict[str, dict] | None = None):
        self.kv: dict = {}
        self.ttl: dict[str, int | None] = {}
        self.sets: dict[str, set] = {}
        self.users = users or {}

    async def get(self, key):
        return self.kv.get(key)

    async def incr(self, key):
        self.kv[key] = self.kv.get(key, 0) + 1
        return self.kv[key]

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        self.ttl[key] = expire
        return True

    async def set_durable(self, key, value, expire=None):
        return await self.set(key, value, expire=expire)

    async def iter_confirmed_key_batches(self, pattern, count):
        keys = [key for key in self.kv if key.startswith(pattern.removesuffix("*"))]
        for start in range(0, len(keys), count):
            yield keys[start : start + count]

    async def mget_confirmed_records(self, keys):
        return await self.mget(keys)

    async def mget(self, keys):
        return [await self.get(key) for key in keys]

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        self.ttl[key] = expire
        return True

    async def delete(self, key):
        existed = key in self.kv or key in self.sets
        self.kv.pop(key, None)
        self.ttl.pop(key, None)
        self.sets.pop(key, None)
        return existed

    async def delete_confirmed(self, key, *, file_first=False):
        await self.delete(key)
        return key not in self.kv and key not in self.sets

    async def expire(self, key, seconds):
        if key not in self.kv and key not in self.sets:
            return False
        self.ttl[key] = seconds
        return True

    async def sadd(self, key, *members):
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(members)
        return len(s) - before

    async def srem(self, key, *members):
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.difference_update(members)
        return before - len(s)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())

    async def smembers_confirmed(self, key):
        return await self.smembers(key)

    async def get_user_by_username(self, username):
        return self.users.get(username)


@pytest.fixture(autouse=True)
def _fresh_snapshot_inputs():
    from api.browser import notifications, policy, store

    def _reset() -> None:
        policy.invalidate_scoped_inputs()
        policy._generation.reset()
        notifications._device_touched.clear()
        store._touched_until.clear()

    _reset()
    yield
    _reset()


@pytest.fixture
def fake_db():
    db = FakeDb(
        users={
            "kid": {
                "username": "kid",
                "uuid": "u-kid",
                "roles": ["user"],
                "policy_roles": ["child"],
                "is_active": True,
            },
            "gone": {
                "username": "gone",
                "uuid": "u-gone",
                "roles": ["user"],
                "is_active": False,
            },
        }
    )
    with patch("api.browser.store.db", db):
        yield db
