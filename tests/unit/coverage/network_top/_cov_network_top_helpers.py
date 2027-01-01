from __future__ import annotations

import fnmatch
from typing import Any

import pytest

from api.core.db_utils.bytes_json import sync_values_equal


class FakeDb:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.ttls: dict[str, int] = {}
        self.fail: set[str] = set()

    def _check(self, op: str) -> None:
        if op in self.fail:
            raise RuntimeError(f"fake db {op} failure")

    async def get(self, key, default=None):
        self._check("get")
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True, **_kw):
        self._check("set")
        self.store[key] = value
        if expire:
            self.ttls[key] = expire
        return True

    async def confirm_durable_value(self, key, value):
        return await self.get(key) == value

    async def read_durable_records(self, key):
        row = await self.get(key)
        if (
            not isinstance(row, dict)
            or await self.confirm_durable_value(key, row) is not True
        ):
            return None
        return dict(row), dict(row)

    async def set_durable(self, key, value, expire=None):
        return await self.set(key, value, expire=expire)

    async def confirm_durable_candidates(self, key, candidates):
        return any(
            (value is None and key not in self.store)
            or (
                value is not None
                and key in self.store
                and sync_values_equal(self.store[key], value)
            )
            for value in candidates
        )

    async def set_nx(self, key, value, expire=None):
        self._check("set_nx")
        if key in self.store:
            return False
        self.store[key] = value
        if expire:
            self.ttls[key] = expire
        return True

    async def setex(self, key, ttl, value):
        self._check("set")
        self.store[key] = value
        self.ttls[key] = ttl
        return True

    async def delete(self, *keys):
        self._check("delete")
        found = 0
        for key in keys:
            if key in self.store or key in self.sets:
                found += 1
            self.store.pop(key, None)
            self.sets.pop(key, None)
        return found

    async def delete_durable(self, key):
        await self.delete(key)
        return key not in self.store and key not in self.sets

    async def delete_matching_durable(self, key, expected):
        current = await self.get(key)
        if current is None:
            return True
        if not sync_values_equal(current, expected):
            return False
        await self.delete(key)
        return await self.get(key) is None

    async def exists(self, key, *_a, **_kw):
        return key in self.store

    async def keys(self, pattern="*", **_kw):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*", **_kw):
        return await self.keys(pattern)

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def mget_primary(self, keys):
        self._check("mget_primary")
        return await self.mget(keys)

    async def mget_durable_copies(self, keys):
        live = await self.mget_primary(keys)
        return live, list(live)

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]

    async def expire(self, key, ttl):
        self.ttls[key] = ttl
        return key in self.store

    async def ttl(self, key):
        return self.ttls.get(key, -1) if key in self.store else -2

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())


@pytest.fixture
def fake_db(monkeypatch):
    from api.core import database as _database

    fake = FakeDb()
    monkeypatch.setattr(_database, "_db_instance", fake)
    return fake
