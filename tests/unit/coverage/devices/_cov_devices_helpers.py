from __future__ import annotations

import fnmatch
from types import SimpleNamespace
from typing import Any


class FakePipeline:

    def __init__(self, parent: FakeDb) -> None:
        self._parent = parent
        self._ops: list[tuple[str, tuple]] = []

    def get(self, key):
        self._ops.append(("get", (key,)))
        return self

    def set(self, key, value, expire=None):
        self._ops.append(("set", (key, value)))
        return self

    def delete(self, key):
        self._ops.append(("delete", (key,)))
        return self

    async def execute(self):
        results = []
        for op, args in self._ops:
            results.append(await getattr(self._parent, op)(*args))
        self._ops.clear()
        return results


class FakeDb:

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.kv: dict[str, Any] = dict(data or {})
        self.sets: dict[str, set] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.expiry: dict[str, int | None] = {}
        self.users: dict[str, dict] = {}
        self.fail_on: set[str] = set()

    def _check(self, op: str) -> None:
        if op in self.fail_on:
            raise RuntimeError(f"fake db failure in {op}")

    async def get(self, key, default=None):
        self._check("get")
        return self.kv.get(key, default)

    async def mget_confirmed_records(self, keys):
        return [await self.get(key) for key in keys]

    async def confirm_durable_value(self, key, value):
        return await self.get(key) == value

    async def set(self, key, value, expire=None, *, durable=True):
        self._check("set")
        self.kv[key] = value
        self.expiry[key] = expire
        return True

    async def delete(self, key):
        self._check("delete")
        existed = key in self.kv or key in self.sets
        self.kv.pop(key, None)
        self.sets.pop(key, None)
        return existed

    async def delete_durable(self, key):
        await self.delete(key)
        return await self.get(key) is None

    async def expire(self, key, seconds):
        self.expiry[key] = seconds
        return key in self.kv or key in self.sets

    async def exists(self, key):
        return key in self.kv

    async def keys(self, pattern="*", user_context=None):
        self._check("keys")
        return [k for k in self.kv if fnmatch.fnmatchcase(k, pattern)]

    async def scan(self, cursor=0, match="*", count=100):
        self._check("scan")
        return 0, [k for k in self.kv if fnmatch.fnmatchcase(k, match)]

    async def scan_iter(self, match="*"):
        for key in list(self.kv):
            if fnmatch.fnmatchcase(key, match):
                yield key

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]

    async def smembers(self, key):
        self._check("smembers")
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(members)
        return len(bucket) - before

    async def srem(self, key, *members):
        bucket = self.sets.get(key, set())
        before = len(bucket)
        bucket.difference_update(members)
        return before - len(bucket)

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score
        return 1

    async def zrem(self, key, member):
        return 1 if self.zsets.get(key, {}).pop(member, None) is not None else 0

    async def zrevrangebyscore(self, key, min_score=None, max_score=None):
        members = self.zsets.get(key, {})
        return [
            m
            for m, s in sorted(members.items(), key=lambda kv: -kv[1])
            if (min_score is None or s >= min_score)
        ]

    async def get_user_safe(self, username):
        return self.users.get(username)

    def pipeline(self):
        self._check("pipeline")
        return FakePipeline(self)


def cfg(**network: Any) -> SimpleNamespace:
    defaults = {
        "ENABLE_DYNAMIC_FIREWALL": True,
        "WAN_INTERFACE": "eth0",
        "DEVICE_ONLINE_FRESHNESS_MINUTES": 30,
        "ALLOWED_ZONES": {"trusted", "guest", "isolation", "admin"},
        "DEVICE_FINGERPRINT_COLLECTION_ENABLED": True,
    }
    defaults.update(network)
    return SimpleNamespace(
        network=SimpleNamespace(**defaults),
        database=SimpleNamespace(BACKUP_DIR="."),
    )
