from __future__ import annotations

import fnmatch
from typing import Any


class FakeDB:

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        self.data: dict[str, Any] = dict(data or {})
        self.sets: dict[str, set] = {}
        self.ttls: dict[str, int] = {}
        self.deleted: list[str] = []
        self.fail_on: set[str] = set()

    def _maybe_fail(self, op: str) -> None:
        if op in self.fail_on:
            raise RuntimeError(f"redis {op} down")

    async def get(self, key, default=None):
        self._maybe_fail("get")
        return self.data.get(key, default)

    async def set(self, key, value, expire=None, **_kw):
        self._maybe_fail("set")
        self.data[key] = value
        if expire is not None:
            self.ttls[key] = expire
        return True

    async def setex(self, key, ttl, value):
        return await self.set(key, value, expire=ttl)

    async def delete(self, *keys):
        self._maybe_fail("delete")
        n = 0
        for k in keys:
            self.deleted.append(k)
            if self.data.pop(k, None) is not None:
                n += 1
            self.sets.pop(k, None)
        return n

    async def exists(self, key):
        return key in self.data or key in self.sets

    async def keys(self, pattern="*"):
        self._maybe_fail("keys")
        return [k for k in self.data if fnmatch.fnmatchcase(k, pattern)]

    async def scan(self, cursor=0, match="*", count=100):
        self._maybe_fail("scan")
        return 0, [k for k in self.data if fnmatch.fnmatchcase(k, match)]

    async def sadd(self, key, *members):
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(members)
        return len(s) - before

    async def srem(self, key, *members):
        s = self.sets.setdefault(key, set())
        n = len(s & set(members))
        s.difference_update(members)
        return n

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def expire(self, key, seconds):
        self.ttls[key] = seconds
        return True


class FakeAudit:

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def __getattr__(self, name):
        async def _rec(*args, **kwargs):
            self.calls.append((name, kwargs))
            return True

        return _rec

    def events(self) -> list[str]:
        return [kw.get("event_type") for _n, kw in self.calls]


class FakeProc:

    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode = rc
        self._out = out
        self._err = err

    async def communicate(self, *_a, **_k):
        return self._out, self._err

    async def wait(self):
        return self.returncode

    def kill(self):
        pass


class FakeZDB(FakeDB):

    def __init__(self, data=None) -> None:
        super().__init__(data)
        self.zsets: dict[str, dict[str, float]] = {}
        self.published: list[tuple[str, str]] = []
        outer = self

        class _Client:
            async def publish(self, channel, payload):
                outer.published.append((channel, payload))
                return 1

        class _Backend:
            client = _Client()

        self.redis_backend = _Backend()

    async def mget(self, keys):
        self._maybe_fail("mget")
        return [self.data.get(k) for k in keys]

    async def zadd(self, key, member, score):
        self._maybe_fail("zadd")
        self.zsets.setdefault(key, {})[member] = score

    async def zrevrangebyscore(self, key, min, max, count=None):
        self._maybe_fail("zrevrangebyscore")
        z = self.zsets.get(key, {})
        items = [
            m for m, s in sorted(z.items(), key=lambda kv: -kv[1]) if min <= s <= max
        ]
        return items[:count] if count else items

    async def zremrangebyscore(self, key, lo, hi):
        z = self.zsets.get(key, {})
        for m in [m for m, s in z.items() if lo <= s <= hi]:
            del z[m]
        return True
