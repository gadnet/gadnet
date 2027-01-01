from __future__ import annotations

import asyncio
import fnmatch
import time
from typing import Any

import redis.asyncio as aioredis


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return str(value).encode("utf-8")


class FakePipeline:

    def __init__(self, client: FakeRedis, fail: bool = False) -> None:
        self._client = client
        self._ops: list[tuple[str, tuple]] = []
        self._fail = fail

    def type(self, key):
        self._ops.append(("type", (key,)))
        return self

    def pttl(self, key):
        self._ops.append(("pttl", (key,)))
        return self

    def set(self, key, value):
        self._ops.append(("set", (key, value)))
        return self

    def delete(self, key):
        self._ops.append(("delete", (key,)))
        return self

    async def execute(self):
        if self._fail:
            raise ConnectionError("pipeline down")
        out = []
        for name, args in self._ops:
            out.append(await getattr(self._client, name)(*args))
        self._ops.clear()
        return out


class FakeRedis:

    def __init__(self) -> None:
        self.strings: dict[str, bytes] = {}
        self.sets: dict[str, set[bytes]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.lists: dict[str, list[bytes]] = {}
        self.expiry: dict[str, float] = {}
        self.calls: list[tuple] = []
        self.fail_ops: dict[str, BaseException] = {}
        self.info_data: dict[str, Any] = {"redis_version": "8.2.1"}
        self.persistence: list[dict[str, Any]] = []
        self.pipeline_fails = False

    def _maybe_fail(self, op: str) -> None:
        exc = self.fail_ops.get(op)
        if exc is not None:
            raise exc

    def _exists(self, key: str) -> bool:
        return (
            key in self.strings
            or key in self.sets
            or key in self.zsets
            or key in self.lists
        )

    async def ping(self):
        self._maybe_fail("ping")
        return True

    async def info(self, section: str | None = None):
        self._maybe_fail("info")
        if section == "persistence":
            if self.persistence:
                return self.persistence.pop(0)
            return {"aof_enabled": 1, "rdb_last_save_time": 1}
        return dict(self.info_data)

    async def module_list(self):
        self._maybe_fail("module_list")
        return [{"name": "search"}]

    async def get(self, key):
        self._maybe_fail("get")
        k = key.decode() if isinstance(key, bytes) else key
        if k in self.sets or k in self.zsets:
            raise aioredis.ResponseError(
                "WRONGTYPE Operation against a key holding the wrong kind of value"
            )
        return self.strings.get(k)

    async def mget(self, keys):
        self._maybe_fail("mget")
        return [self.strings.get(k) for k in keys]

    async def set(self, key, value, ex=None, nx=False, pxat=None):
        self._maybe_fail("set")
        self.calls.append(("set", key, ex, nx))
        if nx and self._exists(key):
            return None
        self.strings[key] = _to_bytes(value)
        if pxat is not None:
            self.expiry[key] = pxat / 1000
        elif ex:
            self.expiry[key] = time.time() + ex
        else:
            self.expiry.pop(key, None)
        return True

    async def delete(self, *keys):
        self._maybe_fail("delete")
        removed = 0
        for k in keys:
            for store in (self.strings, self.sets, self.zsets, self.lists):
                if k in store:
                    del store[k]
                    removed += 1
                    break
            self.expiry.pop(k, None)
        return removed

    async def exists(self, key):
        self._maybe_fail("exists")
        return 1 if self._exists(key) else 0

    async def type(self, key):
        self._maybe_fail("type")
        if key in self.strings:
            return b"string"
        if key in self.sets:
            return b"set"
        if key in self.zsets:
            return b"zset"
        if key in self.lists:
            return b"list"
        return b"none"

    async def ttl(self, key):
        if not self._exists(key):
            return -2
        if key not in self.expiry:
            return -1
        return int(self.expiry[key] - time.time())

    async def pttl(self, key):
        if not self._exists(key):
            return -2
        if key not in self.expiry:
            return -1
        return int((self.expiry[key] - time.time()) * 1000)

    async def incrby(self, key, amount):
        self._maybe_fail("incrby")
        current = int(self.strings.get(key, b"0"))
        current += amount
        self.strings[key] = str(current).encode()
        return current

    async def expire(self, key, seconds):
        self._maybe_fail("expire")
        if not self._exists(key):
            return False
        self.expiry[key] = time.time() + seconds
        return True

    async def zadd(self, key, mapping):
        self._maybe_fail("zadd")
        z = self.zsets.setdefault(key, {})
        added = sum(1 for m in mapping if m not in z)
        z.update(mapping)
        return added

    def _sorted_desc(self, key):
        return sorted(self.zsets.get(key, {}).items(), key=lambda kv: -kv[1])

    async def zrevrange(self, key, start, end, withscores=False):
        self._maybe_fail("zrevrange")
        items = self._sorted_desc(key)
        end = len(items) if end == -1 else end + 1
        chosen = items[start:end]
        if withscores:
            return [(m.encode(), s) for m, s in chosen]
        return [m.encode() for m, _ in chosen]

    async def zrevrangebyscore(
        self, key, max_score, min_score, withscores=False, start=None, num=None
    ):
        self._maybe_fail("zrevrangebyscore")
        items = [
            (m, s) for m, s in self._sorted_desc(key) if min_score <= s <= max_score
        ]
        if start is not None and num is not None:
            items = items[start : start + num]
        if withscores:
            return [(m.encode(), s) for m, s in items]
        return [m.encode() for m, _ in items]

    async def zcard(self, key):
        self._maybe_fail("zcard")
        return len(self.zsets.get(key, {}))

    async def zrem(self, key, member):
        self._maybe_fail("zrem")
        return 1 if self.zsets.get(key, {}).pop(member, None) is not None else 0

    async def zcount(self, key, min_score, max_score):
        self._maybe_fail("zcount")
        return sum(
            1 for s in self.zsets.get(key, {}).values() if min_score <= s <= max_score
        )

    async def zremrangebyscore(self, key, min_score, max_score):
        self._maybe_fail("zremrangebyscore")
        z = self.zsets.get(key, {})
        doomed = [m for m, s in z.items() if min_score <= s <= max_score]
        for m in doomed:
            del z[m]
        return len(doomed)

    def _all_keys(self):
        return (
            list(self.strings) + list(self.sets) + list(self.zsets) + list(self.lists)
        )

    async def scan(self, cursor=0, match="*", count=100):
        self._maybe_fail("scan")
        keys = sorted(k for k in self._all_keys() if fnmatch.fnmatchcase(k, match))
        page = keys[cursor : cursor + 2]
        nxt = cursor + 2 if cursor + 2 < len(keys) else 0
        return nxt, [k.encode() for k in page]

    async def keys(self, pattern="*", **_kwargs):
        self._maybe_fail("keys")
        return [k.encode() for k in self._all_keys() if fnmatch.fnmatchcase(k, pattern)]

    async def sadd(self, key, *members):
        self._maybe_fail("sadd")
        if key in self.strings:
            raise aioredis.ResponseError("WRONGTYPE Operation against a key")
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(_to_bytes(m) for m in members)
        return len(bucket) - before

    async def srem(self, key, *members):
        self._maybe_fail("srem")
        if key in self.strings:
            raise aioredis.ResponseError("WRONGTYPE Operation against a key")
        bucket = self.sets.get(key, set())
        before = len(bucket)
        for m in members:
            bucket.discard(_to_bytes(m))
        return before - len(bucket)

    async def smembers(self, key):
        self._maybe_fail("smembers")
        if key in self.strings:
            raise aioredis.ResponseError("WRONGTYPE Operation against a key")
        return set(self.sets.get(key, set()))

    async def sismember(self, key, member):
        self._maybe_fail("sismember")
        return _to_bytes(member) in self.sets.get(key, set())

    def pipeline(self, transaction=True):
        return FakePipeline(self, fail=self.pipeline_fails)

    async def eval(self, script, numkeys, *args):
        self._maybe_fail("eval")
        self.calls.append(("eval", script, numkeys, args))
        return len(args)

    async def dbsize(self):
        self._maybe_fail("dbsize")
        return len(self._all_keys())

    async def bgsave(self):
        self._maybe_fail("bgsave")
        return True

    async def rpush(self, key, *values):
        self._maybe_fail("rpush")
        lst = self.lists.setdefault(key, [])
        lst.extend(_to_bytes(v) for v in values)
        return len(lst)

    async def blpop(self, key, timeout=0):
        self._maybe_fail("blpop")
        lst = self.lists.get(key) or []
        if not lst:
            return None
        return (key.encode(), lst.pop(0))


class FakeFileBackend:

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.expires: dict[str, float] = {}
        self.set_calls: list[tuple] = []
        self.fail_ops: dict[str, BaseException] = {}

    def _maybe_fail(self, op: str) -> None:
        exc = self.fail_ops.get(op)
        if exc is not None:
            raise exc

    async def get(self, key):
        self._maybe_fail("get")
        if key in self.sets:
            return sorted(self.sets[key])
        if key in self.expires and self.expires[key] <= time.time():
            return None
        return self.data.get(key)

    async def set(self, key, value, ex=None, *, expire_at=None):
        self._maybe_fail("set")
        self.set_calls.append((key, value, ex))
        self.data[key] = value
        if expire_at is not None:
            self.expires[key] = expire_at
        elif ex:
            self.expires[key] = time.time() + ex
        else:
            self.expires.pop(key, None)
        return True

    async def delete(self, key):
        self._maybe_fail("delete")
        hit = self.data.pop(key, None) is not None
        hit = self.sets.pop(key, None) is not None or hit
        self.expires.pop(key, None)
        return hit

    async def exists(self, key):
        return key in self.data or key in self.sets

    async def keys(self, pattern="*", **_kwargs):
        self._maybe_fail("keys")
        return sorted(
            k
            for k in list(self.data) + list(self.sets)
            if fnmatch.fnmatchcase(k, pattern)
        )

    async def delete_pattern(self, pattern):
        self._maybe_fail("delete_pattern")
        doomed = await self.keys(pattern)
        for k in doomed:
            await self.delete(k)
        return len(doomed)

    async def sadd(self, key, *members):
        self._maybe_fail("sadd")
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(members)
        return len(bucket) - before

    async def srem(self, key, *members):
        self._maybe_fail("srem")
        bucket = self.sets.get(key, set())
        before = len(bucket)
        bucket.difference_update(members)
        return before - len(bucket)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sismember(self, key, member):
        return member in self.sets.get(key, set())

    async def get_with_expiry(self, key):
        value = await self.get(key)
        return value, self.expires.get(key)

    async def ttl_seconds(self, key):
        if key not in self.data and key not in self.sets:
            return None
        if key not in self.expires:
            return -1
        return self.expires[key] - time.time()


def make_backend(client: FakeRedis | None = None):
    from api.core.database import RedisBackend

    backend = RedisBackend()
    backend.client = client if client is not None else FakeRedis()
    backend._initialized = True
    return backend


def make_db(monkeypatch, *, redis: bool = True, file_backend=True):
    from api.core import config as config_module
    from api.core.database import UnifiedDatabase

    monkeypatch.setattr(config_module, "IS_WINDOWS", False)
    monkeypatch.setattr(config_module, "IS_DEVELOPMENT", False)
    db = UnifiedDatabase()
    db.redis_backend = make_backend()
    if not redis:
        db.redis_backend.client = None
    db.use_redis = redis
    db.file_backend = FakeFileBackend() if file_backend is True else file_backend
    return db


async def drain_background_tasks() -> None:
    from api.core import database

    for _ in range(3):
        pending = [t for t in list(database._BACKGROUND_TASKS) if not t.done()]
        if not pending:
            return
        await asyncio.gather(*pending, return_exceptions=True)
