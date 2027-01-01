from __future__ import annotations

from types import SimpleNamespace
from typing import Any


def admin_user(username: str = "admin") -> SimpleNamespace:
    return SimpleNamespace(username=username, roles=["admin"], is_admin=True)


class RecordingAudit:

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple, dict]] = []

    def __getattr__(self, name: str):
        async def _record(*args: Any, **kwargs: Any) -> bool:
            self.calls.append((name, args, kwargs))
            return True

        return _record

    def events(self, method: str | None = None) -> list[dict]:
        out = []
        for name, args, kwargs in self.calls:
            if method is None or name == method:
                merged = dict(kwargs)
                if args:
                    merged["_args"] = args
                out.append(merged)
        return out

    def event_types(self) -> list[str]:
        types = []
        for _name, args, kwargs in self.calls:
            if "event_type" in kwargs:
                types.append(kwargs["event_type"])
            elif args:
                types.append(args[0])
        return types


class PassthroughCache:

    def __init__(self) -> None:
        self.keys: list[str] = []
        self.invalidated: list[list[str]] = []

    async def get_or_compute(self, key, compute_fn, ttl=None, tags=None, **_kw):
        self.keys.append(key)
        return await compute_fn()

    async def invalidate_by_tags(self, tags):
        self.invalidated.append(list(tags))
        return 1

    async def invalidate(self, *args, **kwargs):
        self.invalidated.append(list(args))
        return 1

    async def delete(self, *args, **kwargs):
        self.invalidated.append(list(args))
        return True


class MemoryDb:

    def __init__(self, store: dict | None = None) -> None:
        self.store: dict = dict(store or {})
        self.sets: dict[str, set] = {}
        self.lists: dict[str, list] = {}
        self.ttls: dict[str, Any] = {}

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def set(self, key, value, expire=None, *, durable=True):
        self.store[key] = value
        if expire is not None:
            self.ttls[key] = expire
        return True

    async def setex(self, key, ttl, value):
        self.store[key] = value
        self.ttls[key] = ttl
        return True

    async def delete(self, *keys):
        removed = 0
        for key in keys:
            if self.store.pop(key, None) is not None:
                removed += 1
            if self.sets.pop(key, None) is not None:
                removed += 1
        return removed

    async def exists(self, key):
        return key in self.store or key in self.sets

    async def keys(self, pattern="*"):
        import fnmatch

        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*", count=None):
        return await self.keys(pattern)

    async def scan(self, cursor=0, match="*", count=100):
        return 0, await self.keys(match)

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
        bucket = self.sets.setdefault(key, set())
        before = len(bucket)
        bucket.update(members)
        return len(bucket) - before

    async def srem(self, key, *members):
        bucket = self.sets.get(key, set())
        before = len(bucket)
        bucket.difference_update(members)
        return before - len(bucket)

    async def rpush(self, key, *values):
        self.lists.setdefault(key, []).extend(values)
        return len(self.lists[key])

    async def lpush(self, key, *values):
        for v in values:
            self.lists.setdefault(key, []).insert(0, v)
        return len(self.lists[key])

    async def lrange(self, key, start, end):
        lst = self.lists.get(key, [])
        return lst[start:] if end == -1 else lst[start : end + 1]

    async def llen(self, key):
        return len(self.lists.get(key, []))

    async def ltrim(self, key, start, end):
        lst = self.lists.get(key, [])
        self.lists[key] = lst[start:] if end == -1 else lst[start : end + 1]
        return True


def module(name: str):
    import importlib

    return importlib.import_module(name)


def patch_cache(monkeypatch) -> PassthroughCache:
    cache = PassthroughCache()
    monkeypatch.setattr(
        module("api.cache.advanced_cache"), "advanced_cache", cache, raising=False
    )
    return cache


def patch_audit(monkeypatch, *targets) -> RecordingAudit:
    audit = RecordingAudit()
    monkeypatch.setattr(
        module("api.infrastructure.logging.audit_logger"), "audit_logger", audit
    )
    for target in targets:
        monkeypatch.setattr(target, "audit_logger", audit, raising=False)
    return audit


class FakeDeviceService:

    def __init__(self, devices_by_zone: dict) -> None:
        self.devices_by_zone = devices_by_zone
        self.saved: list = []
        self.fail_save = False

    async def get_zone_devices(self, zone_id):
        return list(self.devices_by_zone.get(zone_id, []))

    async def find_active_device_by_mac(self, device_mac):
        for zone_id, devices in self.devices_by_zone.items():
            for device in devices:
                if (device.device_mac or "").lower() == device_mac.lower():
                    return zone_id, device
        return None, None

    async def save_zone_device(self, zone_id, assignment):
        if self.fail_save:
            raise RuntimeError("redis down")
        self.saved.append((zone_id, assignment))


class FakeHashRedis:

    def __init__(self) -> None:
        self.hashes: dict[str, dict] = {}
        self.sets: dict[str, set] = {}

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))

    async def exists(self, key):
        return int(key in self.hashes)

    async def hset(self, key, mapping=None, **kwargs):
        self.hashes.setdefault(key, {}).update(mapping or {})
        return 1


def redis_db(client=None, use_redis: bool = True):
    return SimpleNamespace(
        use_redis=use_redis,
        redis_backend=SimpleNamespace(client=client) if client is not None else None,
    )


def user_row(username: str = "admin", roles=("admin",), **extra) -> dict:
    row = {
        "username": username,
        "full_name": username.title(),
        "email": f"{username}@example.com",
        "hashed_password": "x",
        "roles": list(roles),
    }
    row.update(extra)
    return row


def real_user(username: str = "admin", roles=("admin",), **extra):
    from api.auth.models import User

    return User(**user_row(username, roles, **extra))
