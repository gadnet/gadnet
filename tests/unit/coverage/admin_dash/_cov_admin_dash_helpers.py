from __future__ import annotations

import fnmatch
from typing import Any
from unittest.mock import AsyncMock

from starlette.requests import Request

from api.auth.models import User
from api.cache.advanced_cache import CacheRead


class FakeDb:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.sets: dict[str, set] = {}
        self.expires: dict[str, Any] = {}
        self.users: dict[str, Any] = {}

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, **_kwargs):
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def exists(self, key):
        return key in self.store or bool(self.sets.get(key))

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def keys(self, pattern="*", **_kwargs):
        return sorted(k for k in self.store if fnmatch.fnmatch(k, pattern))

    async def count_keys(self, pattern="*", **_kwargs):
        return len(await self.keys(pattern))

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score
        return 1

    async def zrevrange(self, key, start, stop):
        items = sorted(self.zsets.get(key, {}).items(), key=lambda kv: -kv[1])
        members = [m for m, _ in items]
        return members[start : stop + 1]

    async def zrevrangebyscore(self, key, max_score, min_score, count=None, **_kw):
        items = sorted(self.zsets.get(key, {}).items(), key=lambda kv: -kv[1])
        out = [m for m, s in items if min_score <= s <= max_score]
        return out[:count] if count else out

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def expire(self, key, ttl):
        self.expires[key] = ttl
        return True

    async def get_user_safe(self, key):
        return self.users.get(key)


class FakeCache:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.stale: set[str] = set()
        self.set_calls: list[tuple[str, Any, dict]] = []
        self.invalidated: list[list[str]] = []

    async def get(self, key, *_args, **_kwargs):
        if key in self.stale:
            return None
        return self.store.get(key)

    async def get_with_meta(self, key, *, allow_stale=False, **_kwargs):
        if key not in self.store:
            return CacheRead()
        stale = key in self.stale
        if stale and not allow_stale:
            return CacheRead()
        return CacheRead(value=self.store[key], hit=True, stale=stale)

    async def set(self, key, value, ttl=None, *args, **kwargs):
        self.store[key] = value
        self.stale.discard(key)
        self.set_calls.append((key, value, {"ttl": ttl, **kwargs}))
        return True

    async def get_or_compute(self, key, compute_fn, ttl=None, tags=None, **kw):
        if key in self.store and key not in self.stale:
            return self.store[key]
        value = compute_fn()
        if hasattr(value, "__await__"):
            value = await value
        if value is not None:
            await self.set(key, value, ttl, tags=tags, **kw)
        return value

    async def invalidate_by_tags(self, tags):
        self.invalidated.append(list(tags))
        return 0


def install_fake_cache(monkeypatch, cache: FakeCache | None = None) -> FakeCache:
    from api.cache.advanced_cache import advanced_cache

    cache = cache or FakeCache()
    for name in ("get", "get_with_meta", "set", "get_or_compute", "invalidate_by_tags"):
        monkeypatch.setattr(advanced_cache, name, getattr(cache, name))
    return cache


def make_user(username: str = "admin1", roles: list[str] | None = None) -> User:
    return User(
        username=username,
        full_name=username.title(),
        email=f"{username}@example.com",
        hashed_password="x",
        roles=roles if roles is not None else ["admin"],
    )


def make_request(
    *,
    path: str = "/admin/",
    headers: dict[str, str] | None = None,
    query_string: bytes = b"",
    client_ip: str = "192.168.1.50",
    method: str = "GET",
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "method": method,
        "headers": raw_headers,
        "path": path,
        "query_string": query_string,
        "asgi": {"version": "3.0"},
        "scheme": "https",
        "http_version": "1.1",
        "server": ("127.0.0.1", 8443),
        "client": (client_ip, 50000),
        "root_path": "",
    }

    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    return Request(scope, receive=_receive)


def audit_mock(monkeypatch) -> AsyncMock:
    from api.infrastructure.logging.audit_logger import audit_logger

    mock = AsyncMock(return_value=None)
    monkeypatch.setattr(audit_logger, "log_security_event", mock)
    return mock


def event_types(mock: AsyncMock) -> list[str]:
    return [c.kwargs.get("event_type") for c in mock.await_args_list]
