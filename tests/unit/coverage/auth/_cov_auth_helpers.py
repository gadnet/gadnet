from __future__ import annotations

import asyncio
import fnmatch
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from api.auth.models import User


class FakeDb:

    use_redis = False
    redis_backend = None

    def __init__(self, users: dict[str, Any] | None = None) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.lists: dict[str, list] = {}
        self.expires: dict[str, Any] = {}
        self.users: dict[str, Any] = dict(users or {})
        self.updated_users: list[tuple[str, dict]] = []
        self._lock = asyncio.Lock()

    def _get_operation_lock(self) -> asyncio.Lock:
        return self._lock

    async def get(self, key, default=None, **_kwargs):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True, **_kwargs):
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def read_durable_records(self, key):
        row = await self.get(key)
        return (row, row) if isinstance(row, dict) else None

    async def confirm_durable_value(self, key, expected):
        return await self.get(key) == expected

    async def replace_matching_durable(self, key, expected, value):
        if await self.confirm_durable_value(key, expected) is not True:
            return False
        return await self.set_durable(key, value) is True

    async def set_durable(self, key, value, expire=None):
        if await self.set(key, value, expire=expire) is not True:
            return False
        return await self.get(key) == value

    async def setex(self, key, ttl, value):
        return await self.set(key, value, expire=ttl)

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key, *more):
        removed = 0
        for k in (key, *more):
            if self.store.pop(k, None) is not None:
                removed += 1
            if self.sets.pop(k, None) is not None:
                removed += 1
        return removed

    async def exists(self, key, **_kwargs):
        return key in self.store or key in self.sets

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def keys(self, pattern="*", **_kwargs):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*", **_kwargs):
        return await self.keys(pattern)

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0) or 0) + amount
        return self.store[key]

    async def expire(self, key, ttl):
        self.expires[key] = ttl
        return key in self.store

    async def ttl(self, key):
        if key not in self.store:
            return -2
        exp = self.expires.get(key)
        return int(exp) if exp else -1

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

    async def rpush(self, key, *values):
        self.lists.setdefault(key, []).extend(values)
        return len(self.lists[key])

    async def lpush(self, key, *values):
        for v in values:
            self.lists.setdefault(key, []).insert(0, v)
        return len(self.lists[key])

    async def ltrim(self, key, start, end):
        lst = self.lists.get(key, [])
        self.lists[key] = lst[start : (None if end == -1 else end + 1)]
        return True

    async def lrange(self, key, start, end):
        lst = self.lists.get(key, [])
        return lst[start : (None if end == -1 else end + 1)]

    async def update_fields_atomic(self, key, updates, default_data=None):
        current = dict(self.store.get(key) or (default_data or {}))
        current.update(updates)
        self.store[key] = current
        return current

    async def zadd(self, key, member, score):
        self.sets.setdefault(key, set()).add((member, score))
        return 1

    async def get_user_by_username(self, username):
        return self.users.get(username)

    async def update_user(self, username, data):
        self.updated_users.append((username, dict(data)))
        row = self.users.get(username)
        if isinstance(row, dict):
            row.update(data)
        return True

    def pipeline(self):
        return _FakePipe(self)


class _FakePipe:
    def __init__(self, parent: FakeDb) -> None:
        self._parent = parent
        self._ops: list[tuple[str, tuple, dict]] = []

    def __getattr__(self, name):
        def _queue(*args, **kwargs):
            self._ops.append((name, args, kwargs))
            return self

        return _queue

    async def execute(self):
        results = []
        for op, args, kwargs in self._ops:
            results.append(await getattr(self._parent, op)(*args, **kwargs))
        self._ops.clear()
        return results


def install_db(monkeypatch, fake: FakeDb | None = None) -> FakeDb:
    from api.core import database as _database

    fake = fake or FakeDb()
    monkeypatch.setattr(_database, "_db_instance", fake)
    return fake


def make_user(
    username: str = "admin1",
    roles: list[str] | None = None,
    **extra: Any,
) -> User:
    return User(
        username=username,
        full_name=username.title(),
        email=f"{username}@example.com",
        hashed_password="x",
        roles=roles if roles is not None else ["admin"],
        **extra,
    )


def fake_request(
    ip: str = "192.168.1.50",
    headers: dict | None = None,
    cookies: dict | None = None,
    path: str = "/admin/api/test",
    method: str = "GET",
    **state,
):
    return SimpleNamespace(
        client=SimpleNamespace(host=ip),
        headers=headers or {},
        state=SimpleNamespace(**state),
        cookies=cookies or {},
        url=SimpleNamespace(path=path, scheme="https", hostname="admin.gadnet.lan"),
        method=method,
        query_params={},
    )


def audit_mock() -> AsyncMock:
    mock = AsyncMock()
    mock.log_security_event = AsyncMock(return_value=None)
    mock.log_event = AsyncMock(return_value=None)
    return mock


def make_request(
    path: str = "/auth/test",
    method: str = "GET",
    headers: dict | None = None,
    cookies: dict | None = None,
    ip: str | None = "192.168.1.50",
    scheme: str = "https",
    host: str = "admin.gadnet.lan",
    query: str = "",
    transport: Any = None,
    body: bytes = b"",
):
    from starlette.requests import Request

    hdrs = {"host": host, **(headers or {})}
    if cookies:
        hdrs["cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    scope: dict[str, Any] = {
        "type": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "scheme": scheme,
        "query_string": query.encode(),
        "headers": [(k.lower().encode(), str(v).encode()) for k, v in hdrs.items()],
        "client": (ip, 40000) if ip else None,
        "server": (host, 443),
        "state": {},
    }
    if transport is not None:
        scope["transport"] = transport

    async def _receive():
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(scope, _receive)


def set_cookie_headers(response) -> list[str]:
    return [
        v.decode()
        for k, v in response.raw_headers
        if k.decode().lower() == "set-cookie"
    ]
