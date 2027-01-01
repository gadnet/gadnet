from __future__ import annotations

import asyncio
import fnmatch
import json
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
        self.expires: dict[str, Any] = {}
        self.users: dict[str, Any] = dict(users or {})
        self._lock = asyncio.Lock()

    def _get_operation_lock(self) -> asyncio.Lock:
        return self._lock

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def exists(self, key):
        return key in self.store

    async def execute_lua(self, script, keys, args):
        from api.network.zones.operation_ownership import _OWNED_ACTION, _READ_OPERATION

        if script == _READ_OPERATION:
            return [json.dumps(self.store.get(key)) for key in keys]
        assert script == _OWNED_ACTION
        claim = self.store.get(keys[0])
        if not isinstance(claim, dict) or claim.get("operation_id") != args[0]:
            return 0
        if args[1] == "delete":
            return int(await self.delete(keys[0]))
        await self.set(keys[1], json.loads(args[2]), expire=int(args[3]))
        return 1

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def keys(self, pattern="*", **_kwargs):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*"):
        return await self.keys(pattern)

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]

    async def update_fields_atomic(self, key, updates, default_data=None):
        current = dict(self.store.get(key) or (default_data or {}))
        current.update(updates)
        self.store[key] = current
        return current

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def get_user_by_username(self, username):
        return self.users.get(username)

    def pipeline(self):
        return _FakePipe(self)


class _FakePipe:
    def __init__(self, parent: FakeDb) -> None:
        self._parent = parent
        self._ops: list[tuple[str, str]] = []

    def delete(self, key):
        self._ops.append(("delete", key))
        return self

    def get(self, key):
        self._ops.append(("get", key))
        return self

    async def execute(self):
        results = [await getattr(self._parent, op)(k) for op, k in self._ops]
        self._ops.clear()
        return results


def make_user(username: str = "admin1", roles: list[str] | None = None) -> User:
    return User(
        username=username,
        full_name=username.title(),
        email=f"{username}@example.com",
        hashed_password="x",
        roles=roles if roles is not None else ["admin"],
    )


def fake_request(ip: str = "192.168.1.50", headers: dict | None = None, **state):
    return SimpleNamespace(
        client=SimpleNamespace(host=ip),
        headers=headers or {},
        state=SimpleNamespace(**state),
        cookies={},
        url=SimpleNamespace(path="/admin/api/test"),
        method="GET",
        query_params={},
    )


def audit_mock() -> AsyncMock:
    mock = AsyncMock()
    mock.log_security_event = AsyncMock(return_value=None)
    mock.log_event = AsyncMock(return_value=None)
    return mock


def event_types(audit: AsyncMock) -> list[str]:
    return [c.kwargs.get("event_type") for c in audit.log_security_event.call_args_list]
