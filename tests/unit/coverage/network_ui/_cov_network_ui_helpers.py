from __future__ import annotations

import fnmatch
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from api.auth.models import User
from api.core import database as _database
from api.network.ui import network_map as nm


class FakeDb:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.expires: dict[str, Any] = {}
        self.fail: set[str] = set()

    def _check(self, op: str) -> None:
        if op in self.fail:
            raise RuntimeError(f"fake db {op} failure")

    async def get(self, key, default=None):
        self._check("get")
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self._check("set")
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key):
        self._check("delete")
        return self.store.pop(key, None) is not None

    async def exists(self, key):
        self._check("exists")
        return key in self.store

    async def keys(self, pattern="*"):
        self._check("keys")
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def mget(self, keys):
        self._check("mget")
        return [self.store.get(k) for k in keys]

    async def scan_iter(self, match="*"):
        self._check("scan_iter")
        for k in list(self.store):
            if fnmatch.fnmatch(k, match):
                yield k

    async def scan(self, cursor=0, match="*", count=100):
        self._check("scan")
        return 0, [k for k in self.store if fnmatch.fnmatch(k, match)]

    async def smembers(self, key):
        self._check("smembers")
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self._check("sadd")
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self._check("srem")
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def zadd(self, key, member, score):
        self.zsets.setdefault(key, {})[member] = score
        return 1

    async def zrevrange(self, key, start, stop):
        ordered = sorted(
            self.zsets.get(key, {}).items(), key=lambda kv: kv[1], reverse=True
        )
        return [m for m, _ in ordered[start : stop + 1]]

    async def expire(self, key, ttl):
        self.expires[key] = ttl
        return True

    async def update_fields_atomic(self, key, updates, default_data=None):
        current = dict(self.store.get(key) or (default_data or {}))
        current.update(updates)
        self.store[key] = current
        return current

    def pipeline(self):
        return FakePipe(self)


class FakePipe:

    def __init__(self, parent: FakeDb) -> None:
        self._parent = parent
        self._ops: list[tuple[str, tuple]] = []

    def get(self, key):
        self._ops.append(("get", (key,)))
        return self

    def set(self, key, value):
        self._ops.append(("set", (key, value)))
        return self

    def sadd(self, key, *members):
        self._ops.append(("sadd", (key, *members)))
        return self

    def delete(self, key):
        self._ops.append(("delete", (key,)))
        return self

    async def execute(self):
        results = [await getattr(self._parent, op)(*args) for op, args in self._ops]
        self._ops.clear()
        return results


@pytest.fixture
def fake_db(monkeypatch) -> FakeDb:
    store = FakeDb()
    monkeypatch.setattr(_database, "_db_instance", store)
    return store


@pytest.fixture
def audit(monkeypatch) -> AsyncMock:
    from api.infrastructure.logging import audit_logger as audit_module

    mock = AsyncMock()
    monkeypatch.setattr(audit_module, "audit_logger", mock)
    return mock


def event_types(audit_mock: AsyncMock) -> list[str]:
    return [
        c.kwargs.get("event_type") for c in audit_mock.log_security_event.call_args_list
    ]


def make_user(username: str = "admin1", roles: list[str] | None = None) -> User:
    return User(
        username=username,
        full_name=username.title(),
        email=f"{username}@example.com",
        hashed_password="x",
        roles=roles if roles is not None else ["admin"],
    )


def service() -> nm.NetworkMapService:
    return nm.NetworkMapService()


def info(mac: str, **fields) -> dict:
    data: dict[str, Any] = {"mac_address": mac, "ip_address": None, "zone": "trusted"}
    data.update(fields)
    return data


def put_device(db: FakeDb, mac: str, *, index: bool = True, **fields) -> str:
    key = f"device_info:{mac.lower()}"
    db.store[key] = info(mac, **fields)
    if index:
        db.sets.setdefault("index:device_info", set()).add(key)
    return key


def rule(**overrides) -> nm.ConnectionRule:
    data: dict[str, Any] = {
        "rule_id": "conn_1_admin",
        "from_device": "aa:00:00:00:00:01",
        "to_device": "aa:00:00:00:00:02",
        "rule_type": nm.ConnectionType.ALLOW_COMMUNICATION,
        "ports": [8080],
        "protocols": [nm.Protocol.TCP],
        "direction": nm.TrafficDirection.FROM_TO,
        "created_by": "admin",
    }
    data.update(overrides)
    return nm.ConnectionRule(**data)


def store_rule(db: FakeDb, r: nm.ConnectionRule, *, raw: dict | None = None) -> str:
    key = f"connection_rule:{r.rule_id}"
    db.store[key] = raw if raw is not None else r.model_dump()
    for mac in (r.from_device, r.to_device):
        db.sets.setdefault(f"connection_rule_by_device:{mac.lower()}", set()).add(
            r.rule_id
        )
    return key


def future(hours: int = 1) -> datetime:
    return datetime.now(UTC) + timedelta(hours=hours)


class FakeFirewall:

    def __init__(self, *, enabled: bool = True, apply_ok: bool = True) -> None:
        self.enabled = enabled
        self.apply_ok = apply_ok
        self.zones: dict[str, Any] = {
            "trusted": SimpleNamespace(interface="br-lan"),
            "iot": SimpleNamespace(interface="br-iot"),
        }
        self.applied: list[Any] = []
        self.removed: list[str] = []
        self.removed_devices: list[str] = []
        self.remove_ok = True

    async def _apply_rule(self, fw_rule):
        self.applied.append(fw_rule)
        return self.apply_ok

    async def remove_rule_by_id(self, rule_id):
        self.removed.append(rule_id)
        return self.remove_ok

    async def remove_device_rule(self, mac):
        self.removed_devices.append(mac)
        return True


@pytest.fixture
def firewall(monkeypatch) -> FakeFirewall:
    from api.network import firewall as fw_module

    monkeypatch.setattr(
        "api.network.connection_rule_flows.cut_connection_flows", AsyncMock()
    )
    fake = FakeFirewall()
    monkeypatch.setattr(fw_module, "firewall_manager", fake)
    return fake


@pytest.fixture
def no_infra(monkeypatch):
    from api.certificates.network import ip_binding
    from api.network import gateway_detector as gd

    monkeypatch.setattr(
        gd,
        "gateway_detector",
        SimpleNamespace(get_cached_gateway=AsyncMock(return_value=None)),
    )
    monkeypatch.setattr(
        gd, "get_gadnet_mac", AsyncMock(side_effect=RuntimeError("no mac"))
    )
    monkeypatch.setattr(
        ip_binding,
        "cert_ip_binding_manager",
        SimpleNamespace(get_all_bindings=AsyncMock(return_value=([], 0))),
    )
