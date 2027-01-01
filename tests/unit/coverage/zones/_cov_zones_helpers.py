from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from api.network.zones.models import DeviceZoneAssignment, NetworkZone, ZoneType


def make_zone(zone_id: str = "trusted", **overrides: Any) -> NetworkZone:
    defaults: dict[str, Any] = {
        "zone_id": zone_id,
        "zone_name": zone_id.title(),
        "zone_type": (
            ZoneType(zone_id)
            if zone_id in {z.value for z in ZoneType}
            else ZoneType.CUSTOM
        ),
        "vlan_id": 20,
        "subnet": "10.20.0.0/24",
        "interface_name": "eth0.20",
        "bridge_name": f"br-{zone_id}",
        "dhcp_range_start": "10.20.0.100",
        "dhcp_range_end": "10.20.0.200",
        "dns_servers": ["10.20.0.1"],
        "dhcp_domain_name": "gadnet.lan",
        "created_at": datetime(2026, 1, 1, tzinfo=UTC),
        "last_modified": datetime(2026, 1, 2, tzinfo=UTC),
    }
    defaults.update(overrides)
    return NetworkZone(**defaults)


def make_assignment(
    mac: str = "aa:bb:cc:dd:ee:01", **overrides: Any
) -> DeviceZoneAssignment:
    defaults: dict[str, Any] = {
        "assignment_id": f"assign_{(mac or 'none').replace(':', '')}",
        "device_mac": mac,
        "device_name": "laptop",
        "zone_id": "trusted",
        "ip_address": "10.20.0.150",
        "assigned_by": "admin",
        "assigned_at": datetime(2026, 1, 1, tzinfo=UTC),
        "assignment_type": "mac",
    }
    defaults.update(overrides)
    return DeviceZoneAssignment(**defaults)


class FakeDb:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self.store[key] = value
        return True

    async def setex(self, key, ttl, value):
        self.store[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        return await self.set(key, value, expire=expire)

    async def delete(self, key):
        found = key in self.store or key in self.sets
        self.store.pop(key, None)
        self.sets.pop(key, None)
        return found

    async def confirm_durable_value(self, key, value):
        return await self.get(key) == value

    async def set_durable(self, key, value):
        return await self.set(key, value)

    async def delete_durable(self, key):
        await self.delete(key)
        return await self.get(key) is None

    async def execute_lua(self, script, keys, args):
        from api.network.zones.services.dhcp_service import _CLEAR_RELEASED_LEASE

        if script == _CLEAR_RELEASED_LEASE:
            row = self.store.get(keys[0])
            if row is None:
                return 1
            if not isinstance(row, dict):
                return 0
            if row.get("ip_address") != args[0]:
                return 2
            self.store.pop(keys[0], None)
            return 1
        from api.network.zones.operation_ownership import _OWNED_ACTION, _READ_OPERATION

        if script == _READ_OPERATION:
            return [json.dumps(self.store.get(key)) for key in keys]
        assert script == _OWNED_ACTION
        claim = self.store.get(keys[0])
        if not isinstance(claim, dict) or claim.get("operation_id") != args[0]:
            return 0
        if args[1] == "delete":
            self.store.pop(keys[0], None)
        else:
            self.store[keys[1]] = json.loads(args[2])
        return 1

    async def exists(self, key, **_kwargs):
        return key in self.store

    async def keys(self, pattern="*", **_kwargs):
        import fnmatch

        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*"):
        return await self.keys(pattern)

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def mget_primary(self, keys):
        return [self.store.get(k) for k in keys]

    async def mget_durable_copies(self, keys):
        return await self.mget_primary(keys), [None] * len(keys)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def expire(self, key, ttl):
        return key in self.store


class FakeCmd:

    def __init__(self, default=(0, "", "")) -> None:
        self.calls: list[list[str]] = []
        self.default = default
        self._rules: list[tuple[tuple, str | None, Any]] = []

    def on(self, *prefix, rc=0, out="", err="", exc=None, contains=None):
        self._rules.append((tuple(prefix), contains, (rc, out, err, exc)))
        return self

    async def __call__(self, cmd, ignore_errors=False, **_kwargs):
        cmd = list(cmd)
        self.calls.append(cmd)
        for prefix, contains, resp in reversed(self._rules):
            if tuple(cmd[: len(prefix)]) != prefix:
                continue
            if contains is not None and contains not in cmd:
                continue
            rc, out, err, exc = resp
            if exc is not None:
                raise exc
            if callable(out):
                out = out(cmd)
            return rc, out, err
        return self.default

    def find(self, *prefix, contains=None) -> list[list[str]]:
        return [
            c
            for c in self.calls
            if tuple(c[: len(prefix)]) == tuple(prefix)
            and (contains is None or contains in c)
        ]


class ScanDb(FakeDb):

    async def scan(self, cursor=0, match="*", count=100):
        return 0, await self.keys(match)

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]
