from __future__ import annotations

import importlib
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from api.core.database_keys import DatabaseKeys
from api.network.ui.network_map import (
    ConnectionRule,
    ConnectionType,
    NetworkMapService,
    Protocol,
    TrafficDirection,
)

nm = importlib.import_module("api.network.ui.network_map")

OLD = "aa:00:00:00:00:01"
NEW = "02:5e:00:00:00:99"
PEER = "aa:00:00:00:00:02"
SERIAL = "ABCDEF0123456789"


class _Db:
    def __init__(self):
        self.kv: dict = {}
        self.sets: dict[str, set] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, **_):
        self.kv[key] = value
        return True

    async def keys(self, pattern, user_context=None):
        prefix = pattern.rstrip("*")
        return [k for k in self.kv if k.startswith(prefix)]

    async def scan(self, cursor, match="", count=100):
        prefix = match.rstrip("*")
        return 0, [k for k in self.kv if k.startswith(prefix)]

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, member):
        self.sets.setdefault(key, set()).add(member)

    async def srem(self, key, member):
        self.sets.get(key, set()).discard(member)


def _block(**overrides) -> dict:
    data = {
        "rule_id": "conn_rot",
        "from_device": OLD,
        "to_device": PEER,
        "rule_type": ConnectionType.BLOCK_COMMUNICATION,
        "ports": [445],
        "protocols": [Protocol.TCP],
        "direction": TrafficDirection.FROM_TO,
        "created_by": "admin",
        "created_at": datetime.now(UTC),
    }
    data.update(overrides)
    return ConnectionRule(**data).model_dump(mode="json")


def _db_with_rule(rule: dict, cert_macs=(OLD, NEW)) -> _Db:
    db = _Db()
    db.kv["connection_rule:conn_rot"] = rule
    db.sets[DatabaseKeys.connection_rule_by_device_key(OLD)] = {"conn_rot"}
    db.sets[DatabaseKeys.connection_rule_by_device_key(PEER)] = {"conn_rot"}
    for i, mac in enumerate(cert_macs):
        db.kv[f"mac_cert_binding:{mac}"] = {
            "certificate_serial": SERIAL,
            "created_at": f"2026-09-30T10:0{i}:00+00:00",
        }
    return db


@pytest.mark.asyncio
async def test_block_moves_to_the_certificates_new_mac():
    db = _db_with_rule(_block())
    service = NetworkMapService.__new__(NetworkMapService)
    with patch.object(nm, "db", db), patch.object(
        service, "resync_connection_rule_scope", new=AsyncMock(return_value=True)
    ) as resync:
        moved = await service.on_device_mac_rotated(SERIAL, NEW, "192.168.1.88")
    assert moved == 1
    assert db.kv["connection_rule:conn_rot"]["from_device"] == NEW
    assert db.kv["connection_rule:conn_rot"]["to_device"] == PEER
    assert "conn_rot" in db.sets[DatabaseKeys.connection_rule_by_device_key(NEW)]
    assert "conn_rot" not in db.sets[DatabaseKeys.connection_rule_by_device_key(OLD)]
    resync.assert_awaited_once()
    assert resync.await_args.kwargs["extra_pins"] == [(NEW, "192.168.1.88", None)]


@pytest.mark.asyncio
async def test_a_device_without_that_certificate_is_not_moved():
    db = _db_with_rule(_block(), cert_macs=(NEW,))
    service = NetworkMapService.__new__(NetworkMapService)
    with patch.object(nm, "db", db), patch.object(
        service, "resync_connection_rule_scope", new=AsyncMock(return_value=True)
    ) as resync:
        moved = await service.on_device_mac_rotated(SERIAL, NEW, "192.168.1.88")
    assert moved == 0
    assert db.kv["connection_rule:conn_rot"]["from_device"] == OLD
    resync.assert_not_awaited()


def test_line_ids_carry_the_sender_mac():
    service = NetworkMapService.__new__(NetworkMapService)
    rule = ConnectionRule(**_block())
    moved = ConnectionRule(**_block(from_device=NEW))
    addr = {PEER.upper(): ["192.168.1.60"]}
    ids_old = {
        fw.rule_id
        for fw in service.plan_connection_firewall_rules(
            rule, addr, warn=False, ipv6_failsafe=False
        )
    }
    ids_new = {
        fw.rule_id
        for fw in service.plan_connection_firewall_rules(
            moved, addr, warn=False, ipv6_failsafe=False
        )
    }
    assert ids_old and ids_new and not ids_old & ids_new
    assert all("aa0000000001" in i for i in ids_old)
