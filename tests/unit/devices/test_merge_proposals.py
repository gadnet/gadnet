from __future__ import annotations

import importlib
from datetime import UTC, datetime
from types import SimpleNamespace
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

mp = importlib.import_module("api.devices.merge_proposals")
nm = importlib.import_module("api.network.ui.network_map")

OLD = "aa:00:00:00:00:01"
NEW = "02:5e:00:00:00:99"
PEER = "aa:00:00:00:00:02"
FP = "fp-123"


class _Db:
    def __init__(self):
        self.kv: dict = {}
        self.sets: dict[str, set] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, **_):
        self.kv[key] = value
        return True

    async def delete(self, key):
        self.kv.pop(key, None)

    async def expire(self, key, seconds):
        return True

    async def scan(self, cursor, match="", count=100):
        prefix = match.rstrip("*")
        return 0, [k for k in self.kv if k.startswith(prefix)]

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, member):
        self.sets.setdefault(key, set()).add(member)

    async def srem(self, key, member):
        self.sets.get(key, set()).discard(member)

    async def update_fields_atomic(self, key, updates, default_data=None):
        row = dict(self.kv.get(key) or default_data or {})
        row.update(updates)
        self.kv[key] = row


def _rule(rule_type, **overrides) -> dict:
    data = {
        "rule_id": "conn_x",
        "from_device": OLD,
        "to_device": PEER,
        "rule_type": rule_type,
        "ports": [445],
        "protocols": [Protocol.TCP],
        "direction": TrafficDirection.FROM_TO,
        "created_by": "admin",
        "created_at": datetime.now(UTC),
    }
    data.update(overrides)
    return ConnectionRule(**data).model_dump(mode="json")


def test_deny_aliases_expand_into_lines_allow_ignores_them():
    service = NetworkMapService.__new__(NetworkMapService)
    addr = {PEER.upper(): ["192.168.1.60"]}
    block = ConnectionRule(
        **_rule(ConnectionType.BLOCK_COMMUNICATION, from_aliases=[NEW])
    )
    senders = {
        fw.source_mac.lower()
        for fw in service.plan_connection_firewall_rules(
            block, addr, warn=False, ipv6_failsafe=False
        )
    }
    assert senders == {OLD, NEW}
    allow = ConnectionRule(
        **_rule(ConnectionType.ALLOW_COMMUNICATION, from_aliases=[NEW])
    )
    senders = {
        fw.source_mac.lower()
        for fw in service.plan_connection_firewall_rules(
            allow, addr, warn=False, ipv6_failsafe=False
        )
    }
    assert senders == {OLD}


def test_alias_must_be_a_mac():
    with pytest.raises(ValueError):
        ConnectionRule(
            **{**_rule(ConnectionType.BLOCK_COMMUNICATION), "from_aliases": ["nope"]}
        )


@pytest.mark.asyncio
async def test_block_gains_the_new_mac_allow_does_not():
    db = _Db()
    db.kv["connection_rule:block"] = _rule(
        ConnectionType.BLOCK_COMMUNICATION, rule_id="block"
    )
    db.kv["connection_rule:allow"] = _rule(
        ConnectionType.ALLOW_COMMUNICATION, rule_id="allow"
    )
    db.sets[DatabaseKeys.connection_rule_by_device_key(OLD)] = {"block", "allow"}
    service = NetworkMapService.__new__(NetworkMapService)
    with patch.object(nm, "db", db), patch.object(
        service, "resync_connection_rule_scope", new=AsyncMock(return_value=True)
    ) as resync:
        grown = await service.add_deny_aliases({OLD.upper()}, NEW, "192.168.1.88")
    assert grown == 1
    assert db.kv["connection_rule:block"]["from_aliases"] == [NEW]
    assert db.kv["connection_rule:allow"]["from_aliases"] == []
    assert resync.await_args.args[0] == "block"
    with patch.object(nm, "db", db), patch.object(
        service, "resync_connection_rule_scope", new=AsyncMock(return_value=True)
    ):
        assert await service.add_deny_aliases({OLD.upper()}, NEW, "192.168.1.88") == 0


def _cfg(**overrides):
    net = SimpleNamespace(
        NETMAP_BLOCK_FOLLOW_FINGERPRINT=True,
        DEVICE_MERGE_PROPOSALS_ENABLED=True,
        DEVICE_MERGE_PROPOSAL_TTL_HOURS=168,
    )
    for key, value in overrides.items():
        setattr(net, key, value)
    return SimpleNamespace(network=net)


def _zone_manager(zones: dict):
    zm = SimpleNamespace()
    zm.get_device_zone = AsyncMock(side_effect=lambda mac: zones.get(mac))
    zm.assign_device_to_zone = AsyncMock()
    return zm


@pytest.mark.asyncio
async def test_new_mac_with_known_fingerprint_follows_blocks_and_is_proposed():
    db = _Db()
    db.sets[f"device_fp_macs:{FP}"] = {OLD}
    db.kv[DatabaseKeys.device_info_key(OLD)] = {"name": "Kid laptop"}
    db.sets[DatabaseKeys.connection_rule_by_device_key(OLD)] = {"conn_x"}
    follow = AsyncMock(return_value=1)
    with patch.object(mp, "db", db), patch(
        "api.core.config.get_config", return_value=_cfg()
    ), patch.object(nm.network_map_service, "add_deny_aliases", follow), patch(
        "api.network.zones.zone_manager", _zone_manager({OLD: "trusted"})
    ), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        await mp.on_lease_fingerprint(NEW, "192.168.1.88", FP)
    follow.assert_awaited_once_with({OLD.upper()}, NEW, "192.168.1.88")
    proposal = db.kv[f"device_merge_proposal:{NEW}"]
    assert proposal["old_mac"] == OLD and proposal["old_name"] == "Kid laptop"
    assert proposal["old_zone"] == "trusted" and proposal["rule_count"] == 1


@pytest.mark.asyncio
async def test_nothing_to_move_or_dismissed_means_no_proposal():
    db = _Db()
    db.sets[f"device_fp_macs:{FP}"] = {OLD}
    with patch.object(mp, "db", db), patch(
        "api.core.config.get_config",
        return_value=_cfg(NETMAP_BLOCK_FOLLOW_FINGERPRINT=False),
    ), patch("api.network.zones.zone_manager", _zone_manager({OLD: "isolation"})):
        await mp.on_lease_fingerprint(NEW, "192.168.1.88", FP)
    assert f"device_merge_proposal:{NEW}" not in db.kv

    db.kv[DatabaseKeys.device_info_key(OLD)] = {"name": "Kid laptop"}
    db.kv[f"device_merge_dismissed:{NEW}:{OLD}"] = True
    with patch.object(mp, "db", db), patch(
        "api.core.config.get_config",
        return_value=_cfg(NETMAP_BLOCK_FOLLOW_FINGERPRINT=False),
    ), patch("api.network.zones.zone_manager", _zone_manager({OLD: "trusted"})):
        await mp.on_lease_fingerprint(NEW, "192.168.1.88", FP)
    assert f"device_merge_proposal:{NEW}" not in db.kv


@pytest.mark.asyncio
async def test_accept_moves_rules_name_and_zone():
    db = _Db()
    db.kv[f"device_merge_proposal:{NEW}"] = {
        "mac": NEW,
        "old_mac": OLD,
        "ip": "192.168.1.88",
    }
    db.kv[DatabaseKeys.device_info_key(OLD)] = {"name": "Kid laptop"}
    db.sets[DatabaseKeys.connection_rule_by_device_key(OLD)] = {"conn_x"}
    zm = _zone_manager({OLD: "trusted", NEW: "isolation"})
    move = AsyncMock(return_value=1)
    with patch.object(mp, "db", db), patch.object(
        nm.network_map_service, "move_rules_to_mac", move
    ), patch("api.network.zones.zone_manager", zm), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        result = await mp.accept(NEW, "admin")
    assert result["rules_moved"] == 1 and result["zone"] == "trusted"
    assert move.await_args.args[:3] == ({"conn_x"}, {OLD.upper()}, NEW)
    assert db.kv[DatabaseKeys.device_info_key(NEW)]["name"] == "Kid laptop"
    zm.assign_device_to_zone.assert_awaited_once_with(
        NEW, "Kid laptop", "trusted", "admin"
    )
    assert f"device_merge_proposal:{NEW}" not in db.kv


@pytest.mark.asyncio
async def test_dismiss_blocks_the_pair_and_unknown_proposal_is_404():
    db = _Db()
    db.kv[f"device_merge_proposal:{NEW}"] = {"mac": NEW, "old_mac": OLD}
    with patch.object(mp, "db", db), patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        new=AsyncMock(),
    ):
        await mp.dismiss(NEW, "admin")
        assert db.kv[f"device_merge_dismissed:{NEW}:{OLD}"] is True
        with pytest.raises(LookupError):
            await mp.accept(NEW, "admin")
