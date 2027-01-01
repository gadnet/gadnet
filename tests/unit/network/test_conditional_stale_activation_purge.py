from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


def _activation_row(activation_id: str, zone_id: str, rule_id: str) -> dict:
    now = datetime.now(UTC)
    return {
        "activation_id": activation_id,
        "rule_id": rule_id,
        "rule_name": "test",
        "zone_id": zone_id,
        "source_ip": "192.168.1.8",
        "trigger_domain": "mbank.pl",
        "activated_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=15)).isoformat(),
        "status": "active",
    }


def _make_fake_db(payloads: dict, *, scan_keys: list[str] | None = None):
    fake_db = MagicMock()
    deletes: list[str] = []
    keys = scan_keys if scan_keys is not None else list(payloads.keys())

    async def fake_scan(cursor=0, match="*", count=100):
        return 0, keys

    async def fake_get(key):
        return payloads.get(key)

    async def fake_mget(wanted):
        return [payloads.get(k) for k in wanted]

    async def fake_delete(key):
        deletes.append(key)
        return True

    fake_db.scan = fake_scan
    fake_db.get = fake_get
    fake_db.mget = fake_mget
    fake_db.delete = fake_delete
    return fake_db, deletes


@pytest.mark.asyncio
async def test_purge_deletes_default_zone_activations():
    from api.network.dns_filter.conditional_manager import (
        CONDITIONAL_ACTIVATION_PREFIX,
        ConditionalBlockManager,
    )

    mgr = ConditionalBlockManager()
    mgr._initialized = True

    keys = [
        f"{CONDITIONAL_ACTIVATION_PREFIX}aaa",
        f"{CONDITIONAL_ACTIVATION_PREFIX}bbb",
        f"{CONDITIONAL_ACTIVATION_PREFIX}ccc",
    ]
    payloads = {
        keys[0]: _activation_row("aaa", "default", "r1"),
        keys[1]: _activation_row("bbb", "admin", "r1"),
        keys[2]: _activation_row("ccc", "default", "r2"),
    }
    fake_db, deletes = _make_fake_db(payloads, scan_keys=keys)

    with patch("api.network.dns_filter.conditional_manager.db", fake_db), patch(
        "api.network.dns_filter._storage.db", fake_db
    ):
        purged = await mgr._purge_stale_default_activations()

    assert purged == 2
    assert sorted(deletes) == sorted([keys[0], keys[2]])
    assert keys[1] not in deletes


@pytest.mark.asyncio
async def test_purge_is_a_noop_when_no_stale_rows():
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()
    mgr._initialized = True

    fake_db, deletes = _make_fake_db({}, scan_keys=[])

    with patch("api.network.dns_filter.conditional_manager.db", fake_db), patch(
        "api.network.dns_filter._storage.db", fake_db
    ):
        purged = await mgr._purge_stale_default_activations()

    assert purged == 0
    assert deletes == []


@pytest.mark.asyncio
async def test_purge_runs_inside_initialize():
    from api.network.dns_filter.conditional_manager import ConditionalBlockManager

    mgr = ConditionalBlockManager()

    async def fake_purge():
        fake_purge.called = True
        return 0

    fake_purge.called = False

    with patch.object(
        mgr,
        "_purge_stale_default_activations",
        side_effect=fake_purge,
    ), patch.object(
        mgr, "_apply_always_rules", new=AsyncMock(return_value=None)
    ), patch.object(
        mgr, "_regenerate_conditional_config", new=AsyncMock(return_value=None)
    ), patch.object(
        mgr, "get_rules", new=AsyncMock(return_value=[])
    ):
        await mgr.initialize()

    assert (
        fake_purge.called
    ), "_purge_stale_default_activations must run inside initialize()"
