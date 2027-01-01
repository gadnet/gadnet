from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, call

import pytest

from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_CERTIFICATE_PIN,
    AUDIT_INDEX_LOOP_GUARD,
    AUDIT_INDEX_SECURITY,
    AUDIT_INDEX_SETTINGS,
    AUDIT_INDEX_THREAT_IP,
    CERTIFICATE_PIN_EVENTS,
    LOOP_GUARD_EVENTS,
    SETTINGS_SAVE_EVENT,
    THREAT_IP_HIT_EVENT,
    _index_audit_event,
    _write_security_event_chain,
)


def _patch_db(monkeypatch, fake_db) -> None:
    import importlib

    mod = importlib.import_module("api.core.database")
    monkeypatch.setattr(mod, "db", fake_db)
    monkeypatch.setattr(mod, "is_db_initialized", lambda: True)


def test_index_keys_are_correct():
    assert AUDIT_INDEX_SECURITY == "audit_index:security_event"
    assert AUDIT_INDEX_AUTH == "audit_index:auth_attempt"
    assert AUDIT_INDEX_SETTINGS == "audit_index:settings_save"
    assert AUDIT_INDEX_CERTIFICATE_PIN == "audit_index:certificate_pin"


@pytest.mark.parametrize(
    ("event_type", "persisted", "indexes"),
    [
        (SETTINGS_SAVE_EVENT, True, [AUDIT_INDEX_SETTINGS, AUDIT_INDEX_SECURITY]),
        ("network_wan_config_changed", True, [AUDIT_INDEX_SECURITY]),
        (SETTINGS_SAVE_EVENT, False, []),
        ("network_loop_blocked", False, []),
        ("member_pin_failed", True, [AUDIT_INDEX_SECURITY]),
        ("certificate_pin_failed", False, []),
        (THREAT_IP_HIT_EVENT, True, [AUDIT_INDEX_THREAT_IP, AUDIT_INDEX_SECURITY]),
        (THREAT_IP_HIT_EVENT, False, []),
        *(
            (event, True, [AUDIT_INDEX_CERTIFICATE_PIN, AUDIT_INDEX_SECURITY])
            for event in sorted(CERTIFICATE_PIN_EVENTS)
        ),
        *(
            (event, True, [AUDIT_INDEX_LOOP_GUARD, AUDIT_INDEX_SECURITY])
            for event in sorted(LOOP_GUARD_EVENTS)
        ),
    ],
)
async def test_specialized_indexes_point_to_persisted_audit_rows(
    monkeypatch, event_type, persisted, indexes
):
    from api.infrastructure.logging import audit_logger as module

    db = SimpleNamespace(
        get=AsyncMock(return_value=None),
        set=AsyncMock(return_value=persisted),
        zadd=AsyncMock(return_value=1),
        zremrangebyscore=AsyncMock(return_value=0),
    )
    _patch_db(monkeypatch, db)
    monkeypatch.setattr(module, "_index_audit_entities", AsyncMock())
    failover = Mock()
    monkeypatch.setattr(module, "_failover_audit_event_to_file", failover)
    event = {"event_id": "one", "event_type": event_type}

    await _write_security_event_chain(event, "one")

    event_key = "security_event:one"
    db.set.assert_any_await(event_key, event, expire=module.TTL_SECURITY_EVENT)
    if indexes:
        score = db.zadd.await_args.args[2]
        assert db.zadd.await_args_list == [
            call(key, event_key, score) for key in indexes
        ]
        failover.assert_not_called()
    else:
        db.zadd.assert_not_awaited()
        failover.assert_called_once()


@pytest.mark.asyncio
async def test_index_audit_event_writes_zadd_with_score(monkeypatch):
    fake_db = SimpleNamespace(
        zadd=AsyncMock(return_value=1),
        zremrangebyscore=AsyncMock(return_value=0),
    )
    _patch_db(monkeypatch, fake_db)

    await _index_audit_event(
        AUDIT_INDEX_SECURITY,
        "security_event:abc",
        ts_ns=1_700_000_000_000_000_000,
        ttl_seconds=86400,
    )

    fake_db.zadd.assert_awaited_once_with(
        AUDIT_INDEX_SECURITY,
        "security_event:abc",
        float(1_700_000_000_000_000_000),
    )


@pytest.mark.asyncio
async def test_index_audit_event_trims_old_members(monkeypatch):
    fake_db = SimpleNamespace(
        zadd=AsyncMock(return_value=1),
        zremrangebyscore=AsyncMock(return_value=0),
    )
    _patch_db(monkeypatch, fake_db)

    ts_ns = 5 * 1_000_000_000_000
    ttl_seconds = 100

    await _index_audit_event(AUDIT_INDEX_AUTH, "auth_attempt:42", ts_ns, ttl_seconds)

    expected_cutoff = float(ts_ns - 100 * 1_000_000_000)
    fake_db.zremrangebyscore.assert_awaited_once_with(
        AUDIT_INDEX_AUTH, 0, expected_cutoff
    )


@pytest.mark.asyncio
async def test_index_audit_event_swallows_zadd_failure(monkeypatch):
    fake_db = SimpleNamespace(
        zadd=AsyncMock(side_effect=RuntimeError("redis down")),
        zremrangebyscore=AsyncMock(return_value=0),
    )
    _patch_db(monkeypatch, fake_db)

    await _index_audit_event(AUDIT_INDEX_SECURITY, "security_event:x", 100_000_000, 60)


@pytest.mark.asyncio
async def test_index_audit_event_handles_none_db(monkeypatch):
    _patch_db(monkeypatch, None)

    await _index_audit_event(AUDIT_INDEX_SECURITY, "security_event:x", 100_000_000, 60)


@pytest.mark.asyncio
async def test_index_audit_event_skips_negative_cutoff(monkeypatch):
    fake_db = SimpleNamespace(
        zadd=AsyncMock(return_value=1),
        zremrangebyscore=AsyncMock(return_value=0),
    )
    _patch_db(monkeypatch, fake_db)

    await _index_audit_event(AUDIT_INDEX_SECURITY, "x", ts_ns=5, ttl_seconds=60)

    fake_db.zadd.assert_awaited_once()
    fake_db.zremrangebyscore.assert_not_awaited()
