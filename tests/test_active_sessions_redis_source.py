#!/usr/bin/env python3

import asyncio
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, call, patch

import pytest

from api.auth.session.manager import (
    EnhancedSessionManager,
    SessionInfo,
    SessionStatus,
)


def _session_dict(session_id: str, status: SessionStatus, *, minutes_ago: int = 5):
    now = datetime.now(UTC)
    info = SessionInfo(
        session_id=session_id,
        user_id="admin",
        device_fingerprint=None,
        ip_address="192.168.1.10",
        user_agent="pytest",
        created_at=(now - timedelta(minutes=minutes_ago)).isoformat(),
        last_activity=now.isoformat(),
        expires_at=(now + timedelta(hours=8)).isoformat(),
        status=status,
        access_token_hash="hash",
        refresh_token_hash="rhash",
        session_salt="salt",
    )
    data = asdict(info)
    data["status"] = info.status.value
    return data


def _fake_db(records: dict[str, dict]):
    db = AsyncMock()

    async def scan(cursor=0, match=None, count=100):
        return 0, list(records.keys())

    async def mget(keys):
        return [records.get(k) for k in keys]

    db.scan_primary.side_effect = scan
    db.mget_primary.side_effect = mget
    return db


@pytest.fixture
def manager():
    mgr = EnhancedSessionManager()
    mgr.active_sessions.clear()
    return mgr


@pytest.mark.asyncio
async def test_snapshot_reads_from_redis_not_memory(manager):
    records = {"session:s1": _session_dict("s1", SessionStatus.ACTIVE)}
    with patch("api.auth.session.manager.db", _fake_db(records)):
        result = await manager.snapshot_sessions(active_only=True)

    assert manager.active_sessions == {}
    assert [s.session_id for s in result] == ["s1"]
    assert result[0].status == SessionStatus.ACTIVE


@pytest.mark.asyncio
async def test_snapshot_follows_empty_pages_and_bounds_reads_with_a_larger_hint(
    manager,
):
    keys = [f"session:{index}" for index in range(101)]
    records = {
        key: _session_dict(key.split(":")[1], SessionStatus.ACTIVE) for key in keys
    }
    backend = _fake_db(records)
    backend.scan_primary.side_effect = [(7, []), (0, keys)]

    with patch("api.auth.session.manager.db", backend):
        sessions = await manager.snapshot_sessions(
            active_only=True, strict=True, validate_records=True, scan_count=500
        )

    assert [session.session_id for session in sessions] == [str(i) for i in range(101)]
    assert backend.scan_primary.await_args_list == [
        call(cursor=0, match="session:*", count=500),
        call(cursor=7, match="session:*", count=500),
    ]
    assert backend.mget_primary.await_args_list == [call(keys[:100]), call(keys[100:])]


@pytest.mark.asyncio
async def test_snapshot_active_only_filters_non_active(manager):
    records = {
        "session:a": _session_dict("a", SessionStatus.ACTIVE),
        "session:e": _session_dict("e", SessionStatus.EXPIRED),
        "session:s": _session_dict("s", SessionStatus.SUSPENDED),
    }
    with patch("api.auth.session.manager.db", _fake_db(records)):
        active = await manager.snapshot_sessions(active_only=True)
        every = await manager.snapshot_sessions()

    assert {s.session_id for s in active} == {"a"}
    assert {s.session_id for s in every} == {"a", "e", "s"}


@pytest.mark.asyncio
async def test_statistics_computed_from_redis(manager):
    records = {
        "session:a": _session_dict("a", SessionStatus.ACTIVE),
        "session:s": _session_dict("s", SessionStatus.SUSPENDED),
    }
    with patch("api.auth.session.manager.db", _fake_db(records)):
        stats = await manager.get_session_statistics()

    assert stats["total_sessions"] == 2
    assert stats["active_sessions"] == 1
    assert stats["users_with_sessions"] == 1


@pytest.mark.asyncio
async def test_active_session_counts_use_zset_index_not_scan(manager):
    manager.user_sessions = {"admin": {"s1", "s2"}, "bob": {"s3"}}

    db = AsyncMock()
    db.zcard.return_value = 3
    db.zcount.return_value = 2
    db.scan.side_effect = AssertionError("get_active_session_counts must not SCAN")

    with patch("api.auth.session.manager.db", db):
        counts = await manager.get_active_session_counts()

    db.zcard.assert_awaited_once_with(manager._ACTIVE_SESSION_INDEX_KEY)
    assert counts["active_sessions"] == 3
    assert counts["last_24h_sessions"] == 2
    assert counts["active_users"] == 2
    assert counts["idle_sessions"] == 0
    assert counts["inactive_sessions"] == 0


@pytest.mark.asyncio
async def test_active_session_counts_ignore_empty_user_sets(manager):
    manager.user_sessions = {"admin": {"s1"}, "ghost": set()}

    db = AsyncMock()
    db.zcard.return_value = 1
    db.zcount.return_value = 1

    with patch("api.auth.session.manager.db", db):
        counts = await manager.get_active_session_counts()

    assert counts["active_users"] == 1


async def test_startup_loads_redis_pages_and_rejects_mismatched_records(manager):
    records = {
        "session:active": _session_dict("active", SessionStatus.ACTIVE),
        "session:wrong-key": _session_dict("unrelated", SessionStatus.ACTIVE),
        "session:revoked": _session_dict("revoked", SessionStatus.REVOKED),
    }
    db = _fake_db(records)
    db.scan_primary.side_effect = [
        (17, ["session:active"]),
        (0, ["session:wrong-key", "session:revoked"]),
    ]
    with patch("api.auth.session.manager.db", db):
        await manager._load_existing_sessions()
    assert set(manager.active_sessions) == {"active"}
    assert manager.user_sessions == {"admin": {"active"}}
    db.keys.assert_not_awaited()
    db.scan.assert_not_awaited()
    db.get.assert_not_awaited()


async def test_cold_session_lookup_cannot_replace_cached_revocation(manager):
    recorded = _session_dict("s1", SessionStatus.ACTIVE)
    revoked = SessionInfo(**_session_dict("s1", SessionStatus.REVOKED))
    db = AsyncMock()

    async def get(key):
        assert key == "session:s1"
        manager.active_sessions["s1"] = revoked
        return recorded

    db.get.side_effect = get
    with patch("api.auth.session.manager.db", db):
        assert await manager.get_session("s1") is revoked
    assert manager.active_sessions["s1"] is revoked


async def test_cold_read_and_revocation_serialize_only_for_same_session(manager):
    recorded = _session_dict("s1", SessionStatus.ACTIVE)
    store = AsyncMock(delete_confirmed=AsyncMock(return_value=True))
    read_started = asyncio.Event()
    release_read = asyncio.Event()
    revoke_started = asyncio.Event()

    async def get(key):
        if key == "session:s1":
            read_started.set()
            await release_read.wait()
            return recorded
        return _session_dict("s2", SessionStatus.ACTIVE)

    async def revoke():
        revoke_started.set()
        return await manager.revoke_session("s1")

    store.get.side_effect = get
    with patch("api.auth.session.manager.db", store):
        reading = asyncio.create_task(manager.get_session("s1"))
        revoking = None
        try:
            await asyncio.wait_for(read_started.wait(), timeout=2)
            revoking = asyncio.create_task(revoke())
            await asyncio.wait_for(revoke_started.wait(), timeout=2)
            other = await asyncio.wait_for(manager.get_session("s2"), timeout=2)
            assert other is not None and other.session_id == "s2"
            store.delete_confirmed.assert_not_awaited()
            assert store.get.await_count == 2
        finally:
            release_read.set()
            session = await asyncio.wait_for(reading, timeout=2)
            if revoking is not None:
                assert await asyncio.wait_for(revoking, timeout=2)

    assert session is not None and session.status is SessionStatus.REVOKED
    assert "s1" not in manager.active_sessions


@pytest.mark.parametrize("failure", ["scan", "mget"])
async def test_startup_does_not_rebuild_index_from_partial_redis_view(manager, failure):
    records = {"session:s1": _session_dict("s1", SessionStatus.ACTIVE)}
    db = _fake_db(records)
    if failure == "scan":
        db.scan_primary.side_effect = [(17, list(records)), OSError("redis down")]
    else:
        db.mget_primary.side_effect = OSError("redis down")
    with patch("api.auth.session.manager.db", db):
        await manager._load_existing_sessions()
    assert manager.active_sessions == {}
    assert manager.user_sessions == {}
    db.delete.assert_not_awaited()
    db.zadd.assert_not_awaited()
