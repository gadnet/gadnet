from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

import pytest

from api.infrastructure.logging.audit_logger import (
    _canonical_event_hash,
    init_audit_chain_genesis,
)


class _MockDB:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.set_calls: list[tuple[str, Any, Any]] = []

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, expire: Any = None) -> bool:
        self.set_calls.append((key, value, expire))
        self.store[key] = value
        return True

    async def get_user_safe(self, username: str) -> dict[str, Any] | None:
        return {"uuid": f"uuid-of-{username}"}


@pytest.fixture
def mock_db(monkeypatch: pytest.MonkeyPatch):
    db = _MockDB()
    from unittest.mock import AsyncMock

    from api.infrastructure.logging import audit_logger as al

    monkeypatch.setattr(al, "_get_db", lambda: db)
    monkeypatch.setattr(al, "_index_audit_event", AsyncMock(return_value=None))
    monkeypatch.setattr(al, "_failover_audit_event_to_file", lambda *a, **kw: None)
    al._AUDIT_CHAIN_LOCK = None
    al._AUDIT_QUEUE = None
    al._AUDIT_QUEUE_DRAINER = None
    yield db
    if al._AUDIT_QUEUE_DRAINER is not None:
        al._AUDIT_QUEUE_DRAINER.cancel()
        al._AUDIT_QUEUE_DRAINER = None
    al._AUDIT_QUEUE = None


def _chain_from_head(db: _MockDB) -> list[str]:
    from api.infrastructure.logging.audit_logger import _AUDIT_CHAIN_GENESIS

    events = {k: v for k, v in db.store.items() if k.startswith("security_event:")}
    by_hash = {_canonical_event_hash(v): v for v in events.values()}
    chain: list[str] = []
    cur = db.store.get("audit_chain:head")
    while cur in by_hash:
        ev = by_hash[cur]
        chain.append(ev["event_type"])
        cur = ev["prev_hash"]
    assert cur == _AUDIT_CHAIN_GENESIS, "chain must anchor at genesis"
    chain.reverse()
    return chain


@pytest.mark.asyncio
async def test_queued_events_preserve_chain_linkage_fifo(mock_db: _MockDB):
    from api.infrastructure.logging import audit_logger as al

    await init_audit_chain_genesis()
    al.start_audit_queue_drainer()

    await al.audit_logger.log_security_event("sync_before", severity="low")
    for i in range(3):
        await al.audit_logger.enqueue_security_event(f"queued_{i}", severity="low")
    assert await al.flush_audit_queue(timeout=5.0)
    await al.audit_logger.log_security_event("sync_after", severity="low")

    assert _chain_from_head(mock_db) == [
        "sync_before",
        "queued_0",
        "queued_1",
        "queued_2",
        "sync_after",
    ]

    await al.stop_audit_queue_drainer(flush_timeout=1.0)


@pytest.mark.asyncio
async def test_enqueue_without_drainer_falls_back_to_sync(mock_db: _MockDB):
    from api.infrastructure.logging import audit_logger as al

    await init_audit_chain_genesis()
    assert not al.is_audit_queue_drainer_running()

    eid = await al.audit_logger.enqueue_security_event("no_drainer", severity="low")

    row = mock_db.store.get(f"security_event:{eid}")
    assert row is not None, "event must be persisted synchronously"
    assert row["event_type"] == "no_drainer"


@pytest.mark.asyncio
async def test_queue_full_falls_back_to_sync(mock_db: _MockDB):
    from api.infrastructure.logging import audit_logger as al

    await init_audit_chain_genesis()

    al._AUDIT_QUEUE = asyncio.Queue(maxsize=1)
    al._AUDIT_QUEUE.put_nowait(
        al._QueuedAuditEvent({"event_id": "stuck", "event_type": "stuck"}, None)
    )
    dummy = asyncio.create_task(asyncio.sleep(60))
    al._AUDIT_QUEUE_DRAINER = dummy
    try:
        eid = await al.audit_logger.enqueue_security_event(
            "overflow_event", severity="low"
        )
        row = mock_db.store.get(f"security_event:{eid}")
        assert row is not None, "queue-full must fall back to synchronous write"
        assert row["event_type"] == "overflow_event"
    finally:
        dummy.cancel()


@pytest.mark.asyncio
async def test_flush_timeout_drains_remainder_to_failover(
    mock_db: _MockDB, monkeypatch: pytest.MonkeyPatch
):
    from api.infrastructure.logging import audit_logger as al

    captured: list[dict[str, Any]] = []
    monkeypatch.setattr(
        al,
        "_failover_audit_event_to_file",
        lambda event, *, reason: captured.append(event),
    )

    al._AUDIT_QUEUE = asyncio.Queue()
    al._AUDIT_QUEUE.put_nowait(
        al._QueuedAuditEvent(
            {"event_id": "e1", "event_type": "stranded", "prev_hash": "x"}, None
        )
    )
    ok = await al.flush_audit_queue(timeout=0.05)

    assert ok is False
    assert len(captured) == 1
    assert captured[0]["prev_hash"] is None
    assert captured[0]["chain_break_reason"] == "queue_flush_timeout"
    assert al._AUDIT_QUEUE.empty()


@pytest.mark.asyncio
async def test_enqueue_captures_request_context_eagerly(
    mock_db: _MockDB, monkeypatch: pytest.MonkeyPatch
):
    from api.infrastructure.logging import audit_logger as al

    await init_audit_chain_genesis()

    al._AUDIT_QUEUE = asyncio.Queue()
    dummy = asyncio.create_task(asyncio.sleep(60))
    al._AUDIT_QUEUE_DRAINER = dummy
    try:
        monkeypatch.setattr(al, "_get_correlation_id", lambda: "CORR-EAGER")
        monkeypatch.setattr(al, "_get_request_id", lambda: "REQ-EAGER")
        eid = await al.audit_logger.enqueue_security_event(
            "ctx_event", username="alice", severity="low"
        )
        monkeypatch.setattr(al, "_get_correlation_id", lambda: "UNKNOWN")
        monkeypatch.setattr(al, "_get_request_id", lambda: "UNKNOWN")

        item = al._AUDIT_QUEUE.get_nowait()
        await al.audit_logger.persist_queued_event(item)

        row = mock_db.store[f"security_event:{eid}"]
        assert row["correlation_id"] == "CORR-EAGER"
        assert row["request_id"] == "REQ-EAGER"
        assert row["user_uuid"] == "uuid-of-alice"
    finally:
        dummy.cancel()


def test_readonly_get_audit_mode_parsing(monkeypatch: pytest.MonkeyPatch):
    import api.core.config as config_mod
    from api.auth.middleware import _readonly_get_audit_mode

    cases = {
        "async": "async",
        "sync": "sync",
        "off": "off",
        " ASYNC ": "async",
        "garbage": "async",
        "": "async",
    }
    for raw, expected in cases.items():
        monkeypatch.setattr(
            config_mod, "_get_system_value", lambda _k, _d, _raw=raw: _raw
        )
        assert _readonly_get_audit_mode() == expected, f"raw={raw!r}"


class _MockZsetDB:

    def __init__(self, count: int) -> None:
        self.count = count
        self.calls: list[tuple[str, ...]] = []

    async def zadd(self, key: str, member: str, score: float) -> int:
        self.calls.append(("zadd", key))
        return 1

    async def zremrangebyscore(self, key: str, lo: float, hi: float) -> int:
        self.calls.append(("zremrangebyscore", key))
        return 0

    async def zcard(self, key: str) -> int:
        self.calls.append(("zcard", key))
        return self.count

    async def expire(self, key: str, seconds: int) -> bool:
        self.calls.append(("expire", key))
        return True

    async def get(self, key: str) -> Any:  # pragma: no cover
        raise AssertionError("JSON-list read path must not be used anymore")

    async def set(self, *a: Any, **kw: Any) -> Any:  # pragma: no cover
        raise AssertionError("JSON-list write path must not be used anymore")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("count", "expect_threat"), [(5, False), (2000, False), (2001, True)]
)
async def test_request_frequency_zset_window(count: int, expect_threat: bool):
    from api.security import monitor as monitor_mod
    from api.security.monitor import RealTimeSecurityMonitor, ThreatType

    fake = _MockZsetDB(count)
    with patch.object(monitor_mod, "db", fake):
        mon = RealTimeSecurityMonitor()
        threat = await mon._check_request_frequency("192.0.2.10", "/admin/api/x")

    ops = [c[0] for c in fake.calls]
    assert ops == ["zadd", "zremrangebyscore", "zcard", "expire"]
    assert all(key == "request_history_z:192.0.2.10" for _, key in fake.calls)
    if expect_threat:
        assert threat is not None
        assert threat.threat_type is ThreatType.RATE_LIMIT_ABUSE
        assert threat.details["request_count"] == count
    else:
        assert threat is None
