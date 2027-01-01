from __future__ import annotations

import hashlib
import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.infrastructure.logging.audit_logger import (
    _AUDIT_CHAIN_GENESIS,
    _canonical_event_hash,
    init_audit_chain_genesis,
)


class _MockDB:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.raise_on_set_for: set[str] = set()
        self.set_calls: list[tuple[str, Any, Any]] = []

    async def get(self, key: str) -> Any:
        return self.store.get(key)

    async def set(self, key: str, value: Any, expire: Any = None) -> bool:
        self.set_calls.append((key, value, expire))
        if key in self.raise_on_set_for:
            raise RuntimeError(f"mock redis down for {key}")
        self.store[key] = value
        return True

    async def get_user_safe(self, _username: str) -> dict[str, Any] | None:
        return None


@pytest.fixture
def mock_db(monkeypatch: pytest.MonkeyPatch):
    db = _MockDB()
    from api.infrastructure.logging import audit_logger as al

    monkeypatch.setattr(al, "_get_db", lambda: db)
    monkeypatch.setattr(al, "_index_audit_event", AsyncMock(return_value=None))
    monkeypatch.setattr(al, "_failover_audit_event_to_file", lambda *a, **kw: None)
    al._AUDIT_CHAIN_LOCK = None
    return db


def test_canonical_event_hash_is_deterministic():
    event = {
        "event_id": "abc",
        "event_type": "login",
        "severity": "low",
        "details": {"k": "v"},
        "timestamp": "2026-05-16T00:00:00+00:00",
    }
    assert _canonical_event_hash(event) == _canonical_event_hash(dict(event))


def test_canonical_event_hash_ignores_dict_order():
    event_a = {"a": 1, "b": 2, "c": 3}
    event_b = {"c": 3, "b": 2, "a": 1}
    assert _canonical_event_hash(event_a) == _canonical_event_hash(event_b)


def test_genesis_hash_is_deterministic_constant():
    expected = hashlib.sha3_256(b"gadnet-audit-genesis-v1").hexdigest()
    assert expected == _AUDIT_CHAIN_GENESIS


@pytest.mark.asyncio
async def test_init_audit_chain_genesis_is_idempotent(mock_db: _MockDB):
    await init_audit_chain_genesis()
    assert mock_db.store["audit_chain:head"] == _AUDIT_CHAIN_GENESIS
    mock_db.store["audit_chain:head"] = "deadbeef" * 8
    await init_audit_chain_genesis()
    assert mock_db.store["audit_chain:head"] == "deadbeef" * 8


@pytest.mark.asyncio
async def test_log_security_event_writes_prev_hash_and_advances_head(
    mock_db: _MockDB,
):
    from api.infrastructure.logging.audit_logger import AuditLogger

    al = AuditLogger()
    await init_audit_chain_genesis()
    pre_head = mock_db.store["audit_chain:head"]

    eid = await al.log_security_event(
        "test_event_first", username="alice", severity="low"
    )

    stored_row = mock_db.store[f"security_event:{eid}"]
    assert isinstance(stored_row, dict)
    assert (
        stored_row["prev_hash"] == pre_head
    ), "First post-genesis event must link prev_hash to genesis"
    assert mock_db.store["audit_chain:head"] != pre_head
    assert mock_db.store["audit_chain:head"] == _canonical_event_hash(stored_row)


@pytest.mark.asyncio
async def test_consecutive_events_link_correctly(mock_db: _MockDB):
    from api.infrastructure.logging.audit_logger import AuditLogger

    al = AuditLogger()
    await init_audit_chain_genesis()

    eid_a = await al.log_security_event("event_a", severity="low")
    head_after_a = mock_db.store["audit_chain:head"]
    eid_b = await al.log_security_event("event_b", severity="low")

    row_a = mock_db.store[f"security_event:{eid_a}"]
    row_b = mock_db.store[f"security_event:{eid_b}"]

    assert row_b["prev_hash"] == _canonical_event_hash(row_a)
    assert row_b["prev_hash"] == head_after_a


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_on_failure", [True, False])
async def test_failover_marks_prev_hash_null_and_does_not_advance_head(
    mock_db: _MockDB,
    raise_on_failure: bool,
):
    from api.infrastructure.logging import audit_logger as al_mod
    from api.infrastructure.logging.audit_logger import AuditLogger

    captured: dict[str, Any] = {}

    def _capture_failover(event: dict[str, Any], *, reason: str) -> None:
        captured["event"] = event
        captured["reason"] = reason

    with patch.object(al_mod, "_failover_audit_event_to_file", _capture_failover):
        await init_audit_chain_genesis()
        pre_head = mock_db.store["audit_chain:head"]

        original_set = mock_db.set

        async def selective_set(key: str, value: Any, expire: Any = None) -> bool:
            if key.startswith("security_event:"):
                if raise_on_failure:
                    raise RuntimeError("simulated redis-write failure")
                return False
            return await original_set(key, value, expire=expire)

        with patch.object(mock_db, "set", side_effect=selective_set):
            al = AuditLogger()
            await al.log_security_event("event_fail", username="alice", severity="low")

    al_mod._index_audit_event.assert_not_awaited()
    assert captured, "Failover path must capture the event"
    failover_event = captured["event"]
    assert failover_event["prev_hash"] is None
    assert failover_event["chain_break_reason"] == "redis_unavailable"
    assert mock_db.store["audit_chain:head"] == pre_head
