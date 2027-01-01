from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.infrastructure.logging import audit_chain_reader as reader
from api.infrastructure.logging.audit_logger import (
    _AUDIT_CHAIN_GENESIS,
    AUDIT_INDEX_SECURITY,
    _audit_chain_head_key,
    _canonical_event_hash,
)


def _chain(count):
    head = _AUDIT_CHAIN_GENESIS
    records = {}
    for sequence in range(count):
        event_id = f"00000000-0000-4000-8000-{sequence:012x}"
        event = {"event_id": event_id, "prev_hash": head, "details": {"n": sequence}}
        head = _canonical_event_hash(event)
        records[f"security_event:{event_id}"] = event
    return head, records


def _use_redis(monkeypatch, head, records, *, next_index=None, next_head=None):
    head_key = _audit_chain_head_key()
    stored = {**records, head_key: head}
    keys = list(reversed(records))[: reader._RECENT_INDEX_LIMIT]
    index = AsyncMock(side_effect=[keys, keys if next_index is None else next_index])
    head_reads = iter((head, head if next_head is None else next_head))

    async def mget(keys):
        if keys == [head_key]:
            return [next(head_reads)]
        return [stored.get(key) for key in keys]

    read = AsyncMock(side_effect=mget)
    monkeypatch.setattr(
        reader,
        "get_db",
        lambda: SimpleNamespace(
            mget_primary=read,
            redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrange=index)),
        ),
    )
    return read, index, keys


async def test_verifies_the_latest_bounded_section_against_the_current_head(
    monkeypatch,
):
    head, records = _chain(40)
    read, index, keys = _use_redis(monkeypatch, head, records)

    result = await reader.verify_recent_audit_chain()

    assert result == reader.AuditChainCheck("consistent", 32)
    assert read.await_count == 3
    assert read.await_args_list[1].args == (keys,)
    assert index.await_count == 2
    assert index.await_args.args == (AUDIT_INDEX_SECURITY, 0, 511)


async def test_reports_index_reordering_separately_from_link_failure(monkeypatch):
    head, records = _chain(40)
    indexed = list(records.items())
    indexed[-33], indexed[-31] = indexed[-31], indexed[-33]
    _use_redis(monkeypatch, head, dict(indexed))

    assert await reader.verify_recent_audit_chain() == reader.AuditChainCheck(
        "index_differs", 32
    )


@pytest.mark.parametrize("missing", [True, False])
async def test_an_inconsistent_or_missing_row_blocks_a_pass(monkeypatch, missing):
    head, records = _chain(3)
    key = list(records)[1]
    records[key] = None if missing else {**records[key], "details": {"n": 8}}
    _use_redis(monkeypatch, head, records)

    assert await reader.verify_recent_audit_chain() == reader.AuditChainCheck(
        "inconsistent", 1
    )


@pytest.mark.parametrize("count", [0, 1])
async def test_requires_two_entries_to_check_continuity(monkeypatch, count):
    head, records = _chain(count)
    _use_redis(monkeypatch, head, records)

    assert await reader.verify_recent_audit_chain() == reader.AuditChainCheck(
        "insufficient", count
    )


@pytest.mark.parametrize("change", [{"next_index": []}, {"next_head": "f" * 64}])
async def test_reports_changes_during_the_read_without_an_integrity_verdict(
    monkeypatch, change
):
    head, records = _chain(3)
    _use_redis(monkeypatch, head, records, **change)

    assert await reader.verify_recent_audit_chain() == reader.AuditChainCheck(
        "changing"
    )


async def test_invalid_or_missing_head_and_out_of_scope_index_members(monkeypatch):
    read, index, _ = _use_redis(monkeypatch, None, {})
    assert await reader.verify_recent_audit_chain() is None
    index.assert_not_awaited()

    head, records = _chain(3)
    read, _, _ = _use_redis(monkeypatch, head, {**records, "unrelated:key": {}})
    assert await reader.verify_recent_audit_chain() == reader.AuditChainCheck(
        "inconsistent"
    )
    assert read.await_count == 2
    assert all(
        call.args == ([_audit_chain_head_key()],) for call in read.await_args_list
    )
