import re
from dataclasses import dataclass
from typing import Any, Literal

from ...core.database import get_db
from .audit_logger import (
    _AUDIT_CHAIN_GENESIS,
    AUDIT_INDEX_SECURITY,
    _audit_chain_head_key,
    _canonical_event_hash,
    is_chain_excluded,
)

RECENT_AUDIT_CHAIN_LIMIT = 32
_RECENT_INDEX_LIMIT = 16 * RECENT_AUDIT_CHAIN_LIMIT
_EVENT_KEY = re.compile(r"security_event:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_CHAIN_HASH = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class AuditChainCheck:
    state: Literal[
        "consistent", "index_differs", "inconsistent", "insufficient", "changing"
    ]
    checked_entries: int = 0


def _check_links(head: str, keys: list[str], rows: list[Any]) -> AuditChainCheck:
    by_hash = {
        _canonical_event_hash(row): (rank, row)
        for rank, (key, row) in enumerate(zip(keys, rows, strict=True))
        if isinstance(row, dict) and key == f"security_event:{row.get('event_id')}"
    }
    expected = head
    ranks: list[int] = []
    for _ in range(min(len(keys), RECENT_AUDIT_CHAIN_LIMIT)):
        entry = by_hash.get(expected)
        if entry is None:
            return AuditChainCheck("inconsistent", len(ranks))
        rank, row = entry
        if (
            rank in ranks
            or not isinstance(previous := row.get("prev_hash"), str)
            or _CHAIN_HASH.fullmatch(previous) is None
        ):
            return AuditChainCheck("inconsistent", len(ranks))
        ranks.append(rank)
        if previous == _AUDIT_CHAIN_GENESIS:
            break
        expected = previous
    if len(ranks) < 2:
        return AuditChainCheck("insufficient", len(ranks))
    if ranks != list(range(len(ranks))):
        return AuditChainCheck("index_differs", len(ranks))
    return AuditChainCheck("consistent", len(ranks))


async def verify_recent_audit_chain() -> AuditChainCheck | None:
    db = get_db()
    head_key = _audit_chain_head_key()
    (head,) = await db.mget_primary([head_key])
    if not isinstance(head, str) or _CHAIN_HASH.fullmatch(head) is None:
        return None
    client = db.redis_backend.client
    if client is None:
        return None

    end = _RECENT_INDEX_LIMIT - 1
    indexed = await client.zrevrange(AUDIT_INDEX_SECURITY, 0, end)
    keys = [key.decode("utf-8") if isinstance(key, bytes) else key for key in indexed]
    valid_keys = all(isinstance(key, str) and _EVENT_KEY.fullmatch(key) for key in keys)
    rows = await db.mget_primary(keys) if valid_keys else []
    latest = await client.zrevrange(AUDIT_INDEX_SECURITY, 0, end)
    (latest_head,) = await db.mget_primary([head_key])
    if head != latest_head or indexed != latest:
        return AuditChainCheck("changing")
    if not valid_keys:
        return AuditChainCheck("inconsistent")
    chained = [
        (key, row)
        for key, row in zip(keys, rows, strict=True)
        if not (isinstance(row, dict) and is_chain_excluded(row))
    ]
    return _check_links(head, [key for key, _ in chained], [row for _, row in chained])
