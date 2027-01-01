from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from ...core.database import db
from ...core.exceptions import StorageError
from ...infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)

if TYPE_CHECKING:
    from redis.asyncio import Redis
AUDIT_MAX_LIMIT = 100
AUDIT_DEFAULT_LIMIT = 50
AUDIT_EVENT_TYPE_SAMPLE_PER_INDEX = 500

_DEFAULT_EXCLUDED = "api_access,perf:admin_slowlog,metric"

AUTH_EVENT_SUCCESS = "auth_success"
AUTH_EVENT_FAILURE = "auth_failure"


@dataclass(slots=True)
class AuditPage:

    rows: list[dict[str, Any]]
    total: int
    hidden: int
    truncated: bool
    scanned: int


@dataclass(frozen=True, slots=True)
class AuditEventTypesSample:
    event_types: tuple[str, ...]
    indexed_rows: int
    unclassified_rows: int


def audit_view_config() -> tuple[frozenset[str], int, int]:
    from ...core.config import _get_system_value

    raw = _get_system_value("AUDIT_VIEW_EXCLUDED_EVENTS", _DEFAULT_EXCLUDED, str)
    excluded = frozenset(part.strip() for part in str(raw).split(",") if part.strip())
    scan_cap = max(1, int(_get_system_value("AUDIT_VIEW_SCAN_CAP", 2000, int)))
    chunk = max(1, int(_get_system_value("AUDIT_VIEW_SCAN_CHUNK", 500, int)))
    return excluded, scan_cap, chunk


MAX_EXCLUSIONS = 32


def parse_exclude_param(
    raw: str | None, default_excluded: frozenset[str]
) -> frozenset[str]:
    if raw is None:
        return default_excluded
    return _bounded(part.strip() for part in raw.split(",") if part.strip())


def parse_status_exclude_param(raw: str | None) -> frozenset[str]:
    if not raw:
        return frozenset()
    return _bounded(part.strip().lower() for part in raw.split(",") if part.strip())


def _bounded(values: Iterable[str]) -> frozenset[str]:
    return frozenset(sorted(set(values))[:MAX_EXCLUSIONS])


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    isoformat = getattr(value, "isoformat", None)
    return isoformat() if callable(isoformat) else str(value)


def normalize_audit_row(row: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(row)
    out["timestamp"] = _as_text(out.get("timestamp"))

    if "attempt_id" in out and not out.get("event_type"):
        succeeded = bool(out.get("success"))
        out["record_kind"] = "auth_attempt"
        out["event_type"] = AUTH_EVENT_SUCCESS if succeeded else AUTH_EVENT_FAILURE
        out["outcome"] = "success" if succeeded else "failure"
        out["severity"] = "low" if succeeded else "medium"
        out["chained"] = False
    else:
        out["record_kind"] = "security_event"
        out.setdefault("outcome", None)
        out["severity"] = str(out.get("severity") or "medium").lower()
        out["chained"] = bool(out.get("prev_hash"))

    return out


def row_matches(
    row: Mapping[str, Any],
    *,
    status: str | None,
    event: str | None,
    source: str | None,
    destination: str | None,
) -> bool:
    if status:
        wanted = status.lower()
        severity = str(row.get("severity") or "").lower()
        outcome = str(row.get("outcome") or "").lower()
        if wanted != severity and wanted != outcome:
            return False

    if event and event.lower() not in str(row.get("event_type") or "").lower():
        return False

    if source:
        haystack = f"{row.get('ip_address') or ''} {row.get('username') or ''}".lower()
        if source.lower() not in haystack:
            return False

    if destination:
        haystack = " ".join(
            str(row.get(field) or "")
            for field in ("details", "additional_context", "failure_reason", "method")
        ).lower()
        if destination.lower() not in haystack:
            return False

    return True


def primary_audit_client() -> Redis:
    backend = db.redis_backend
    if not db.use_redis or backend is None or backend.client is None:
        raise StorageError("Redis audit index unavailable")
    return backend.client


async def read_scored_index(
    index: str,
    minimum: float,
    maximum: float,
    *,
    offset: int,
    count: int,
    primary_only: bool = False,
) -> list[tuple[str, float]]:
    if not primary_only:
        return await db.zrevrangebyscore(
            index, minimum, maximum, offset=offset, count=count, withscores=True
        )
    raw = await primary_audit_client().zrevrangebyscore(
        index, maximum, minimum, start=offset, num=count, withscores=True
    )
    return [
        (member.decode() if isinstance(member, bytes) else member, float(score))
        for member, score in cast("list[tuple[Any, Any]]", raw)
    ]


async def read_recent_audit_event_types(
    *, primary_only: bool = False
) -> AuditEventTypesSample:
    windows = await asyncio.gather(
        *(
            read_scored_index(
                index,
                0,
                float("inf"),
                offset=0,
                count=AUDIT_EVENT_TYPE_SAMPLE_PER_INDEX,
                primary_only=primary_only,
            )
            for index in (AUDIT_INDEX_SECURITY, AUDIT_INDEX_AUTH)
        )
    )
    keys = [key for window in windows for key, _score in window]
    batch_read = db.mget_primary if primary_only else db.mget
    payloads = await batch_read(keys) if keys else []
    classified = 0
    event_types: set[str] = set()
    for payload in payloads:
        if not isinstance(payload, Mapping):
            continue
        try:
            event_type = normalize_audit_row(payload).get("event_type")
        except (TypeError, ValueError):
            continue
        if isinstance(event_type, str) and event_type:
            classified += 1
            event_types.add(event_type)
    return AuditEventTypesSample(
        tuple(sorted(event_types)), len(keys), len(keys) - classified
    )


class _ScoredCursor:

    def __init__(
        self,
        index: str,
        min_score: float,
        max_score: float,
        chunk: int,
        *,
        primary_only: bool = False,
    ):
        self._index = index
        self._min = min_score
        self._max = max_score
        self._chunk = chunk
        self._primary_only = primary_only
        self._buffer: list[tuple[str, float]] = []
        self._consumed = 0
        self._exhausted = False

    async def _fill(self) -> None:
        if self._buffer or self._exhausted:
            return
        raw = await read_scored_index(
            self._index,
            self._min,
            self._max,
            offset=self._consumed,
            count=self._chunk,
            primary_only=self._primary_only,
        )
        if not raw:
            self._exhausted = True
            return
        self._buffer = list(raw)
        self._consumed += len(raw)
        if len(raw) < self._chunk:
            self._exhausted = True

    async def peek(self) -> tuple[str, float] | None:
        await self._fill()
        return self._buffer[0] if self._buffer else None

    async def take(self) -> tuple[str, float] | None:
        await self._fill()
        return self._buffer.pop(0) if self._buffer else None


async def merged_key_stream(
    min_score: float, max_score: float, chunk: int
) -> AsyncIterator[str]:
    async for key, _score in merged_scored_stream(min_score, max_score, chunk):
        yield key


async def merged_scored_stream(
    min_score: float, max_score: float, chunk: int, *, primary_only: bool = False
) -> AsyncIterator[tuple[str, float]]:
    cursors = [
        _ScoredCursor(index, min_score, max_score, chunk, primary_only=primary_only)
        for index in (AUDIT_INDEX_SECURITY, AUDIT_INDEX_AUTH)
    ]
    while True:
        best_idx = -1
        best: tuple[str, float] | None = None
        for idx, cursor in enumerate(cursors):
            head = await cursor.peek()
            if head is None:
                continue
            if best is None or (head[1], head[0]) > (best[1], best[0]):
                best, best_idx = head, idx
        if best is None:
            return
        await cursors[best_idx].take()
        yield best


async def _fast_page(
    *, limit: int, offset: int, min_score: float, max_score: float, chunk: int
) -> AuditPage:
    page_span = offset + limit
    keys: list[str] = []
    stream = merged_key_stream(min_score, max_score, min(chunk, max(page_span, 1)))
    async for key in stream:
        keys.append(key)
        if len(keys) >= page_span:
            break

    paginated = keys[offset : offset + limit]
    total = await db.zcount(
        AUDIT_INDEX_SECURITY, min_score, max_score
    ) + await db.zcount(AUDIT_INDEX_AUTH, min_score, max_score)
    payloads = await db.mget(paginated) if paginated else []
    rows = [normalize_audit_row(p) for p in payloads if p]
    return AuditPage(
        rows=rows, total=total, hidden=0, truncated=False, scanned=len(paginated)
    )


async def fetch_audit_page(
    *,
    limit: int,
    offset: int,
    min_score: float,
    max_score: float,
    excluded: frozenset[str],
    excluded_statuses: frozenset[str] = frozenset(),
    status: str | None = None,
    event: str | None = None,
    source: str | None = None,
    destination: str | None = None,
    scan_cap: int,
    chunk: int,
) -> AuditPage:
    if (
        not excluded
        and not excluded_statuses
        and not any([status, event, source, destination])
    ):
        return await _fast_page(
            limit=limit,
            offset=offset,
            min_score=min_score,
            max_score=max_score,
            chunk=chunk,
        )

    want = offset + limit
    rows: list[dict[str, Any]] = []
    scanned = matched = hidden = 0
    batch: list[str] = []
    exhausted = True

    async def _drain(keys: list[str]) -> None:
        nonlocal scanned, matched, hidden
        payloads = await db.mget(keys)
        for payload in payloads:
            if not payload:
                continue
            scanned += 1
            row = normalize_audit_row(payload)
            if row.get("event_type") in excluded:
                hidden += 1
                continue
            if excluded_statuses and (
                str(row.get("severity") or "").lower() in excluded_statuses
                or str(row.get("outcome") or "").lower() in excluded_statuses
            ):
                hidden += 1
                continue
            if not row_matches(
                row,
                status=status,
                event=event,
                source=source,
                destination=destination,
            ):
                continue
            if offset <= matched < want:
                rows.append(row)
            matched += 1

    async for key in merged_key_stream(min_score, max_score, chunk):
        batch.append(key)
        if len(batch) < chunk:
            continue
        await _drain(batch)
        batch = []
        if scanned >= scan_cap:
            exhausted = False
            break

    if batch and scanned < scan_cap:
        await _drain(batch)

    return AuditPage(
        rows=rows,
        total=matched,
        hidden=hidden,
        truncated=not exhausted,
        scanned=scanned,
    )
