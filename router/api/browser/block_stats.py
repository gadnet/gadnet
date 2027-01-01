#!/usr/bin/env python3

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_PREFIX = "browser:block_stats:"
KINDS: tuple[str, ...] = (
    "youtube_channel",
    "youtube_video",
    "social_handle",
    "url_pattern",
    "keyword",
    "allow_only",
)
_MAX_ENTRIES = 500
_MAX_VALUE = 128
_MAX_COUNT = 1000


def retention_days() -> int:
    try:
        value = int(_get_system_value("BROWSER_BLOCK_STATS_DAYS", 14, int))
    except (TypeError, ValueError):
        value = 14
    return max(1, min(value, 90))


def _day(offset: int = 0) -> str:
    return (datetime.now() - timedelta(days=offset)).strftime("%Y%m%d")


def _key(username: str, day: str) -> str:
    return f"{_PREFIX}{username}:{day}"


def clean_item(item: Any) -> tuple[str, int] | None:
    if not isinstance(item, dict) or item.get("kind") not in KINDS:
        return None
    value = item.get("entry")
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_VALUE:
        return None
    if item["kind"] == "allow_only":
        from ..network.dns_filter.social_rules import PLATFORMS

        if value not in PLATFORMS:
            return None
    try:
        n = int(item.get("n", 1))
    except (TypeError, ValueError):
        return None
    n = max(0, min(n, _MAX_COUNT))
    return (f"{item['kind']}:{value.strip()}", n) if n else None


def entry_key(kind: str, value: str) -> str:
    from ..network.dns_filter.entry_types import keyword_fold

    value = value.strip()
    if kind == "keyword":
        value = keyword_fold(value)
    elif kind != "youtube_video":
        value = value.lower()
    return f"{kind}:{value}"


def only_listed(
    items: list[tuple[str, int]], listed: set[str]
) -> list[tuple[str, int]]:
    out = []
    for name, n in items:
        kind, _, value = name.partition(":")
        if kind == "allow_only" or entry_key(kind, value) in listed:
            out.append((name, n))
    return out


async def record(username: str, items: list[tuple[str, int]]) -> int:
    if not items:
        return 0
    key = _key(username, _day())
    doc = await db.get(key)
    counts: dict[str, int] = dict(doc) if isinstance(doc, dict) else {}
    kept = 0
    for name, n in items:
        if name not in counts and len(counts) >= _MAX_ENTRIES:
            continue
        counts[name] = int(counts.get(name, 0)) + n
        kept += 1
    if kept:
        await db.set(key, counts, expire=retention_days() * 86400)
    return kept


async def summary(username: str, days: int | None = None) -> list[dict[str, Any]]:
    span = min(days or retention_days(), retention_days())
    out: dict[str, dict[str, Any]] = {}
    for offset in range(span):
        day = _day(offset)
        doc = await db.get(_key(username, day))
        if not isinstance(doc, dict):
            continue
        for name, n in doc.items():
            kind, _, entry = str(name).partition(":")
            row = out.setdefault(
                name, {"kind": kind, "entry": entry, "total": 0, "days": {}}
            )
            row["days"][day] = int(n)
            row["total"] += int(n)
    return sorted(out.values(), key=lambda r: (-r["total"], r["kind"], r["entry"]))


async def counts_by_kind(username: str, days: int) -> tuple[int, dict[str, int]]:
    span = min(days, retention_days())
    today = datetime.now().date()
    keys = [
        _key(username, (today - timedelta(days=offset)).strftime("%Y%m%d"))
        for offset in range(span)
    ]
    counts: dict[str, int] = {}
    for doc in await db.mget_confirmed_records(keys):
        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ValueError("Invalid browser block counts document")
        for name, count in doc.items():
            kind, _, entry = name.partition(":")
            if kind not in KINDS or not entry:
                continue
            if type(count) is not int or count < 0:
                raise ValueError("Invalid browser block count")
            if count:
                counts[kind] = counts.get(kind, 0) + count
    return span, counts


async def erase(username: str) -> None:
    for offset in range(retention_days()):
        try:
            await db.delete(_key(username, _day(offset)))
        except Exception as exc:  # noqa: BLE001
            _logger.debug("block stats erase failed for %s: %s", username, exc)
