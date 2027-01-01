#!/usr/bin/env python3

import asyncio
import csv
import io
import json
from datetime import UTC, datetime

import aiohttp

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .manager import (
    PREFIX_FEED,
    PREFIX_FEED_ENTRIES,
    PREFIX_HASH_IDX,
    tls_fingerprint_manager,
)
from .models import (
    EntrySource,
    FeedFormat,
    FeedStatus,
    TLSFingerprintEntry,
    TLSFingerprintFeed,
)

_audit_silent_logger = get_module_logger(__name__)

_logger = get_module_logger(__name__)

_FETCH_TIMEOUT = 30
_MAX_FEED_SIZE = 5 * 1024 * 1024


async def refresh_feed(feed_id: str) -> dict:
    feed = await tls_fingerprint_manager.get_feed(feed_id)
    if not feed:
        return {"success": False, "errors": "Feed not found"}

    if not feed.enabled:
        return {"success": False, "errors": "Feed is disabled"}

    _logger.info(f"TLS-FP Feed: Refreshing '{feed.name}' from {feed.url}")

    feed_key = f"{PREFIX_FEED}:{feed_id}"
    feed.status = FeedStatus.REFRESHING
    await db.set(feed_key, feed.model_dump(mode="json"))

    try:
        content = await _fetch_feed_content(feed.url)
        if content is None:
            raise ValueError("Failed to fetch feed content")

        hashes = _parse_feed_content(content, feed.format)
        if not hashes:
            _logger.warning(f"TLS-FP Feed: No valid hashes in '{feed.name}'")

        entries_key = f"{PREFIX_FEED_ENTRIES}:{feed_id}"
        existing_hashes = await _load_feed_hashes(entries_key)
        refreshed_hashes = set(hashes)
        added = await _attach_feed_hashes(
            feed, feed_id, entries_key, refreshed_hashes - existing_hashes
        )
        removed = await _detach_feed_hashes(
            feed_id, entries_key, existing_hashes - refreshed_hashes
        )

        feed.status = FeedStatus.ACTIVE
        feed.last_refresh = datetime.now(UTC)
        feed.entry_count = len(hashes)
        feed.last_error = None
        feed.updated_at = datetime.now(UTC)
        await db.set(feed_key, feed.model_dump(mode="json"))

        _logger.info(
            f"TLS-FP Feed: '{feed.name}' refreshed: "
            f"{added} added, {removed} removed, {len(hashes)} total"
        )

        return {
            "success": True,
            "added": added,
            "removed": removed,
            "total": len(hashes),
        }

    except Exception as e:
        feed.status = FeedStatus.ERROR
        feed.last_error = str(e)
        feed.updated_at = datetime.now(UTC)
        await db.set(feed_key, feed.model_dump(mode="json"))

        _logger.error(f"TLS-FP Feed: '{feed.name}' refresh failed: {e}")
        return {"success": False, "errors": str(e)}


async def _load_feed_hashes(entries_key: str) -> set[str]:
    existing_hashes = set()
    try:
        members = await db.smembers(entries_key)
        if members:
            existing_hashes = set(members)
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Suppressed exception (F3.17 audit best-effort cleanup)",
            exc_info=_audit_exc,
        )
    return existing_hashes


async def _attach_feed_hashes(
    feed: TLSFingerprintFeed, feed_id: str, entries_key: str, new_hashes: set[str]
) -> int:
    added = 0
    for hash_value in new_hashes:
        existing_entry_id = await db.get(f"{PREFIX_HASH_IDX}:{hash_value}")
        if existing_entry_id:
            try:
                await db.sadd(entries_key, hash_value)
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
            continue

        entry = TLSFingerprintEntry(
            hash_value=hash_value,
            fingerprint_type=feed.fingerprint_type,
            action=feed.default_action,
            label=f"Feed: {feed.name}",
            source=EntrySource.FEED,
            feed_id=feed_id,
        )
        await tls_fingerprint_manager._save_entry(entry)
        added += 1
    return added


async def _detach_feed_hashes(
    feed_id: str, entries_key: str, removed_hashes: set[str]
) -> int:
    removed = 0
    for hash_value in removed_hashes:
        entry_id = await db.get(f"{PREFIX_HASH_IDX}:{hash_value}")
        if entry_id:
            entry = await tls_fingerprint_manager.get_entry(entry_id)
            if entry and entry.feed_id == feed_id:
                other_feed_has_it = False
                try:
                    all_feeds = await tls_fingerprint_manager.list_feeds()
                    for other_feed in all_feeds:
                        if other_feed.feed_id == feed_id:
                            continue
                        other_members = await db.smembers(
                            f"{PREFIX_FEED_ENTRIES}:{other_feed.feed_id}"
                        )
                        if other_members and hash_value in other_members:
                            other_feed_has_it = True
                            break
                except Exception as _audit_exc:
                    _audit_silent_logger.debug(
                        "Suppressed exception (F3.17 audit best-effort cleanup)",
                        exc_info=_audit_exc,
                    )

                if not other_feed_has_it:
                    await tls_fingerprint_manager.delete_entry(entry_id)
                removed += 1

        try:
            await db.srem(entries_key, hash_value)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
    return removed


async def _fetch_feed_content(url: str) -> str | None:
    from api.infrastructure.security.url_validator import validate_external_url

    if not await asyncio.to_thread(validate_external_url, url):
        _logger.warning(f"Feed fetch refused — URL failed SSRF validator: {url}")
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="feed_url_rejected",
                severity="warning",
                details={"url": url, "reason": "ssrf_validator"},
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "feed_url_rejected audit emission failed",
                exc_info=_audit_exc,
            )
        return None
    try:
        timeout = aiohttp.ClientTimeout(total=_FETCH_TIMEOUT)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url) as response:
                if response.status != 200:
                    _logger.warning(f"Feed fetch failed: HTTP {response.status}")
                    return None

                content_length = response.content_length or 0
                if content_length > _MAX_FEED_SIZE:
                    _logger.warning(
                        f"Feed too large: {content_length} bytes (max {_MAX_FEED_SIZE})"
                    )
                    return None

                chunks = []
                total = 0
                async for chunk in response.content.iter_chunked(8192):
                    total += len(chunk)
                    if total > _MAX_FEED_SIZE:
                        _logger.warning("Feed exceeds size limit during download")
                        return None
                    chunks.append(chunk)
                return b"".join(chunks).decode("utf-8", errors="ignore")

    except aiohttp.ClientError as e:
        _logger.warning(f"Feed fetch error: {e}")
        return None
    except Exception as e:
        _logger.warning(f"Feed fetch unexpected error: {e}")
        return None


def _parse_feed_content(content: str, format: FeedFormat) -> list[str]:
    if format == FeedFormat.TXT:
        return _parse_txt(content)
    if format == FeedFormat.JSON:
        return _parse_json(content)
    if format == FeedFormat.CSV:
        return _parse_csv(content)
    return []


def _parse_txt(content: str) -> list[str]:
    hashes = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split()[0].lower()
        if _is_valid_hex(token):
            hashes.append(token)
    return hashes


def _parse_json(content: str) -> list[str]:
    try:
        data = json.loads(content)
        hashes = []

        if isinstance(data, list):
            for item in data:
                if isinstance(item, str):
                    h = item.strip().lower()
                    if _is_valid_hex(h):
                        hashes.append(h)
                elif isinstance(item, dict):
                    for key in ("hash", "hash_value", "ja3", "ja4", "fingerprint"):
                        if key in item:
                            h = str(item[key]).strip().lower()
                            if _is_valid_hex(h):
                                hashes.append(h)
                            break
        return hashes
    except json.JSONDecodeError:
        return []


def _parse_csv(content: str) -> list[str]:
    hashes = []
    reader = csv.reader(io.StringIO(content))
    for i, row in enumerate(reader):
        if not row:
            continue
        if i == 0 and not _is_valid_hex(row[0].strip().lower()):
            continue
        token = row[0].strip().lower()
        if _is_valid_hex(token):
            hashes.append(token)
    return hashes


def _is_valid_hex(s: str) -> bool:
    if len(s) < 8 or len(s) > 128:
        return False
    return all(c in "0123456789abcdef" for c in s)


__all__ = ["refresh_feed"]
