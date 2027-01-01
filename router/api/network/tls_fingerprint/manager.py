#!/usr/bin/env python3

import asyncio
from collections import Counter, deque
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import TypeVar

from pydantic import BaseModel

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .models import (
    BlockedConnection,
    CaptureStatus,
    EntrySource,
    FeedStatus,
    FingerprintAction,
    FingerprintType,
    ObservedFingerprint,
    TLSFingerprintBulkCreate,
    TLSFingerprintEntry,
    TLSFingerprintEntryCreate,
    TLSFingerprintEntryUpdate,
    TLSFingerprintFeed,
    TLSFingerprintFeedCreate,
    TLSFingerprintFeedUpdate,
    TLSFingerprintStatistics,
    ZoneTLSFingerprintPolicy,
    ZoneTLSFingerprintPolicyUpdate,
)

_audit_silent_logger = get_module_logger(__name__)

PREFIX_ENTRY = "tls_fp:entry"
PREFIX_HASH_IDX = "tls_fp:hash_idx"
PREFIX_FEED = "tls_fp:feed"
PREFIX_FEED_ENTRIES = "tls_fp:feed_entries"
PREFIX_ZONE_POLICY = "tls_fp:zone_policy"
PREFIX_OBSERVED = "tls_fp:observed"
KEY_BLOCKLIST = "tls_fp:blocklist"
KEY_ALLOWLIST = "tls_fp:allowlist"
KEY_BLOCKED_LOG = "tls_fp:blocked_log"

OBSERVED_TTL_SECONDS = 86400
BLOCKED_LOG_MAX_SIZE = 1000
_PRIMARY_SCAN_COUNT = 1000
_PRIMARY_BATCH_SIZE = 100
_Record = TypeVar("_Record", bound=BaseModel)


async def _iter_primary_records(
    prefix: str, model: type[_Record], *, expiring: bool = False
) -> AsyncIterator[_Record]:
    cursor = 0
    seen: set[str] = set()
    cursors: set[int] = set()
    while True:
        if cursor in cursors:
            raise RuntimeError("TLS fingerprint scan repeated its cursor")
        cursors.add(cursor)
        cursor, keys = await db.scan_primary(cursor, f"{prefix}:*", _PRIMARY_SCAN_COUNT)
        fresh = list(set(keys) - seen)
        seen.update(fresh)
        for offset in range(0, len(fresh), _PRIMARY_BATCH_SIZE):
            batch = fresh[offset : offset + _PRIMARY_BATCH_SIZE]
            values = await db.mget_primary(batch)
            for _, value in zip(batch, values, strict=True):
                if value is None and expiring:
                    continue
                yield model.model_validate(value)
        if cursor == 0:
            return


class TLSFingerprintManager:

    def __init__(self):
        self._logger = get_module_logger(__name__)
        self._initialized = False

        self._blocklist_cache: set[str] = set()
        self._allowlist_cache: set[str] = set()

        self._observed_buffer: deque[ObservedFingerprint] = deque(maxlen=100)
        self._flush_task: asyncio.Task | None = None

    async def initialize(self) -> None:
        if self._initialized:
            return

        self._logger.info("Initializing TLS Fingerprint Manager...")

        try:
            await self._rebuild_cache()
            self._initialized = True
            self._logger.info(
                f"TLS Fingerprint Manager initialized: "
                f"{len(self._blocklist_cache)} blocked, "
                f"{len(self._allowlist_cache)} allowed"
            )
        except Exception as e:
            self._logger.warning(f"TLS Fingerprint Manager init failed: {e}")
            self._initialized = True

    async def _rebuild_cache(self) -> None:
        self._blocklist_cache.clear()
        self._allowlist_cache.clear()

        try:
            blocklist = await db.smembers(KEY_BLOCKLIST)
            if blocklist:
                self._blocklist_cache = set(blocklist)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        try:
            allowlist = await db.smembers(KEY_ALLOWLIST)
            if allowlist:
                self._allowlist_cache = set(allowlist)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    async def create_entry(
        self, data: TLSFingerprintEntryCreate, created_by: str | None = None
    ) -> TLSFingerprintEntry:
        entry = TLSFingerprintEntry(
            hash_value=data.hash_value.lower(),
            fingerprint_type=data.fingerprint_type,
            action=data.action,
            label=data.label,
            description=data.description,
            source=EntrySource.MANUAL,
            zone_id=data.zone_id,
            expires_at=data.expires_at,
        )

        await self._save_entry(entry)

        self._logger.info(
            f"TLS-FP: Created entry {entry.entry_id[:8]}... "
            f"hash={entry.hash_value[:16]}... action={entry.action.value}"
        )
        return entry

    async def bulk_create_entries(self, data: TLSFingerprintBulkCreate) -> dict:
        created = 0
        skipped = 0

        for hash_value in data.hash_values:
            hash_value = hash_value.strip().lower()
            if not hash_value:
                skipped += 1
                continue

            existing = await db.get(f"{PREFIX_HASH_IDX}:{hash_value}")
            if existing:
                skipped += 1
                continue

            entry = TLSFingerprintEntry(
                hash_value=hash_value,
                fingerprint_type=data.fingerprint_type,
                action=data.action,
                label=data.label,
                source=EntrySource.MANUAL,
                zone_id=data.zone_id,
            )
            await self._save_entry(entry)
            created += 1

        self._logger.info(f"TLS-FP: Bulk created {created} entries, skipped {skipped}")
        return {"created": created, "skipped": skipped}

    async def get_entry(
        self, entry_id: str, *, primary_only: bool = False
    ) -> TLSFingerprintEntry | None:
        key = f"{PREFIX_ENTRY}:{entry_id}"
        if primary_only:
            (data,) = await db.mget_primary([key])
            if data is None:
                if not await db.absence_confirmed_primary(key):
                    raise ValueError("Unconfirmed TLS fingerprint entry")
                return None
            entry = TLSFingerprintEntry.model_validate(data)
            if entry.entry_id != entry_id:
                raise ValueError("Mismatched TLS fingerprint entry")
            return entry
        data = await db.get(key)
        if data:
            return TLSFingerprintEntry(**data)
        return None

    async def summarize_saved_entries(self) -> Counter[FingerprintAction]:
        actions: Counter[FingerprintAction] = Counter()
        async for entry in _iter_primary_records(PREFIX_ENTRY, TLSFingerprintEntry):
            actions[entry.action] += 1
        return actions

    async def list_entries(
        self,
        page: int = 1,
        per_page: int = 50,
        action: FingerprintAction | None = None,
        fingerprint_type: FingerprintType | None = None,
        zone_id: str | None = None,
        search: str | None = None,
    ) -> tuple[list[TLSFingerprintEntry], int]:
        all_entries = []

        try:
            keys = await db.keys(f"{PREFIX_ENTRY}:*")
            values = await db.mget(keys) if keys else []
            for data in values:
                if data:
                    try:
                        all_entries.append(TLSFingerprintEntry(**data))
                    except Exception:
                        continue
        except Exception as e:
            self._logger.warning(f"Error listing entries: {e}")

        filtered = all_entries
        if action:
            filtered = [e for e in filtered if e.action == action]
        if fingerprint_type:
            filtered = [e for e in filtered if e.fingerprint_type == fingerprint_type]
        if zone_id is not None:
            filtered = [e for e in filtered if e.zone_id == zone_id]
        if search:
            search_lower = search.lower()
            filtered = [
                e
                for e in filtered
                if search_lower in e.hash_value
                or search_lower in e.label.lower()
                or (e.description and search_lower in e.description.lower())
            ]

        filtered.sort(key=lambda e: e.created_at, reverse=True)

        total = len(filtered)
        start = (page - 1) * per_page
        end = start + per_page

        return filtered[start:end], total

    async def update_entry(
        self, entry_id: str, data: TLSFingerprintEntryUpdate
    ) -> TLSFingerprintEntry | None:
        entry = await self.get_entry(entry_id)
        if not entry:
            return None

        old_action = entry.action

        update_data = data.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            setattr(entry, field, value)
        entry.updated_at = datetime.now(UTC)

        if old_action != entry.action:
            await self._remove_from_cache_sets(entry.hash_value, old_action)
            await self._add_to_cache_sets(entry.hash_value, entry.action)

        await db.set(f"{PREFIX_ENTRY}:{entry_id}", entry.model_dump(mode="json"))

        self._logger.info(f"TLS-FP: Updated entry {entry_id[:8]}...")
        return entry

    async def delete_entry(self, entry_id: str) -> bool:
        entry = await self.get_entry(entry_id)
        if not entry:
            return False

        await self._remove_from_cache_sets(entry.hash_value, entry.action)

        await db.delete(f"{PREFIX_HASH_IDX}:{entry.hash_value}")

        await db.delete(f"{PREFIX_ENTRY}:{entry_id}")

        self._logger.info(f"TLS-FP: Deleted entry {entry_id[:8]}...")
        return True

    async def create_feed(self, data: TLSFingerprintFeedCreate) -> TLSFingerprintFeed:
        feed = TLSFingerprintFeed(
            name=data.name,
            url=data.url,
            description=data.description,
            format=data.format,
            fingerprint_type=data.fingerprint_type,
            default_action=data.default_action,
            refresh_interval_minutes=data.refresh_interval_minutes,
            enabled=data.enabled,
        )

        await db.set(f"{PREFIX_FEED}:{feed.feed_id}", feed.model_dump(mode="json"))

        self._logger.info(f"TLS-FP: Created feed '{feed.name}' ({feed.feed_id[:8]}...)")
        return feed

    async def get_feed(self, feed_id: str) -> TLSFingerprintFeed | None:
        data = await db.get(f"{PREFIX_FEED}:{feed_id}")
        if data:
            return TLSFingerprintFeed(**data)
        return None

    async def list_feeds(
        self, *, primary_only: bool = False
    ) -> list[TLSFingerprintFeed]:
        if primary_only:
            return [
                feed
                async for feed in _iter_primary_records(PREFIX_FEED, TLSFingerprintFeed)
            ]
        feeds = []
        try:
            keys = await db.keys(f"{PREFIX_FEED}:*")
            values = await db.mget(keys) if keys else []
            for data in values:
                if data:
                    try:
                        feeds.append(TLSFingerprintFeed(**data))
                    except Exception:
                        continue
        except Exception as e:
            self._logger.warning(f"Error listing feeds: {e}")
        return feeds

    async def update_feed(
        self, feed_id: str, data: TLSFingerprintFeedUpdate
    ) -> TLSFingerprintFeed | None:
        feed = await self.get_feed(feed_id)
        if not feed:
            return None

        update_data = data.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            setattr(feed, field, value)
        feed.updated_at = datetime.now(UTC)

        await db.set(f"{PREFIX_FEED}:{feed_id}", feed.model_dump(mode="json"))
        self._logger.info(f"TLS-FP: Updated feed '{feed.name}'")
        return feed

    async def delete_feed(self, feed_id: str) -> bool:
        feed = await self.get_feed(feed_id)
        if not feed:
            return False

        try:
            feed_entry_hashes = await db.smembers(f"{PREFIX_FEED_ENTRIES}:{feed_id}")
            if feed_entry_hashes:
                for hash_val in feed_entry_hashes:
                    entry_id = await db.get(f"{PREFIX_HASH_IDX}:{hash_val}")
                    if entry_id:
                        await self.delete_entry(entry_id)
            await db.delete(f"{PREFIX_FEED_ENTRIES}:{feed_id}")
        except Exception as e:
            self._logger.warning(f"Error cleaning feed entries: {e}")

        await db.delete(f"{PREFIX_FEED}:{feed_id}")
        self._logger.info(f"TLS-FP: Deleted feed '{feed.name}'")
        return True

    async def get_zone_policy(
        self, zone_id: str, *, primary_only: bool = False
    ) -> ZoneTLSFingerprintPolicy:
        key = f"{PREFIX_ZONE_POLICY}:{zone_id}"
        if primary_only:
            (data,) = await db.mget_primary([key])
            if data is None:
                return ZoneTLSFingerprintPolicy(zone_id=zone_id)
            policy = ZoneTLSFingerprintPolicy.model_validate(data)
            if policy.zone_id != zone_id:
                raise ValueError("Mismatched TLS fingerprint zone policy")
            return policy
        data = await db.get(key)
        if data:
            return ZoneTLSFingerprintPolicy(**data)
        return ZoneTLSFingerprintPolicy(zone_id=zone_id)

    async def update_zone_policy(
        self, zone_id: str, data: ZoneTLSFingerprintPolicyUpdate
    ) -> ZoneTLSFingerprintPolicy:
        policy = await self.get_zone_policy(zone_id)

        update_data = data.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            setattr(policy, field, value)
        policy.updated_at = datetime.now(UTC)

        await db.set(f"{PREFIX_ZONE_POLICY}:{zone_id}", policy.model_dump(mode="json"))
        self._logger.info(
            f"TLS-FP: Updated zone policy for {zone_id}: "
            f"enabled={policy.enabled}, mode={policy.enforcement_mode.value}"
        )
        try:
            from .capture import tls_capture_backend

            tls_capture_backend.invalidate_zone_policy(zone_id)
        except Exception as exc:  # noqa: BLE001
            self._logger.debug(f"TLS-FP: zone policy cache not cleared: {exc}")
        return policy

    def check_fingerprint(self, hash_value: str) -> FingerprintAction:
        hash_lower = hash_value.lower()

        if hash_lower in self._allowlist_cache:
            return FingerprintAction.ALLOW

        if hash_lower in self._blocklist_cache:
            return FingerprintAction.BLOCK

        return FingerprintAction.LOG

    async def record_observed(self, observed: ObservedFingerprint) -> None:
        self._observed_buffer.append(observed)

    async def flush_observed_buffer(self) -> int:
        if not self._observed_buffer:
            return 0

        count = 0
        while self._observed_buffer:
            observed = self._observed_buffer.popleft()
            key = f"{PREFIX_OBSERVED}:{observed.hash_value}"

            existing = await db.get(key)
            if existing:
                existing_fp = ObservedFingerprint(**existing)
                existing_fp.last_seen = datetime.now(UTC)
                existing_fp.hit_count += 1
                await db.set(
                    key,
                    existing_fp.model_dump(mode="json"),
                    expire=OBSERVED_TTL_SECONDS,
                )
            else:
                await db.set(
                    key, observed.model_dump(mode="json"), expire=OBSERVED_TTL_SECONDS
                )
            count += 1

        return count

    async def list_observed(self, limit: int = 100) -> list[ObservedFingerprint]:
        observed = []
        try:
            keys = await db.keys(f"{PREFIX_OBSERVED}:*")
            sliced = keys[:limit] if keys else []
            values = await db.mget(sliced) if sliced else []
            for data in values:
                if data:
                    try:
                        observed.append(ObservedFingerprint(**data))
                    except Exception:
                        continue
        except Exception as e:
            self._logger.warning(f"Error listing observed: {e}")

        observed.sort(key=lambda o: o.last_seen, reverse=True)
        return observed

    async def summarize_observed(self) -> Counter[FingerprintType]:
        observed: Counter[FingerprintType] = Counter()
        async for row in _iter_primary_records(
            PREFIX_OBSERVED, ObservedFingerprint, expiring=True
        ):
            observed[row.fingerprint_type] += 1
        return observed

    async def log_blocked_connection(self, blocked: BlockedConnection) -> None:
        try:
            log_list = await db.get(KEY_BLOCKED_LOG) or []
            log_list.insert(0, blocked.model_dump(mode="json"))
            if len(log_list) > BLOCKED_LOG_MAX_SIZE:
                log_list = log_list[:BLOCKED_LOG_MAX_SIZE]
            await db.set(KEY_BLOCKED_LOG, log_list)
        except Exception as e:
            self._logger.warning(f"Error logging blocked connection: {e}")

    async def summarize_block_log(
        self, hours: int = 24, *, primary_only: bool = False
    ) -> tuple[int, datetime | None, bool]:
        if primary_only:
            (rows,) = await db.mget_primary([KEY_BLOCKED_LOG])
        else:
            rows = await db.get(KEY_BLOCKED_LOG)
        if rows is None:
            rows = []
        if not isinstance(rows, list):
            raise ValueError("Invalid TLS fingerprint block log")
        now = datetime.now(UTC)
        cutoff = now - timedelta(hours=hours)
        count = 0
        latest = None
        for item in rows[:BLOCKED_LOG_MAX_SIZE]:
            raw = item.get("timestamp") if isinstance(item, dict) else None
            try:
                ts = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            except ValueError:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            if cutoff <= ts <= now:
                count += 1
                if latest is None or ts > latest:
                    latest = ts
        return count, latest, len(rows) >= BLOCKED_LOG_MAX_SIZE

    async def count_blocked_connections(self, hours: int = 24) -> int | None:
        try:
            count, _, _ = await self.summarize_block_log(hours)
        except Exception as e:
            self._logger.debug(f"Error reading blocked log: {e}")
            return None
        return count

    async def get_blocked_log(self, limit: int = 100) -> list[BlockedConnection]:
        blocked = []
        try:
            log_list = await db.get(KEY_BLOCKED_LOG) or []
            for item in log_list[:limit]:
                try:
                    blocked.append(BlockedConnection(**item))
                except Exception:
                    continue
        except Exception as e:
            self._logger.warning(f"Error reading blocked log: {e}")
        return blocked

    async def get_statistics(
        self, *, primary_only: bool = False
    ) -> TLSFingerprintStatistics:
        if primary_only:
            return await self._primary_statistics()
        total = await db.count_keys(f"{PREFIX_ENTRY}:*")
        feeds = await self.list_feeds()

        block_count = len(self._blocklist_cache)
        allow_count = len(self._allowlist_cache)

        zones_enabled = 0
        try:
            zone_keys = await db.keys(f"{PREFIX_ZONE_POLICY}:*")
            zone_vals = await db.mget(zone_keys) if zone_keys else []
            zones_enabled = sum(1 for data in zone_vals if data and data.get("enabled"))
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        observed_count = 0
        try:
            observed_count = await db.count_keys(f"{PREFIX_OBSERVED}:*")
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        blocked_count = 0
        try:
            blocked_count = await self.count_blocked_connections(24) or 0
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        capture_status = CaptureStatus.STOPPED
        try:
            from .capture import tls_capture_backend

            if tls_capture_backend.is_running:
                capture_status = CaptureStatus.RUNNING
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        return TLSFingerprintStatistics(
            total_entries=total,
            block_entries=block_count,
            allow_entries=allow_count,
            log_entries=max(0, total - block_count - allow_count),
            total_feeds=len(feeds),
            active_feeds=sum(
                1 for f in feeds if f.status == FeedStatus.ACTIVE and f.enabled
            ),
            zones_enabled=zones_enabled,
            observed_fingerprints_24h=observed_count,
            blocked_connections_24h=blocked_count,
            capture_status=capture_status,
        )

    async def _primary_statistics(self) -> TLSFingerprintStatistics:
        from .capture import tls_capture_backend

        async with asyncio.TaskGroup() as task_group:
            entry_task = task_group.create_task(self.summarize_saved_entries())
            feed_task = task_group.create_task(self.list_feeds(primary_only=True))
            zone_task = task_group.create_task(self._count_primary_enabled_zones())
            observation_task = task_group.create_task(self.summarize_observed())
            match_task = task_group.create_task(
                self.summarize_block_log(primary_only=True)
            )
        entries, feeds = entry_task.result(), feed_task.result()
        return TLSFingerprintStatistics(
            total_entries=sum(entries.values()),
            block_entries=entries[FingerprintAction.BLOCK],
            allow_entries=entries[FingerprintAction.ALLOW],
            log_entries=entries[FingerprintAction.LOG],
            total_feeds=len(feeds),
            active_feeds=sum(
                feed.enabled and feed.status == FeedStatus.ACTIVE for feed in feeds
            ),
            zones_enabled=zone_task.result(),
            observed_fingerprints_24h=sum(observation_task.result().values()),
            blocked_connections_24h=match_task.result()[0],
            capture_status=(
                CaptureStatus.RUNNING
                if tls_capture_backend.is_running
                else CaptureStatus.STOPPED
            ),
        )

    @staticmethod
    async def _count_primary_enabled_zones() -> int:
        count = 0
        async for policy in _iter_primary_records(
            PREFIX_ZONE_POLICY, ZoneTLSFingerprintPolicy
        ):
            count += int(policy.enabled)
        return count

    async def _save_entry(self, entry: TLSFingerprintEntry) -> None:
        await db.set(f"{PREFIX_ENTRY}:{entry.entry_id}", entry.model_dump(mode="json"))

        await db.set(f"{PREFIX_HASH_IDX}:{entry.hash_value}", entry.entry_id)

        await self._add_to_cache_sets(entry.hash_value, entry.action)

        if entry.feed_id:
            try:
                await db.sadd(
                    f"{PREFIX_FEED_ENTRIES}:{entry.feed_id}", entry.hash_value
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

    async def _add_to_cache_sets(
        self, hash_value: str, action: FingerprintAction
    ) -> None:
        if action == FingerprintAction.BLOCK:
            try:
                await db.sadd(KEY_BLOCKLIST, hash_value)
                self._blocklist_cache.add(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis sadd blocklist failed: {e}")
                return
            try:
                await db.srem(KEY_ALLOWLIST, hash_value)
                self._allowlist_cache.discard(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis srem allowlist failed: {e}")

        elif action == FingerprintAction.ALLOW:
            try:
                await db.sadd(KEY_ALLOWLIST, hash_value)
                self._allowlist_cache.add(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis sadd allowlist failed: {e}")
                return
            try:
                await db.srem(KEY_BLOCKLIST, hash_value)
                self._blocklist_cache.discard(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis srem blocklist failed: {e}")

        else:
            try:
                await db.srem(KEY_BLOCKLIST, hash_value)
                self._blocklist_cache.discard(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis srem blocklist failed: {e}")
            try:
                await db.srem(KEY_ALLOWLIST, hash_value)
                self._allowlist_cache.discard(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis srem allowlist failed: {e}")

    async def _remove_from_cache_sets(
        self, hash_value: str, action: FingerprintAction
    ) -> None:
        if action == FingerprintAction.BLOCK:
            try:
                await db.srem(KEY_BLOCKLIST, hash_value)
                self._blocklist_cache.discard(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis srem blocklist failed: {e}")
        elif action == FingerprintAction.ALLOW:
            try:
                await db.srem(KEY_ALLOWLIST, hash_value)
                self._allowlist_cache.discard(hash_value)
            except Exception as e:
                self._logger.warning(f"Redis srem allowlist failed: {e}")


tls_fingerprint_manager = TLSFingerprintManager()
