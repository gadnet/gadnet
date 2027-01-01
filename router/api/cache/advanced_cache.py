#!/usr/bin/env python3

import asyncio
import functools
import gzip
import hashlib
import json
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

from ..core.config import get_config
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_ENCRYPTION_COUNT_FLOOR = 1 << 28

_TAG_INDEX_ADD_LUA = """-- cache-tag-index-add
local existed = redis.call('EXISTS', KEYS[1])
redis.call('SADD', KEYS[1], ARGV[1])
local requested = tonumber(ARGV[2])
if requested <= 0 then
    redis.call('PERSIST', KEYS[1])
else
    local remaining = redis.call('TTL', KEYS[1])
    if existed == 0 or (remaining >= 0 and remaining < requested) then
        redis.call('EXPIRE', KEYS[1], requested)
    end
end
return 1
"""

_GZIP_OFFLOAD_MIN_BYTES: int | None = None


def _gzip_offload_min_bytes() -> int:
    global _GZIP_OFFLOAD_MIN_BYTES
    if _GZIP_OFFLOAD_MIN_BYTES is None:
        from ..core.config import _get_system_value

        _GZIP_OFFLOAD_MIN_BYTES = int(
            _get_system_value("CACHE_GZIP_OFFLOAD_MIN_BYTES", 32768, int)
        )
    return _GZIP_OFFLOAD_MIN_BYTES


import re as _re

_TAG_PII_PATTERNS = _re.compile(
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
    r"|\b[A-Fa-f0-9]{32,}\b"
)


def _validate_tag_name(tag: str) -> None:
    if not isinstance(tag, str):
        raise ValueError(f"cache tag must be str, got {type(tag).__name__}")
    if _TAG_PII_PATTERNS.search(tag):
        raise ValueError(
            "cache tag matches PII pattern (IPv4 / email / long hex) — "
            "tag names are stored plaintext in cache_tags:<tag> set keys "
            "per REDIS-CRYPTO-01; use a label not derived from user data"
        )


@dataclass(frozen=True)
class CacheRead:

    value: Any = None
    hit: bool = False
    stale: bool = False
    age_sec: float = 0.0
    generated_at: datetime | None = None
    expires_at: datetime | None = None
    stale_grace_sec: int = 0

    @property
    def fresh(self) -> bool:
        return self.hit and not self.stale


def _stale_grace_enabled() -> bool:
    from ..core.config import _get_system_value

    return str(
        _get_system_value("CACHE_STALE_GRACE_ENABLED", "true")
    ).strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _stale_grace_max_seconds() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("CACHE_STALE_GRACE_MAX_SEC", 900, int))


def _memory_promote_ttl_seconds() -> int:
    from ..core.config import _get_system_value

    return int(_get_system_value("CACHE_MEMORY_PROMOTE_TTL_SEC", 300, int))


class CacheLevel(Enum):

    MEMORY = "memory"
    REDIS = "redis"
    PERSISTENT = "persistent"


class CacheStrategy(Enum):

    LRU = "lru"
    TTL = "ttl"
    WRITE_THROUGH = "write_through"
    WRITE_BACK = "write_back"
    REFRESH_AHEAD = "refresh_ahead"
    WRITE_TO_LEVEL = "write_to_level"


class KeyExhaustionError(RuntimeError):
    pass


@dataclass
class CacheEntry:

    key: str
    data: Any
    created_at: datetime
    expires_at: datetime | None
    access_count: int = 0
    last_accessed: datetime | None = None
    size_bytes: int = 0
    cache_level: CacheLevel = CacheLevel.REDIS
    tags: list[str] | None = None
    compressed: bool = False
    encrypt: bool = False
    encryption_count: int = 0
    stale_grace_sec: int = 0

    def __post_init__(self):
        if self.tags is None:
            self.tags = []
        if self.last_accessed is None:
            self.last_accessed = self.created_at

    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return datetime.now(UTC) > self.expires_at

    def access(self):
        self.access_count += 1
        self.last_accessed = datetime.now(UTC)


async def _update_redis_tag_index(
    key: str, removed_tags: set[str], new_tags: set[str], ttl: int | None
) -> bool:
    if removed_tags:
        pipe = db.pipeline()
        for tag in removed_tags:
            pipe.srem(f"cache_tags:{tag}", key)
        await pipe.execute()
    for tag in new_tags:
        indexed = await db.execute_lua(
            _TAG_INDEX_ADD_LUA,
            [f"cache_tags:{tag}"],
            [key, str(ttl or 0)],
        )
        if indexed is None:
            return False
    return True


class AdvancedCache:

    def __init__(
        self,
        default_ttl: int = 3600,
        max_memory_size: int = 100 * 1024 * 1024,
        compression_threshold: int = 1024,
    ):

        self.default_ttl = default_ttl
        self.max_memory_size = max_memory_size
        self.compression_threshold = compression_threshold

        self.memory_cache: dict[str, CacheEntry] = {}
        self.access_order: OrderedDict[str, None] = OrderedDict()
        self.current_memory_size = 0
        self._ENTRY_OVERHEAD_BYTES = 256

        self.stats = {
            "hits": 0,
            "misses": 0,
            "evictions": 0,
            "compressions": 0,
            "memory_usage": 0,
        }

        self.encryption_count: int = 0
        self._encryption_exhausted: bool = False

        self._cleanup_task = None
        self._writeback_tasks: set[asyncio.Task] = set()

        self._meta_bump_pending: dict[str, int] = {}
        self._META_BUMP_FLUSH_AT = 5
        self._META_BUMP_PENDING_CAP = 512

        self._inflight_computes: dict[str, asyncio.Future] = {}
        self._inflight_compute_tags: dict[str, frozenset[str]] = {}
        self._COMPUTE_FAILED: object = object()
        self._refresh_poisoned: set[str] = set()

    async def start(self):
        if self._cleanup_task is not None and not self._cleanup_task.done():
            return
        get_module_logger(__name__).info("Starting advanced cache system...")

        self._cleanup_task = asyncio.create_task(self._cleanup_loop())

        get_module_logger(__name__).info("Advanced cache system started")

    async def stop(self):
        get_module_logger(__name__).info("Stopping advanced cache system...")

        if self._cleanup_task:
            cleanup = self._cleanup_task
            cleanup.cancel()
            await asyncio.gather(cleanup, return_exceptions=True)
            if self._cleanup_task is cleanup:
                self._cleanup_task = None

        if self._writeback_tasks:
            for task in list(self._writeback_tasks):
                task.cancel()
            await asyncio.gather(*self._writeback_tasks, return_exceptions=True)
            self._writeback_tasks.clear()

        get_module_logger(__name__).info("Advanced cache system stopped")

    async def get(
        self, key: str, cache_level: CacheLevel = CacheLevel.REDIS
    ) -> Any | None:
        return (await self.get_with_meta(key, cache_level=cache_level)).value

    async def get_with_meta(
        self,
        key: str,
        *,
        cache_level: CacheLevel = CacheLevel.REDIS,
        allow_stale: bool = False,
    ) -> CacheRead:
        try:
            if cache_level == CacheLevel.MEMORY or key in self.memory_cache:
                memory_result = await self._get_from_memory(key)
                if memory_result is not None:
                    self.stats["hits"] += 1
                    return CacheRead(value=memory_result, hit=True)

            if cache_level in [CacheLevel.REDIS, CacheLevel.PERSISTENT]:
                stats_out: dict[str, Any] = {}
                redis_result = await self._get_from_redis(
                    key, stats_out=stats_out, allow_stale=allow_stale
                )
                if redis_result is not None:
                    self.stats["hits"] += 1
                    is_stale = bool(stats_out.get("stale"))
                    if is_stale:
                        self.stats["stale_hits"] = self.stats.get("stale_hits", 0) + 1

                    if cache_level == CacheLevel.REDIS:
                        await self._promote_to_memory(
                            key,
                            redis_result,
                            access_count=stats_out.get("access_count"),
                            fresh_ttl_remaining=stats_out.get("fresh_ttl_remaining"),
                            tags=stats_out.get("tags"),
                            stale=is_stale,
                        )

                    return self._build_cache_read(redis_result, stats_out)

            self.stats["misses"] += 1
            return CacheRead()

        except Exception as e:
            get_module_logger(__name__).error(f"Cache get error for key {key}: {e}")
            self.stats["misses"] += 1
            return CacheRead()

    @staticmethod
    def _build_cache_read(value: Any, stats_out: dict[str, Any]) -> CacheRead:
        created_at = None
        age_sec = 0.0
        raw_created = stats_out.get("created_at")
        if raw_created:
            try:
                created_at = datetime.fromisoformat(raw_created)
                age_sec = max(0.0, (datetime.now(UTC) - created_at).total_seconds())
            except (TypeError, ValueError):
                created_at = None
        expires_at = None
        raw_expires = stats_out.get("expires_at")
        if raw_expires:
            try:
                expires_at = datetime.fromisoformat(raw_expires)
            except (TypeError, ValueError):
                expires_at = None
        return CacheRead(
            value=value,
            hit=True,
            stale=bool(stats_out.get("stale")),
            age_sec=age_sec,
            generated_at=created_at,
            expires_at=expires_at,
            stale_grace_sec=int(stats_out.get("stale_grace_sec", 0) or 0),
        )

    async def getdel(
        self, key: str, cache_level: CacheLevel = CacheLevel.REDIS
    ) -> Any | None:
        try:
            if cache_level == CacheLevel.MEMORY:
                if key not in self.memory_cache:
                    self.stats["misses"] += 1
                    return None
                entry = self.memory_cache[key]
                await self._evict_from_memory(key)
                if entry.is_expired():
                    self.stats["misses"] += 1
                    return None
                data = await self._decompress_if_needed(entry.data, entry.compressed)
                value = await self._deserialize_data(data)
                self.stats["hits"] += 1
                return value

            redis_result: Any | None = None
            atomic_getdel_used = False

            backend = getattr(db, "redis_backend", None)
            client = getattr(backend, "client", None) if backend else None
            getdel_fn = getattr(client, "getdel", None) if client else None

            if getdel_fn is not None:
                try:
                    cached_data = await getdel_fn(f"cache:{key}")
                    if cached_data is not None:
                        meta_raw = await db.get(f"cache_meta:{key}")
                        if meta_raw is not None:
                            was_encrypted = isinstance(meta_raw, (bytes, str))
                            meta_data = await self._decode_meta(meta_raw)
                            if meta_data is not None:
                                redis_result = await self._decode_payload(
                                    cached_data, meta_data, was_encrypted, key
                                )
                        atomic_getdel_used = True
                except Exception as exc:
                    get_module_logger(__name__).debug(
                        f"GETDEL fast path failed for {key}, falling back: {exc}"
                    )
                    atomic_getdel_used = False

            if not atomic_getdel_used:
                redis_result = await self._get_from_redis(key)

            await self.delete(key)

            if key in self.memory_cache:
                await self._evict_from_memory(key)

            if redis_result is not None:
                self.stats["hits"] += 1
            else:
                self.stats["misses"] += 1
            return redis_result

        except Exception as e:
            get_module_logger(__name__).error(f"Cache getdel error for key {key}: {e}")
            self.stats["misses"] += 1
            return None

    def _effective_stale_grace(self, ttl: int | None, requested: int) -> int:
        if not requested or requested <= 0:
            return 0
        if not ttl or ttl <= 0:
            return 0
        if not _stale_grace_enabled():
            return 0

        from ..core.database import EPHEMERAL_TTL_THRESHOLD_SECONDS

        headroom = EPHEMERAL_TTL_THRESHOLD_SECONDS - ttl
        if headroom <= 0:
            return 0
        return max(0, min(requested, _stale_grace_max_seconds(), headroom))

    async def set(
        self,
        key: str,
        value: Any,
        ttl: int | None = None,
        cache_level: CacheLevel = CacheLevel.REDIS,
        tags: list[str] | None = None,
        strategy: CacheStrategy = CacheStrategy.WRITE_THROUGH,
        encrypt: bool = False,
        *,
        stale_grace_sec: int = 0,
    ) -> bool:
        try:
            cache_tags = list(tags or ())
            for tag in cache_tags:
                _validate_tag_name(tag)

            if ttl is None:
                ttl = self.default_ttl

            expires_at = datetime.now(UTC) + timedelta(seconds=ttl) if ttl > 0 else None

            memory_only = (
                cache_level == CacheLevel.MEMORY
                and strategy == CacheStrategy.WRITE_TO_LEVEL
            )
            serialized_data = await self._serialize_data(value)
            if encrypt or memory_only:
                payload_data = serialized_data
                is_compressed = False
            else:
                payload_data, is_compressed = await self._compress_if_needed(
                    serialized_data
                )

            entry = CacheEntry(
                key=key,
                data=payload_data,
                created_at=datetime.now(UTC),
                expires_at=expires_at,
                size_bytes=len(payload_data) + self._ENTRY_OVERHEAD_BYTES,
                cache_level=cache_level,
                tags=cache_tags,
                compressed=is_compressed,
                encrypt=encrypt,
                stale_grace_sec=self._effective_stale_grace(ttl, stale_grace_sec),
            )

            if strategy == CacheStrategy.WRITE_THROUGH:
                success = await self._write_through(entry)
            elif strategy == CacheStrategy.WRITE_BACK:
                success = await self._write_back(entry)
            else:
                success = await self._write_to_level(entry, cache_level)

            return success

        except Exception as e:
            get_module_logger(__name__).error(f"Cache set error for key {key}: {e}")
            return False

    async def _read_meta_tags(self, key: str) -> list[str]:
        try:
            meta_raw = await db.get(f"cache_meta:{key}")
        except Exception:
            return []
        if not meta_raw:
            return []
        meta_data = await self._decode_meta(meta_raw)
        if not isinstance(meta_data, dict):
            return []
        tags = meta_data.get("tags", [])
        if not isinstance(tags, list):
            return []
        return [t for t in tags if isinstance(t, str)]

    async def _decode_meta(self, meta_raw: Any) -> dict[str, Any] | None:
        if isinstance(meta_raw, dict):
            return meta_raw
        if isinstance(meta_raw, (bytes, str)):
            from ..infrastructure.security.crypto_utils import CryptoUtils

            ciphertext = (
                meta_raw.decode("utf-8") if isinstance(meta_raw, bytes) else meta_raw
            )
            try:
                decrypted = await asyncio.to_thread(
                    CryptoUtils.decrypt_data,
                    ciphertext,
                    get_config().security.ENCRYPTION_KEY,
                )
                return json.loads(decrypted)
            except Exception:
                return None
        return None

    async def get_or_compute(
        self,
        key: str,
        compute_fn: Callable[[], Any],
        ttl: int | None = None,
        tags: list[str] | None = None,
        encrypt: bool = False,
        cache_level: CacheLevel = CacheLevel.REDIS,
        *,
        stale_grace_sec: int = 0,
    ) -> Any:
        grace = self._effective_stale_grace(ttl, stale_grace_sec)
        read = await self.get_with_meta(
            key, cache_level=cache_level, allow_stale=grace > 0
        )
        if read.fresh:
            return read.value

        if read.stale:
            if key not in self._inflight_computes:
                fut = self._claim_compute(key, tags)
                task = asyncio.create_task(
                    self._background_refresh(
                        key,
                        compute_fn,
                        fut,
                        ttl=ttl,
                        tags=tags,
                        encrypt=encrypt,
                        cache_level=cache_level,
                        stale_grace_sec=stale_grace_sec,
                    )
                )
                self._writeback_tasks.add(task)
                task.add_done_callback(
                    lambda done: self._finish_background_refresh(key, fut, done)
                )
                self.stats["stale_refreshes"] = self.stats.get("stale_refreshes", 0) + 1
            return read.value

        existing = self._inflight_computes.get(key)
        while existing is not None:
            shared = await asyncio.shield(existing)
            if shared is not self._COMPUTE_FAILED:
                return shared
            existing = self._inflight_computes.get(key)

        fut = self._claim_compute(key, tags)
        return await self._compute_and_store(
            key,
            compute_fn,
            fut,
            ttl=ttl,
            tags=tags,
            encrypt=encrypt,
            cache_level=cache_level,
            stale_grace_sec=stale_grace_sec,
        )

    def _claim_compute(self, key: str, tags: list[str] | None) -> asyncio.Future:
        fut = asyncio.get_running_loop().create_future()
        self._inflight_computes[key] = fut
        self._inflight_compute_tags[key] = frozenset(tags or ())
        return fut

    def _release_compute(self, key: str, fut: asyncio.Future) -> None:
        if not fut.done():
            fut.set_result(self._COMPUTE_FAILED)
        if self._inflight_computes.get(key) is fut:
            del self._inflight_computes[key]
            self._inflight_compute_tags.pop(key, None)
            self._refresh_poisoned.discard(key)

    def _finish_background_refresh(
        self, key: str, fut: asyncio.Future, task: asyncio.Task
    ) -> None:
        self._writeback_tasks.discard(task)
        self._release_compute(key, fut)

    async def _background_refresh(
        self,
        key: str,
        compute_fn: Callable[[], Any],
        fut: asyncio.Future,
        **kwargs: Any,
    ) -> None:
        try:
            await self._compute_and_store(key, compute_fn, fut, **kwargs)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"background stale refresh failed for {key}: "
                f"{type(exc).__name__}: {exc}"
            )

    async def _compute_and_store(
        self,
        key: str,
        compute_fn: Callable[[], Any],
        fut: asyncio.Future,
        *,
        ttl: int | None,
        tags: list[str] | None,
        encrypt: bool,
        cache_level: CacheLevel,
        stale_grace_sec: int = 0,
    ) -> Any:
        try:
            try:
                result = compute_fn()
                if asyncio.iscoroutine(result):
                    result = await result
            except Exception:
                if not fut.done():
                    fut.set_result(self._COMPUTE_FAILED)
                raise

            if result is None:
                if not fut.done():
                    fut.set_result(
                        self._COMPUTE_FAILED if key in self._refresh_poisoned else None
                    )
                return None

            if key in self._refresh_poisoned:
                get_module_logger(__name__).debug(
                    f"discarding cache write for {key}: invalidated mid-compute"
                )
            else:
                try:
                    await self.set(
                        key,
                        result,
                        ttl=ttl,
                        cache_level=cache_level,
                        tags=tags,
                        strategy=(
                            CacheStrategy.WRITE_TO_LEVEL
                            if cache_level == CacheLevel.MEMORY
                            else CacheStrategy.WRITE_THROUGH
                        ),
                        encrypt=encrypt,
                        stale_grace_sec=stale_grace_sec,
                    )
                except Exception as exc:  # noqa: BLE001
                    get_module_logger(__name__).debug(
                        f"get_or_compute set failed for {key}: {exc}"
                    )
                finally:
                    if key in self._refresh_poisoned:
                        await self.delete(key)
            if not fut.done():
                fut.set_result(
                    self._COMPUTE_FAILED if key in self._refresh_poisoned else result
                )
            return result
        finally:
            self._release_compute(key, fut)

    async def delete(self, key: str) -> bool:
        try:
            if key in self._inflight_computes:
                self._refresh_poisoned.add(key)

            if key in self.memory_cache:
                entry = self.memory_cache.pop(key)
                self.current_memory_size -= entry.size_bytes
                self.access_order.pop(key, None)

            self._meta_bump_pending.pop(key, None)

            old_tags = await self._read_meta_tags(key)

            pipe = db.pipeline()
            for tag in old_tags:
                pipe.srem(f"cache_tags:{tag}", key)
            pipe.delete(f"cache:{key}")
            pipe.delete(f"cache_meta:{key}")
            await pipe.execute()

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Cache delete error for key {key}: {e}")
            return False

    async def invalidate_by_tags(self, tags: list[str]) -> int:
        if not tags:
            return 0

        for key, compute_tags in self._inflight_compute_tags.items():
            if compute_tags.intersection(tags):
                self._refresh_poisoned.add(key)

        members: set[str] = set()
        try:
            for tag in tags:
                tag_members = await db.smembers(f"cache_tags:{tag}")
                for m in tag_members:
                    if isinstance(m, str):
                        members.add(m)

            for member in members:
                if member in self._inflight_computes:
                    self._refresh_poisoned.add(member)

            pipe = db.pipeline()
            for cache_key in members:
                pipe.delete(f"cache:{cache_key}")
                pipe.delete(f"cache_meta:{cache_key}")
            for tag in tags:
                pipe.delete(f"cache_tags:{tag}")
            await pipe.execute()

        except Exception as e:
            get_module_logger(__name__).error(
                f"Cache invalidation error for tags {tags}: {e}"
            )
            members.clear()
        finally:
            for mkey in list(self.memory_cache.keys()):
                mentry = self.memory_cache.get(mkey)
                if mentry is not None and any(t in mentry.tags for t in tags):
                    await self._evict_from_memory(mkey)
                    members.add(mkey)

        invalidated_count = len(members)
        get_module_logger(__name__).info(
            f"Invalidated {invalidated_count} cache entries with tags: {tags}"
        )
        return invalidated_count

    async def get_stats(self) -> dict[str, Any]:
        self.stats["memory_usage"] = self.current_memory_size
        self.stats["memory_entries"] = len(self.memory_cache)

        try:
            self.stats["redis_entries"] = await db.count_keys("cache:*")
        except Exception:
            self.stats["redis_entries"] = 0

        self.stats["hit_ratio"] = (
            self.stats["hits"] / (self.stats["hits"] + self.stats["misses"])
            if (self.stats["hits"] + self.stats["misses"]) > 0
            else 0
        )

        return self.stats.copy()

    async def _get_from_memory(self, key: str) -> Any | None:
        if key not in self.memory_cache:
            return None

        entry = self.memory_cache[key]

        if entry.is_expired():
            await self._evict_from_memory(key)
            return None

        entry.access()

        self.access_order[key] = None
        self.access_order.move_to_end(key)

        data = await self._decompress_if_needed(entry.data, entry.compressed)
        return await self._deserialize_data(data)

    async def _decode_payload(
        self,
        cached_data: Any,
        meta_data: dict[str, Any],
        was_encrypted: bool,
        key: str,
    ) -> Any | None:
        if was_encrypted:
            from ..infrastructure.security.crypto_utils import CryptoUtils

            try:
                cached_data = await asyncio.to_thread(
                    CryptoUtils.decrypt_data,
                    cached_data,
                    get_config().security.ENCRYPTION_KEY,
                )
            except Exception as exc:
                get_module_logger(__name__).error(
                    f"Failed to decrypt cache payload for {key}: {exc}"
                )
                return None

        is_compressed = meta_data.get("compressed", False)
        decompressed = await self._decompress_if_needed(cached_data, is_compressed)
        return await self._deserialize_data(decompressed)

    async def _get_from_redis(
        self,
        key: str,
        *,
        stats_out: dict[str, Any] | None = None,
        allow_stale: bool = False,
    ) -> Any | None:
        cache_key = f"cache:{key}"
        meta_key = f"cache_meta:{key}"

        cached_data, meta_data_raw = await db.mget([cache_key, meta_key])

        if not meta_data_raw:
            return None

        was_encrypted = isinstance(meta_data_raw, (bytes, str))
        meta_data = await self._decode_meta(meta_data_raw)
        if meta_data is None:
            get_module_logger(__name__).error(
                f"Failed to decode cache metadata for {key}"
            )
            await self.delete(key)
            return None

        if cached_data is None:
            return None

        ttl_remaining: int | None = None
        fresh_remaining: int | None = None
        is_stale = False
        expires_at_raw = meta_data.get("expires_at")
        grace = int(meta_data.get("stale_grace_sec", 0) or 0)
        now = datetime.now(UTC)
        if expires_at_raw:
            expires_at = datetime.fromisoformat(expires_at_raw)
            hard_deadline = expires_at + timedelta(seconds=grace)
            if now > hard_deadline:
                await self.delete(key)
                return None
            is_stale = now > expires_at
            if is_stale and not allow_stale:
                return None
            ttl_remaining = max(1, int((hard_deadline - now).total_seconds()))
            fresh_remaining = int((expires_at - now).total_seconds())

        pending = self._meta_bump_pending.get(key, 0)
        true_count = meta_data.get("access_count", 0) + pending + 1
        meta_data["access_count"] = true_count
        meta_data["last_accessed"] = now.isoformat()
        if stats_out is not None:
            stats_out["access_count"] = true_count
            stats_out["fresh_ttl_remaining"] = fresh_remaining
            stats_out["tags"] = meta_data.get("tags") or []
            stats_out["stale"] = is_stale
            stats_out["created_at"] = meta_data.get("created_at")
            stats_out["expires_at"] = expires_at_raw
            stats_out["stale_grace_sec"] = grace

        decoded = await self._decode_payload(cached_data, meta_data, was_encrypted, key)
        if decoded is None:
            return None

        if not was_encrypted:
            await db.set(meta_key, meta_data, expire=ttl_remaining)
            self._meta_bump_pending.pop(key, None)
        else:
            self._meta_bump_pending[key] = pending + 1
            if len(self._meta_bump_pending) > self._META_BUMP_PENDING_CAP:
                oldest = next(iter(self._meta_bump_pending))
                self._meta_bump_pending.pop(oldest, None)

        return decoded

    async def _promote_to_memory(
        self,
        key: str,
        value: Any,
        *,
        access_count: int | None = None,
        fresh_ttl_remaining: int | None = None,
        tags: list[str] | None = None,
        stale: bool = False,
    ):
        if stale:
            return
        try:
            meta_tags: list[str] | None = tags
            if access_count is None:
                meta_key = f"cache_meta:{key}"
                meta_data_raw = await db.get(meta_key)
                meta_data = (
                    await self._decode_meta(meta_data_raw) if meta_data_raw else None
                )
                if meta_data is None:
                    return
                access_count = meta_data.get("access_count", 0)
                if meta_tags is None:
                    meta_tags = meta_data.get("tags") or []

            threshold = 0 if key.startswith(("admin:", "cache:admin:")) else 5
            if access_count > threshold:
                promote_ttl = _memory_promote_ttl_seconds()
                if fresh_ttl_remaining is not None and fresh_ttl_remaining > 0:
                    promote_ttl = min(promote_ttl, fresh_ttl_remaining)

                await self.set(
                    key,
                    value,
                    ttl=promote_ttl,
                    cache_level=CacheLevel.MEMORY,
                    strategy=CacheStrategy.WRITE_TO_LEVEL,
                    tags=list(meta_tags) if meta_tags else None,
                )

        except Exception as e:
            get_module_logger(__name__).debug(
                f"Cache promotion error for key {key}: {e}"
            )

    def _enforce_encryption_budget(self) -> None:
        if self.encryption_count < _ENCRYPTION_COUNT_FLOOR:
            return
        if not self._encryption_exhausted:
            self._encryption_exhausted = True
            get_module_logger(__name__).critical(
                "COMM-STORE-03: ENCRYPTION_KEY has reached the AES-GCM safety "
                "floor (count=%d >= floor=%d). Refusing further encrypted "
                "cache writes. Rotate ENCRYPTION_KEY and restart the process.",
                self.encryption_count,
                _ENCRYPTION_COUNT_FLOOR,
            )
        else:
            get_module_logger(__name__).warning(
                "COMM-STORE-03: encrypted cache write rejected — key still "
                "exhausted (count=%d).",
                self.encryption_count,
            )
        raise KeyExhaustionError(
            "AES-GCM key exhausted: rotate ENCRYPTION_KEY and restart "
            f"(count={self.encryption_count}, "
            f"floor={_ENCRYPTION_COUNT_FLOOR})."
        )

    async def _write_through(self, entry: CacheEntry) -> bool:
        memory_success = await self._write_to_memory(entry)
        redis_success = await self._write_to_redis(entry)

        return memory_success and redis_success

    async def _write_back(self, entry: CacheEntry) -> bool:
        memory_success = await self._write_to_memory(entry)

        task = asyncio.create_task(self._delayed_redis_write(entry))
        self._writeback_tasks.add(task)
        task.add_done_callback(self._writeback_tasks.discard)

        return memory_success

    async def _write_to_level(self, entry: CacheEntry, level: CacheLevel) -> bool:
        if level == CacheLevel.MEMORY:
            return await self._write_to_memory(entry)
        if level in [CacheLevel.REDIS, CacheLevel.PERSISTENT]:
            return await self._write_to_redis(entry)

        return False

    async def _write_to_memory(self, entry: CacheEntry) -> bool:
        try:
            if entry.size_bytes > self.max_memory_size:
                await self._evict_from_memory(entry.key)
                return False

            await self._evict_from_memory(entry.key)

            if self.current_memory_size + entry.size_bytes > self.max_memory_size:
                await self._evict_lru_memory(entry.size_bytes)

            self.memory_cache[entry.key] = entry
            self.current_memory_size += entry.size_bytes

            self.access_order[entry.key] = None
            self.access_order.move_to_end(entry.key)

            return True

        except Exception as e:
            get_module_logger(__name__).error(f"Memory cache write error: {e}")
            return False

    async def _write_to_redis(self, entry: CacheEntry) -> bool:
        try:
            for tag in entry.tags:
                _validate_tag_name(tag)
            cache_key = f"cache:{entry.key}"
            meta_key = f"cache_meta:{entry.key}"

            ttl = None
            physical_ttl = None
            if entry.expires_at:
                ttl = int((entry.expires_at - datetime.now(UTC)).total_seconds())
                if ttl <= 0:
                    return False
                physical_ttl = ttl + max(0, entry.stale_grace_sec)

            old_tags = set(await self._read_meta_tags(entry.key))
            new_tags = {t for t in (entry.tags or []) if isinstance(t, str)}
            removed_tags = old_tags - new_tags

            meta_data = {
                "created_at": entry.created_at.isoformat(),
                "expires_at": (
                    entry.expires_at.isoformat() if entry.expires_at else None
                ),
                "access_count": entry.access_count,
                "last_accessed": entry.last_accessed.isoformat(),
                "size_bytes": entry.size_bytes,
                "tags": entry.tags,
                "compressed": entry.compressed,
                "stale_grace_sec": entry.stale_grace_sec,
            }

            do_encrypt = entry.encrypt and get_config().security.ENCRYPT_REDIS_DATA
            if do_encrypt:
                self._enforce_encryption_budget()

                from ..infrastructure.security.crypto_utils import CryptoUtils

                encrypted_payload = await asyncio.to_thread(
                    CryptoUtils.encrypt_data,
                    entry.data,
                    get_config().security.ENCRYPTION_KEY,
                )
                await db.set(cache_key, encrypted_payload, expire=physical_ttl)
                encrypted_metadata = await asyncio.to_thread(
                    CryptoUtils.encrypt_data,
                    json.dumps(meta_data),
                    get_config().security.ENCRYPTION_KEY,
                )
                await db.set(meta_key, encrypted_metadata, expire=physical_ttl)

                self.encryption_count += 2
                entry.encryption_count += 1
            else:
                await db.set(cache_key, entry.data, expire=physical_ttl)
                await db.set(meta_key, meta_data, expire=physical_ttl)

            return await _update_redis_tag_index(
                entry.key, removed_tags, new_tags, physical_ttl
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Redis cache write error: {e}")
            return False

    async def _delayed_redis_write(self, entry: CacheEntry):
        max_retries = 3
        retry_delay = 1.0

        for attempt in range(max_retries):
            try:
                if attempt > 0:
                    await asyncio.sleep(retry_delay)
                success = await self._write_to_redis(entry)
                if success:
                    return
                get_module_logger(__name__).warning(
                    f"Delayed Redis write failed for key {entry.key}, "
                    f"attempt {attempt + 1}/{max_retries}"
                )
            except asyncio.CancelledError:
                get_module_logger(__name__).debug(
                    f"Delayed Redis write cancelled for key {entry.key}"
                )
                raise
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Delayed Redis write error for key {entry.key}, "
                    f"attempt {attempt + 1}/{max_retries}: {e}"
                )

            retry_delay *= 2

        get_module_logger(__name__).error(
            f"CACHE INCONSISTENCY: Failed to write key {entry.key} to Redis "
            f"after {max_retries} attempts. Memory cache may be ahead of Redis."
        )

    async def _evict_lru_memory(self, required_space: int = 0) -> None:
        target_size = min(
            int(self.max_memory_size * 0.8), self.max_memory_size - required_space
        )

        while self.current_memory_size > target_size and self.access_order:
            oldest_key = next(iter(self.access_order))
            await self._evict_from_memory(oldest_key)
            self.stats["evictions"] += 1

    async def _evict_from_memory(self, key: str):
        if key in self.memory_cache:
            entry = self.memory_cache.pop(key)
            self.current_memory_size -= entry.size_bytes

        self.access_order.pop(key, None)

    async def _serialize_data(self, data: Any) -> bytes:
        try:
            if isinstance(data, (str, bytes)):
                return data.encode() if isinstance(data, str) else data
            return json.dumps(data, default=str).encode()
        except Exception as e:
            get_module_logger(__name__).error(f"Serialization error: {e}")
            return b""

    async def _deserialize_data(self, data: bytes | str) -> Any:
        try:
            if isinstance(data, bytes):
                decoded = data.decode("utf-8")
            elif isinstance(data, str):
                decoded = data
            else:
                get_module_logger(__name__).error(
                    f"Deserialization error: unexpected type {type(data)}"
                )
                return None

            try:
                return json.loads(decoded)
            except json.JSONDecodeError:
                return decoded
        except Exception as e:
            get_module_logger(__name__).error(f"Deserialization error: {e}")
            return None

    async def _compress_if_needed(self, data: bytes) -> tuple[bytes, bool]:
        if len(data) > self.compression_threshold:
            try:
                if len(data) >= _gzip_offload_min_bytes():
                    compressed = await asyncio.to_thread(gzip.compress, data)
                else:
                    compressed = gzip.compress(data)
                if len(compressed) < len(data):
                    self.stats["compressions"] += 1
                    return compressed, True
            except Exception as e:
                get_module_logger(__name__).debug(f"Compression error: {e}")

        return data, False

    async def _decompress_if_needed(
        self, data: bytes | str, is_compressed: bool
    ) -> bytes:
        if is_compressed:
            try:
                if isinstance(data, str):
                    data_bytes = data.encode("latin-1")
                elif isinstance(data, bytes):
                    data_bytes = data
                else:
                    get_module_logger(__name__).error(
                        f"Decompression error: unexpected type {type(data)}"
                    )
                    return data if isinstance(data, bytes) else b""

                if len(data_bytes) >= _gzip_offload_min_bytes():
                    return await asyncio.to_thread(gzip.decompress, data_bytes)
                return gzip.decompress(data_bytes)
            except Exception as e:
                get_module_logger(__name__).error(f"Decompression error: {e}")
                return data if isinstance(data, bytes) else data.encode("latin-1")

        if isinstance(data, str):
            return data.encode("utf-8")
        return data

    async def _cleanup_loop(self):
        while True:
            try:
                await asyncio.sleep(300)

                expired_keys = []
                for key, entry in self.memory_cache.items():
                    if entry.is_expired():
                        expired_keys.append(key)

                for key in expired_keys:
                    await self._evict_from_memory(key)

                if expired_keys:
                    get_module_logger(__name__).debug(
                        f"Cleaned up {len(expired_keys)} expired memory cache entries"
                    )

            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(f"Cache cleanup error: {e}")


def cached(
    ttl: int = 3600,
    cache_level: CacheLevel = CacheLevel.REDIS,
    tags: list[str] | None = None,
):

    def decorator(func: Callable):
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            user_id = kwargs.get("user_id")
            username = kwargs.get("username")

            if not user_id or not username:
                return await func(*args, **kwargs)

            roles = kwargs.get("roles", [])
            user_context = f"{user_id}:{username}:{':'.join(sorted(roles))}"
            key_data = f"{func.__name__}:{user_context}:{args}:{sorted(kwargs.items())}"
            cache_key = hashlib.sha256(key_data.encode()).hexdigest()

            cached_result = await advanced_cache.get(cache_key, cache_level)
            if cached_result is not None:
                return cached_result

            result = await func(*args, **kwargs)
            await advanced_cache.set(
                cache_key,
                result,
                ttl=ttl,
                cache_level=cache_level,
                tags=tags or [func.__name__],
            )

            return result

        return wrapper

    return decorator


advanced_cache = AdvancedCache()
