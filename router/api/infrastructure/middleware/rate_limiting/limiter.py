#!/usr/bin/env python3

import asyncio
import json
import os
import secrets
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any

from ....core.database import db
from ...logging.logger_factory import get_module_logger
from .types import RateLimitStatus


class RateLimitAlgorithm(Enum):

    TOKEN_BUCKET = "token_bucket"
    SLIDING_WINDOW = "sliding_window"
    FIXED_WINDOW = "fixed_window"
    LEAKY_BUCKET = "leaky_bucket"


_SLIDING_PREFIX = "rate_limit:sliding:"
_BUCKET_PREFIX = "rate_limit:bucket:"
_FIXED_PREFIX = "rate_limit:fixed:"


class RateLimitResult(Enum):

    ALLOWED = "allowed"
    RATE_LIMITED = "rate_limited"
    BLOCKED = "blocked"


@dataclass
class RateLimitInfo:

    identifier: str
    limit: int
    window_seconds: int
    current_count: int
    reset_time: datetime
    algorithm: RateLimitAlgorithm
    result: RateLimitResult
    retry_after_seconds: int | None = None
    remaining: int = 0
    storage_failed: bool = False


class RateLimitStrategy(ABC):

    @abstractmethod
    async def check_rate_limit(
        self, identifier: str, limit: int, window_seconds: int
    ) -> RateLimitInfo:
        pass

    @abstractmethod
    async def reset_rate_limit(self, identifier: str) -> bool:
        pass


_TAKE_SLIDING_SLOT = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local member = ARGV[5]

if redis.call('TYPE', key).ok == 'string' then
    local raw = redis.call('GET', key)
    local ok, timestamps = pcall(cjson.decode, raw)
    if not ok or type(timestamps) ~= 'table' or string.sub(raw, 1, 1) ~= '[' then
        return redis.error_reply('invalid sliding-window timestamps')
    end
    local active = {}
    local oldest = nil
    for _, ts in ipairs(timestamps) do
        if type(ts) == 'number' and ts > cutoff then
            active[#active + 1] = ts
            if not oldest or ts < oldest then oldest = ts end
        end
    end
    if #active >= limit then
        return {0, #active, tostring(oldest or now)}
    end
    active[#active + 1] = now
    redis.call('SET', key, cjson.encode(active), 'EX', ttl)
    return {1, #active, ARGV[1]}
end

redis.call('ZREMRANGEBYSCORE', key, '-inf', ARGV[2])
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    return {0, count, oldest[2] or ARGV[1]}
end
redis.call('ZADD', key, ARGV[1], member)
redis.call('EXPIRE', key, ttl)
return {1, count + 1, ARGV[1]}
"""


class SlidingWindowStrategy(RateLimitStrategy):

    def __init__(self):
        self._fallback_lock = asyncio.Lock()

    async def check_rate_limit(
        self, identifier: str, limit: int, window_seconds: int
    ) -> RateLimitInfo:
        key = f"{_SLIDING_PREFIX}{identifier}"
        now = time.time()
        cutoff = now - window_seconds
        ttl = window_seconds + 60
        storage_failed = False
        try:
            backend = getattr(db, "redis_backend", None)
            if backend and backend.client is not None:
                if not await db._should_attempt_redis():
                    raise RuntimeError("Redis rate-limit storage is unavailable")
                outcome = await backend.execute_lua(
                    _TAKE_SLIDING_SLOT,
                    [key],
                    [
                        str(now),
                        str(cutoff),
                        str(limit),
                        str(ttl),
                        secrets.token_hex(16),
                    ],
                )
                if not outcome or len(outcome) != 3 or outcome[0] not in (0, 1):
                    raise RuntimeError(
                        "Redis did not confirm the sliding-window decision"
                    )
                allowed, count, reference = (
                    bool(outcome[0]),
                    int(outcome[1]),
                    float(outcome[2]),
                )
            else:
                allowed, count, reference = await self._take_local_slot(
                    key, now, cutoff, limit, ttl
                )
            reset_at = reference + window_seconds
            reset_time = datetime.fromtimestamp(reset_at, tz=UTC)
        except Exception as error:
            get_module_logger(__name__).error(
                "Sliding window rate limit error: %s", error
            )
            allowed, count = False, limit
            storage_failed = True
            reset_at = now + window_seconds
            reset_time = datetime.fromtimestamp(reset_at, tz=UTC)

        return RateLimitInfo(
            identifier=identifier,
            limit=limit,
            window_seconds=window_seconds,
            current_count=count,
            reset_time=reset_time,
            algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
            result=RateLimitResult.ALLOWED if allowed else RateLimitResult.RATE_LIMITED,
            retry_after_seconds=None if allowed else max(1, int(reset_at - now)),
            remaining=limit - count if allowed else 0,
            storage_failed=storage_failed,
        )

    async def _take_local_slot(
        self, key: str, now: float, cutoff: float, limit: int, ttl: int
    ) -> tuple[bool, int, float]:
        async with self._fallback_lock:
            timestamps = await db.get(key)
            if timestamps is not None and not isinstance(timestamps, list):
                get_module_logger(__name__).warning(
                    "Invalid stored rate-limit timestamps"
                )
            active = [
                ts
                for ts in (timestamps if isinstance(timestamps, list) else [])
                if isinstance(ts, (int, float)) and cutoff < ts
            ]
            if len(active) >= limit:
                return False, len(active), min(active, default=now)
            active.append(now)
            if not await db.set(key, active, expire=ttl):
                raise RuntimeError("Local rate-limit storage did not confirm the write")
            return True, len(active), now

    async def reset_rate_limit(self, identifier: str) -> bool:
        try:
            key = f"{_SLIDING_PREFIX}{identifier}"
            await db.delete(key)
            return True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error resetting sliding window rate limit for {identifier}: {e}"
            )
            return False


class TokenBucketStrategy(RateLimitStrategy):

    def __init__(self):
        self._bucket_lock = asyncio.Lock()

    async def check_rate_limit(
        self, identifier: str, limit: int, window_seconds: int
    ) -> RateLimitInfo:
        try:
            now = time.time()
            key = f"{_BUCKET_PREFIX}{identifier}"

            async with self._bucket_lock:
                bucket_data = await db.get(key) or {
                    "tokens": limit,
                    "last_refill": now,
                    "limit": limit,
                    "refill_rate": limit / window_seconds,
                }

                elapsed = now - bucket_data["last_refill"]
                tokens_to_add = elapsed * bucket_data["refill_rate"]

                new_token_count = min(limit, bucket_data["tokens"] + tokens_to_add)

                if new_token_count >= 1:
                    new_token_count -= 1
                    updated = {
                        **bucket_data,
                        "tokens": new_token_count,
                        "last_refill": now,
                    }
                    if not await db.set(key, updated, expire=window_seconds * 2):
                        raise RuntimeError(
                            "Token-bucket storage did not confirm the write"
                        )

                    return RateLimitInfo(
                        identifier=identifier,
                        limit=limit,
                        window_seconds=window_seconds,
                        current_count=limit - int(new_token_count),
                        reset_time=datetime.now(UTC)
                        + timedelta(seconds=window_seconds),
                        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
                        result=RateLimitResult.ALLOWED,
                        remaining=int(new_token_count),
                    )
                retry_after = max(1, int(1 / bucket_data["refill_rate"]))

                return RateLimitInfo(
                    identifier=identifier,
                    limit=limit,
                    window_seconds=window_seconds,
                    current_count=limit,
                    reset_time=datetime.now(UTC) + timedelta(seconds=retry_after),
                    algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
                    result=RateLimitResult.RATE_LIMITED,
                    retry_after_seconds=retry_after,
                    remaining=0,
                )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Token bucket rate limit error for {identifier}: {e}"
            )
            return RateLimitInfo(
                identifier=identifier,
                limit=limit,
                window_seconds=window_seconds,
                current_count=limit,
                reset_time=datetime.now(UTC) + timedelta(seconds=window_seconds),
                algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
                result=RateLimitResult.RATE_LIMITED,
                retry_after_seconds=window_seconds,
                remaining=0,
                storage_failed=True,
            )

    async def reset_rate_limit(self, identifier: str) -> bool:
        try:
            key = f"{_BUCKET_PREFIX}{identifier}"
            await db.delete(key)
            return True
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error resetting token bucket rate limit for {identifier}: {e}"
            )
            return False


_TAKE_FIXED_SLOT = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
local raw = redis.call('GET', key)

if not raw then
    if limit <= 0 then return {0, 0} end
    redis.call('SET', key, '1', 'EX', ttl)
    return {1, 1}
end
if not string.match(raw, '^%d+$') then
    return redis.error_reply('invalid fixed-window counter')
end

-- A counter created by an older INCR without a successful EXPIRE can linger.
if redis.call('TTL', key) == -1 then
    redis.call('EXPIRE', key, ttl)
end
local count = tonumber(raw)
if count >= limit then
    return {0, count}
end
return {1, redis.call('INCR', key)}
"""


class FixedWindowStrategy(RateLimitStrategy):

    def __init__(self):
        self._counter_lock = asyncio.Lock()

    async def check_rate_limit(
        self, identifier: str, limit: int, window_seconds: int
    ) -> RateLimitInfo:
        now = datetime.now(UTC)
        storage_failed = False
        try:
            start = int(now.timestamp() // window_seconds) * window_seconds
            reset_time = datetime.fromtimestamp(start + window_seconds, tz=UTC)
            key = f"{_FIXED_PREFIX}{identifier}:{start}"
            ttl = window_seconds + 10
            backend = getattr(db, "redis_backend", None)
            if backend and backend.client is not None:
                if not await db._should_attempt_redis():
                    raise RuntimeError("Redis rate-limit storage is unavailable")
                outcome = await backend.execute_lua(
                    _TAKE_FIXED_SLOT, [key], [str(limit), str(ttl)]
                )
                if not outcome or len(outcome) != 2 or outcome[0] not in (0, 1):
                    raise RuntimeError(
                        "Redis did not confirm the fixed-window decision"
                    )
                allowed, count = bool(outcome[0]), int(outcome[1])
            else:
                allowed, count = await self._take_local_slot(key, limit, ttl)
            retry_after = max(1, int((reset_time - now).total_seconds()))
        except Exception as error:
            get_module_logger(__name__).error(
                "Fixed window rate limit error: %s", error
            )
            allowed, count = False, limit
            storage_failed = True
            reset_time = now + timedelta(seconds=window_seconds)
            retry_after = window_seconds

        return RateLimitInfo(
            identifier=identifier,
            limit=limit,
            window_seconds=window_seconds,
            current_count=count,
            reset_time=reset_time,
            algorithm=RateLimitAlgorithm.FIXED_WINDOW,
            result=RateLimitResult.ALLOWED if allowed else RateLimitResult.RATE_LIMITED,
            retry_after_seconds=None if allowed else retry_after,
            remaining=limit - count if allowed else 0,
            storage_failed=storage_failed,
        )

    async def _take_local_slot(
        self, key: str, limit: int, ttl: int
    ) -> tuple[bool, int]:
        async with self._counter_lock:
            stored = await db.get(key)
            count = 0 if stored is None else stored
            if type(count) is not int or count < 0:
                raise ValueError("Invalid fixed-window counter")
            if count >= limit:
                return False, count
            count += 1
            if not await db.set(key, count, expire=ttl):
                raise RuntimeError("Local rate-limit storage did not confirm the write")
            return True, count

    @staticmethod
    async def _window_keys(identifier: str) -> list[str]:
        prefix = f"{_FIXED_PREFIX}{identifier}:"
        end = next(
            (i for i, char in enumerate(prefix) if char in "*?[]\\"), len(prefix)
        )
        candidates = await db.keys(f"{prefix[:end]}*", include_ephemeral=True)
        matches = []
        for key in candidates:
            if key.startswith(prefix):
                start = key[len(prefix) :].removeprefix("-")
                if start.isascii() and start.isdecimal():
                    matches.append(key)
        return matches

    async def reset_rate_limit(self, identifier: str) -> bool:
        try:
            keys = await self._window_keys(identifier)
            return not keys or all(await db.delete_many(keys))
        except Exception as e:
            get_module_logger(__name__).error(
                f"Error resetting fixed window rate limit for {identifier}: {e}"
            )
            return False


class UnifiedRateLimiter:

    def __init__(self):
        self.strategies = {
            RateLimitAlgorithm.SLIDING_WINDOW: SlidingWindowStrategy(),
            RateLimitAlgorithm.TOKEN_BUCKET: TokenBucketStrategy(),
            RateLimitAlgorithm.FIXED_WINDOW: FixedWindowStrategy(),
        }
        self.default_algorithm = RateLimitAlgorithm.SLIDING_WINDOW

        self._memory_fallback: dict[str, list[float]] = {}
        self._memory_fallback_lock = asyncio.Lock()
        import platform

        if platform.system() == "Windows":
            app_data = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
            secure_dir = os.path.join(app_data, "gadnet", "security")
        else:
            data_dir_base = os.environ.get("ZT_DATA_DIR", "/var/lib/gadnet")
            secure_dir = os.path.join(data_dir_base, "security")

        os.makedirs(secure_dir, mode=0o700, exist_ok=True)
        self._fallback_file = os.path.join(secure_dir, "rate_limit_backup.json")
        self._load_fallback_backup()

    async def check_rate_limit(
        self,
        identifier: str,
        max_requests: int | None = None,
        window_seconds: int = 60,
        algorithm: RateLimitAlgorithm | None = None,
        limit: int | None = None,
    ) -> tuple[RateLimitStatus, dict[str, Any]]:
        effective_limit = max_requests or limit
        if effective_limit is None:
            raise ValueError("Either max_requests or limit must be specified")

        algo = algorithm or self.default_algorithm
        strategy = self.strategies.get(algo)

        if not strategy:
            get_module_logger(__name__).warning(
                f"Unknown rate limit algorithm: {algo}, using sliding window"
            )
            strategy = self.strategies[RateLimitAlgorithm.SLIDING_WINDOW]

        try:
            result = await strategy.check_rate_limit(
                identifier, effective_limit, window_seconds
            )

        except Exception as error:
            get_module_logger(__name__).error(
                "Rate limit check failed for %s: %s", identifier, error
            )
            result = await self._memory_fallback_check(
                identifier, effective_limit, window_seconds
            )
        else:
            if (
                result.result == RateLimitResult.RATE_LIMITED
                and not result.storage_failed
            ):
                try:
                    await self._log_rate_limit_event(result)
                except Exception as error:
                    get_module_logger(__name__).warning(
                        "Rate-limit event write failed: %s", type(error).__name__
                    )

        status = (
            RateLimitStatus.ALLOWED
            if result.result == RateLimitResult.ALLOWED
            else RateLimitStatus.LIMITED
        )
        details = {
            "remaining": result.remaining,
            "reset_at": (
                result.reset_time.timestamp()
                if isinstance(result.reset_time, datetime)
                else result.reset_time
            ),
            "current_count": result.current_count,
            "limit": result.limit,
        }
        if result.storage_failed:
            details["storage_failed"] = True
        return status, details

    async def _memory_fallback_check(
        self, identifier: str, limit: int, window_seconds: int
    ) -> RateLimitInfo:
        get_module_logger(__name__).warning(
            "Using memory fallback rate limiting for %s", identifier
        )

        async with self._memory_fallback_lock:
            now = time.time()
            active = [
                ts
                for ts in self._memory_fallback.get(identifier, [])
                if ts > now - window_seconds
            ]
            count = len(active)
            allowed = count < limit
            storage_failed = False
            reset_at = min(active, default=now) + window_seconds
            if allowed:
                pending = {**self._memory_fallback, identifier: [*active, now]}
                reset_at = now + window_seconds
                try:
                    await self._commit_fallback_backup(pending)
                    count += 1
                except Exception as error:
                    get_module_logger(__name__).error(
                        "Rate-limit backup write could not be confirmed: %s",
                        type(error).__name__,
                    )
                    allowed, count, storage_failed = False, limit, True

        return RateLimitInfo(
            identifier=identifier,
            limit=limit,
            window_seconds=window_seconds,
            current_count=count,
            reset_time=datetime.fromtimestamp(reset_at, tz=UTC),
            algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
            result=RateLimitResult.ALLOWED if allowed else RateLimitResult.RATE_LIMITED,
            retry_after_seconds=None if allowed else max(1, int(reset_at - now)),
            remaining=limit - count if allowed else 0,
            storage_failed=storage_failed,
        )

    async def _commit_fallback_backup(self, snapshot: dict[str, list[float]]) -> None:
        worker = asyncio.create_task(
            asyncio.to_thread(self._save_fallback_backup, snapshot)
        )
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError:
            while not worker.done():
                try:
                    await asyncio.shield(worker)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break
            if not worker.cancelled() and worker.exception() is None:
                self._memory_fallback = snapshot
            raise
        self._memory_fallback = snapshot

    async def _log_rate_limit_event(self, result: RateLimitInfo) -> None:
        now = datetime.now(UTC)
        event_key = f"rate_limit_event:{int(now.timestamp())}:{secrets.token_hex(16)}"
        event_data = {
            "identifier": result.identifier,
            "limit": result.limit,
            "current_count": result.current_count,
            "algorithm": result.algorithm.value,
            "timestamp": now.isoformat(),
            "retry_after": result.retry_after_seconds,
        }
        get_module_logger(__name__).warning(
            "Rate limited: %s (%s/%s)",
            result.identifier,
            result.current_count,
            result.limit,
        )
        if not await db.set(event_key, event_data, expire=86400):
            raise RuntimeError("Rate-limit event write was not confirmed")

    async def reset_rate_limit(
        self, identifier: str, algorithm: RateLimitAlgorithm | None = None
    ) -> bool:
        algo = algorithm or self.default_algorithm
        strategy = self.strategies.get(algo)

        if not strategy:
            return False

        try:
            result = await strategy.reset_rate_limit(identifier)

            async with self._memory_fallback_lock:
                if identifier in self._memory_fallback:
                    pending = self._memory_fallback.copy()
                    del pending[identifier]
                    await self._commit_fallback_backup(pending)

            if result:
                get_module_logger(__name__).info(
                    f"Rate limit reset for {identifier} using {algo.value}"
                )

            return result

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to reset rate limit for {identifier}: {e}"
            )
            return False

    async def get_rate_limit_status(self, identifier: str) -> dict[str, Any]:
        try:
            status = {}

            prefixes = {
                RateLimitAlgorithm.SLIDING_WINDOW: _SLIDING_PREFIX,
                RateLimitAlgorithm.TOKEN_BUCKET: _BUCKET_PREFIX,
            }
            for algo in self.strategies:
                try:
                    if algo == RateLimitAlgorithm.FIXED_WINDOW:
                        keys = await FixedWindowStrategy._window_keys(identifier)
                    else:
                        key = f"{prefixes[algo]}{identifier}"
                        keys = (
                            [key]
                            if await db.exists(key, include_fallback_on_miss=True)
                            else []
                        )

                    if keys:
                        status[algo.value] = {
                            "active_windows": len(keys),
                            "keys": keys[:5],
                        }
                    else:
                        status[algo.value] = {"active_windows": 0}
                except Exception as e:
                    status[algo.value] = {"error": str(e)}

            memory_count = len(self._memory_fallback.get(identifier, []))
            status["memory_fallback"] = {"active_entries": memory_count}

            return {
                "identifier": identifier,
                "algorithms": status,
                "timestamp": datetime.now(UTC).isoformat(),
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Error getting rate limit status for {identifier}: {e}"
            )
            return {"error": str(e)}

    def _load_fallback_backup(self):
        try:
            if os.path.exists(self._fallback_file):
                with open(self._fallback_file) as f:
                    backup_data = json.load(f)

                current_time = time.time()
                for identifier, timestamps in backup_data.items():
                    valid_timestamps = [
                        ts
                        for ts in timestamps
                        if isinstance(ts, (int, float)) and current_time - ts < 3600
                    ]
                    if valid_timestamps:
                        self._memory_fallback[identifier] = valid_timestamps

                get_module_logger(__name__).info(
                    f"Loaded {len(self._memory_fallback)} rate limit entries from backup"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"Could not load rate limit backup: {e}"
            )

    def _save_fallback_backup(self, snapshot: dict[str, list[float]]) -> None:
        cutoff = time.time() - 3600
        recent = {}
        for identifier, timestamps in snapshot.items():
            retained = [ts for ts in timestamps if ts > cutoff]
            if retained:
                recent[identifier] = retained

        fd, temporary = tempfile.mkstemp(
            prefix=".rate-limit-", dir=os.path.dirname(self._fallback_file)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(recent, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self._fallback_file)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


unified_rate_limiter = UnifiedRateLimiter()


async def check_ip_rate_limit(
    ip_address: str, limit: int = 100, window_seconds: int = 60, user_roles: list = None
) -> tuple[RateLimitStatus, dict[str, Any]]:
    if user_roles and "admin" in user_roles:
        admin_limit = limit * 3
        status, details = await unified_rate_limiter.check_rate_limit(
            f"admin_ip:{ip_address}",
            admin_limit,
            window_seconds,
            RateLimitAlgorithm.SLIDING_WINDOW,
        )

        return await _apply_admin_rate_limit_exemption(
            status,
            details,
            ip_address,
            notification_type="ip",
            algorithm="sliding_window",
        )
    return await unified_rate_limiter.check_rate_limit(
        f"ip:{ip_address}", limit, window_seconds, RateLimitAlgorithm.SLIDING_WINDOW
    )


async def check_auth_rate_limit(
    identifier: str,
    limit: int = 5,
    window_seconds: int = 300,
    username: str | None = None,
    user_roles: list = None,
) -> tuple[RateLimitStatus, dict[str, Any]]:
    from ...setup import is_pre_admin_phase

    if await is_pre_admin_phase():
        return RateLimitStatus.ALLOWED, {
            "allowed": True,
            "reason": "pre_admin_phase_bypass",
        }

    if username and (
        (user_roles and "admin" in user_roles) or await _verify_admin_status(username)
    ):
        admin_limit = limit * 3
        status, details = await unified_rate_limiter.check_rate_limit(
            f"admin_auth:{identifier}",
            admin_limit,
            window_seconds,
            RateLimitAlgorithm.SLIDING_WINDOW,
        )

        if status == RateLimitStatus.LIMITED and not details.get("storage_failed"):
            get_module_logger(__name__).critical(
                f"ADMIN AUTHENTICATION RATE LIMIT EXCEEDED: {username} from {identifier}"
            )

        return await _apply_admin_rate_limit_exemption(
            status,
            details,
            identifier,
            notification_type="auth",
            username=username,
            severity="critical",
            algorithm="sliding_window",
            enhanced_monitoring=True,
        )

    return await unified_rate_limiter.check_rate_limit(
        f"auth:{identifier}", limit, window_seconds, RateLimitAlgorithm.SLIDING_WINDOW
    )


async def _apply_admin_rate_limit_exemption(
    status: RateLimitStatus,
    details: dict[str, Any],
    identifier: str,
    notification_type: str = "ip",
    username: str | None = None,
    severity: str = "medium",
    algorithm: str = "sliding_window",
    enhanced_monitoring: bool = False,
) -> tuple[RateLimitStatus, dict[str, Any]]:
    if status != RateLimitStatus.LIMITED:
        return status, details

    if not details.get("storage_failed"):
        await _send_admin_rate_limit_notification(
            identifier,
            details,
            notification_type=notification_type,
            username=username,
            severity=severity,
            algorithm=algorithm,
        )

        details["notification_sent"] = True

        if enhanced_monitoring:
            details["enhanced_monitoring"] = True

    details["admin_exemption"] = True
    return RateLimitStatus.ALLOWED, details


async def _verify_admin_status(username: str) -> bool:
    try:
        from ....core.database import db

        user_data = await db.get_user_safe(username)
        if not user_data or not isinstance(user_data, dict):
            get_module_logger(__name__).warning(
                f"Admin verification failed: no user data for {username}"
            )
            return False

        is_active = user_data.get("is_active", False)
        if not is_active:
            get_module_logger(__name__).debug(
                f"Admin verification failed: user {username} is not active"
            )
            return False

        roles = user_data.get("roles", [])
        if isinstance(roles, list) and "admin" in roles:
            get_module_logger(__name__).debug(
                f"Admin verification passed via roles for {username}"
            )
            return True

        is_admin_flag = user_data.get("is_admin", False)
        if is_admin_flag:
            get_module_logger(__name__).warning(
                f"Admin verification for {username} using legacy is_admin flag - "
                "consider migrating to role-based access control"
            )
            return True

        return False

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error verifying admin status for {username}: {e}"
        )
        return False


async def _send_admin_rate_limit_notification(
    identifier: str,
    details: dict[str, Any],
    notification_type: str = "ip",
    username: str | None = None,
    severity: str = "medium",
    algorithm: str = "sliding_window",
) -> None:
    try:
        from ...notifications.notification_system import notification_system

        current_count = details.get("current_count", 0)
        limit = details.get("limit", 0)

        notification_data = {
            "event_type": f"admin_rate_limit_{notification_type}",
            "identifier": identifier,
            "username": username,
            "severity": severity,
            "current_count": current_count,
            "limit": limit,
            "algorithm": algorithm,
            "timestamp": datetime.now(UTC).isoformat(),
            "exemption_applied": True,
        }

        if notification_type == "auth":
            title = f"ADMIN AUTH RATE LIMIT - {username}"
            message = f"Admin {username} exceeded authentication rate limit ({current_count}/{limit}) from {identifier}. Admin exemption applied - authentication allowed with enhanced monitoring."
        elif notification_type == "user":
            title = f"Admin User Rate Limit - {username}"
            message = f"Admin {username} exceeded user rate limit ({current_count}/{limit}). Admin exemption applied - requests allowed."
        else:
            title = f"Admin IP Rate Limit - {identifier}"
            message = f"Admin IP {identifier} exceeded rate limit ({current_count}/{limit}). Admin exemption applied - requests allowed."

        await notification_system.send_admin_security_alert(
            alert_id="admin_rate_limit",
            title=title,
            message=message,
            data=notification_data,
            severity=severity,
        )

        get_module_logger(__name__).warning(
            f"Admin rate limit notification sent: {notification_type} - {identifier}"
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to send admin rate limit notification: {e}"
        )


__all__ = [
    "RateLimitAlgorithm",
    "RateLimitResult",
    "RateLimitInfo",
    "RateLimitStatus",
    "RateLimitStrategy",
    "SlidingWindowStrategy",
    "TokenBucketStrategy",
    "FixedWindowStrategy",
    "UnifiedRateLimiter",
    "unified_rate_limiter",
    "check_ip_rate_limit",
    "check_user_rate_limit",
    "check_api_rate_limit",
    "check_auth_rate_limit",
]
