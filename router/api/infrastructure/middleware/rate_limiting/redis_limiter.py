#!/usr/bin/env python3

import asyncio
import hashlib
import secrets
import time
from datetime import UTC, datetime
from typing import Any

from ....core.config import get_config
from ....core.database import db
from ...logging.logger_factory import get_logger
from .types import RateLimitStatus

logger = get_logger(__name__)


_WINDOW_TOTAL_SCRIPT = """
local key = KEYS[1]
local cutoff = '(' .. ARGV[1]
local now = ARGV[2]
local ttl = tonumber(ARGV[3])
local marker = 'weighted'

-- A Redis write during recovery can have stored the local JSON representation.
if redis.call('TYPE', key).ok == 'string' then
    local raw = redis.call('GET', key)
    local decoded, stored = pcall(cjson.decode, raw)
    if not decoded or type(stored) ~= 'table' or string.sub(raw, 1, 1) ~= '[' then
        return redis.error_reply('invalid stored rate-limit window')
    end
    local active = {}
    local extras = {}
    for _, entry in ipairs(stored) do
        local timestamp = entry
        local extra = nil
        if type(entry) == 'table' then
            timestamp, extra = entry[1], entry[2]
            if #entry ~= 2 or type(extra) ~= 'string' or not string.match(extra, '^%d+$') then
                return redis.error_reply('invalid stored rate-limit cost')
            end
        end
        timestamp = tonumber(timestamp)
        if not timestamp then
            return redis.error_reply('invalid stored rate-limit timestamp')
        end
        if timestamp > tonumber(ARGV[1]) and timestamp <= tonumber(now) then
            active[#active + 1] = entry
            if extra then extras[#extras + 1] = extra end
        end
    end
    if ttl then
        local entry = tonumber(now)
        if ARGV[5] ~= '' then
            entry = {entry, ARGV[5]}
            extras[#extras + 1] = ARGV[5]
        end
        active[#active + 1] = entry
        redis.call('SET', key, cjson.encode(active), 'EX', ttl)
    end
    return {#active, extras}
end

if ttl then
    redis.call('ZREMRANGEBYSCORE', key, '-inf', ARGV[1])
    if redis.call('ZADD', key, now, ARGV[4]) ~= 1 then
        return redis.error_reply('rate-limit member was not inserted')
    end
    if ARGV[5] ~= '' then
        redis.call('ZADD', key, '+inf', marker)
    end
    if redis.call('EXPIRE', key, ttl) ~= 1 then
        return redis.error_reply('rate-limit expiry was not set')
    end
end
local count = redis.call('ZCOUNT', key, cutoff, now)
local extras = {}
if redis.call('ZSCORE', key, marker) then
    local members = redis.call('ZRANGEBYSCORE', key, cutoff, now)
    for _, member in ipairs(members) do
        local extra = string.match(member, '^w:(%d+):')
        if extra then extras[#extras + 1] = extra end
    end
    -- New reads may use a longer window. Remove the marker only when no
    -- stored request can still carry a weight.
    if ttl and #extras == 0 and redis.call('ZCARD', key) == count + 1 then
        redis.call('ZREM', key, marker)
    end
end
return {count, extras}
"""


class RedisRateLimiter:

    def __init__(self):
        _sec = get_config().security
        self.max_requests = _sec.RATE_LIMIT_REQUESTS
        self.window_seconds = _sec.RATE_LIMIT_WINDOW
        self.block_duration = _sec.RATE_LIMIT_BLOCK_DURATION
        self.max_violations = _sec.MAX_RATE_VIOLATIONS

        self.prefix_requests = "rate_limit:requests:"
        self.prefix_violations = "rate_limit:violations:"
        self.prefix_blocked = "rate_limit:blocked:"
        self.prefix_failed = "rate_limit:failed_attempts:"

        self._memory_fallback: dict[str, list[tuple[float, int]]] = {}
        self._fallback_active = False
        self._stored_counter_lock = asyncio.Lock()

        self._fail_secure = get_config().security.RATE_LIMIT_FAIL_SECURE

        mode = "fail-secure" if self._fail_secure else "in-memory fallback"
        logger.info(
            f"Initialized RedisRateLimiter with Redis backend ({mode} on failure)"
        )

    async def check_rate_limit(
        self,
        identifier: str,
        max_requests: int | None = None,
        window_seconds: int | None = None,
        cost: int = 1,
    ) -> tuple[RateLimitStatus, dict[str, Any]]:
        if type(cost) is not int or cost < 1:
            raise ValueError("Request cost must be a positive integer")
        try:
            max_requests = int(max_requests or self.max_requests)
            window_seconds = int(window_seconds or self.window_seconds)

            is_blocked = await self._is_blocked(identifier)
            if is_blocked:
                block_ttl = await self._get_block_ttl(identifier)
                return RateLimitStatus.BLOCKED, {
                    "blocked": True,
                    "remaining": 0,
                    "reset_at": time.time() + block_ttl,
                    "reason": "Too many rate limit violations",
                }

            current_count = await self._sliding_window_count(
                identifier, window_seconds, cost
            )

            remaining = max(0, max_requests - current_count)

            if current_count > max_requests:
                violations = await self._record_violation(identifier)

                if violations and violations >= self.max_violations:
                    await self._block_identifier(identifier, self.block_duration)
                    return RateLimitStatus.BLOCKED, {
                        "blocked": True,
                        "remaining": 0,
                        "reset_at": time.time() + self.block_duration,
                        "violations": violations,
                        "reason": "Rate limit exceeded multiple times",
                    }

                return RateLimitStatus.LIMITED, {
                    "limited": True,
                    "remaining": 0,
                    "reset_at": time.time() + window_seconds,
                    "current_count": current_count,
                    "limit": max_requests,
                    "violations": violations,
                }

            return RateLimitStatus.ALLOWED, {
                "allowed": True,
                "remaining": remaining,
                "reset_at": time.time() + window_seconds,
                "current_count": current_count,
                "limit": max_requests,
            }

        except Exception as e:
            logger.critical(f"Redis rate limit check error: {e}")

            if self._fail_secure:
                logger.warning(
                    f"Fail-secure mode: blocking {identifier} (Redis unavailable)"
                )
                return RateLimitStatus.BLOCKED, {
                    "allowed": False,
                    "error": "Rate limiting backend unavailable - access denied (fail-secure)",
                    "critical": True,
                }

            logger.warning(f"Redis failed for {identifier}, using in-memory fallback")

            try:
                return await self._memory_fallback_check(
                    identifier,
                    max_requests or self.max_requests,
                    window_seconds or self.window_seconds,
                    cost,
                )
            except Exception as fallback_error:
                logger.critical(f"In-memory fallback also failed: {fallback_error}")
                return RateLimitStatus.BLOCKED, {
                    "allowed": False,
                    "error": "Rate limiting system failure - access denied for security",
                    "critical": True,
                }

    async def _redis_window_totals(
        self, key: str, cutoff: float, now: float, ttl: int | None = None, cost: int = 1
    ) -> tuple[int, int]:
        args = [str(cutoff), str(now), "" if ttl is None else str(ttl)]
        if ttl is not None:
            member = secrets.token_hex(16)
            extra = ""
            if cost > 1:
                extra = str(cost - 1)
                member = f"w:{extra}:{member}"
            args.extend([member, extra])
        total = await db.redis_backend.execute_lua(_WINDOW_TOTAL_SCRIPT, [key], args)
        if total is None:
            raise RuntimeError("Redis did not confirm the rate-limit operation")
        count, extras = total
        return int(count), int(count) + sum(int(extra) for extra in extras)

    @staticmethod
    def _active_stored_requests(
        stored: Any, cutoff: float, now: float
    ) -> list[tuple[float, int]]:
        active = []
        for item in stored if isinstance(stored, list) else []:
            timestamp, extra = item if isinstance(item, (tuple, list)) else (item, "0")
            timestamp = float(timestamp)
            if cutoff < timestamp <= now:
                if (
                    not isinstance(extra, str)
                    or not extra.isascii()
                    or not extra.isdecimal()
                ):
                    raise ValueError("Invalid stored request cost")
                active.append((timestamp, 1 + int(extra)))
        return active

    async def _sliding_window_count(
        self, identifier: str, window_seconds: int, cost: int
    ) -> int:
        key = f"{self.prefix_requests}{identifier}"
        backend = getattr(db, "redis_backend", None)
        client = backend.client if backend is not None else None
        if client is not None and await db._should_attempt_redis():
            now = time.time()
            _, total_cost = await self._redis_window_totals(
                key, now - window_seconds, now, ttl=window_seconds + 60, cost=cost
            )
            return total_cost

        if client is not None or self._fail_secure:
            raise RuntimeError("Rate-limit Redis storage is unavailable")
        async with self._stored_counter_lock:
            now = time.time()
            active = self._active_stored_requests(
                await db.get(key), now - window_seconds, now
            )
            active.append((now, cost))
            requests = [
                ts if weight == 1 else [ts, str(weight - 1)] for ts, weight in active
            ]
            if not await db.set(key, requests, expire=window_seconds + 60):
                raise RuntimeError("Local rate-limit storage did not confirm the write")
            return sum(weight for _, weight in active)

    async def _is_blocked(self, identifier: str) -> bool:
        try:
            key = f"{self.prefix_blocked}{identifier}"
            result = await db.get(key)
            return result is not None
        except Exception as e:
            logger.error(f"Block check error: {e}")
            return True

    async def _get_block_ttl(self, identifier: str) -> int:
        try:
            key = f"{self.prefix_blocked}{identifier}"

            if (
                hasattr(db, "redis_backend")
                and db.redis_backend.client
                and await db._should_attempt_redis()
            ):
                ttl = await db.redis_backend.client.ttl(key)
                return max(0, ttl)
            block_data = await db.get(key)
            if block_data and isinstance(block_data, dict):
                blocked_at = block_data.get("blocked_at", 0)
                duration = block_data.get("duration", 0)
                remaining = max(0, int((blocked_at + duration) - time.time()))
                return remaining
            return 0
        except Exception as e:
            logger.error(f"Block TTL error: {e}")
            return 3600

    async def _memory_fallback_check(
        self, identifier: str, max_requests: int, window_seconds: int, cost: int
    ) -> tuple[RateLimitStatus, dict[str, Any]]:
        now = time.time()
        window_start = now - window_seconds

        if not self._fallback_active:
            self._fallback_active = True
            logger.warning("In-memory fallback rate limiter activated")

        if identifier not in self._memory_fallback:
            self._memory_fallback[identifier] = []

        self._memory_fallback[identifier] = [
            (ts, c)
            for ts, c in self._memory_fallback[identifier]
            if window_start < ts <= now
        ]

        current_count = sum(c for _, c in self._memory_fallback[identifier])

        if current_count + cost > max_requests:
            remaining = 0
            logger.warning(f"In-memory fallback: Rate limit exceeded for {identifier}")
            return RateLimitStatus.LIMITED, {
                "allowed": False,
                "remaining": remaining,
                "reset_at": window_start + window_seconds,
                "current_count": current_count,
                "limit": max_requests,
                "fallback_mode": True,
            }

        self._memory_fallback[identifier].append((now, cost))
        remaining = max_requests - (current_count + cost)

        return RateLimitStatus.ALLOWED, {
            "allowed": True,
            "remaining": remaining,
            "reset_at": now + window_seconds,
            "current_count": current_count + cost,
            "limit": max_requests,
            "fallback_mode": True,
        }

    async def _record_violation(self, identifier: str) -> int:
        try:
            key = f"{self.prefix_violations}{identifier}"

            if (
                hasattr(db, "redis_backend")
                and db.redis_backend.client
                and await db._should_attempt_redis()
            ):
                count = await db.redis_backend.client.incr(key)
                if count == 1:
                    await db.redis_backend.client.expire(key, 3600)
            else:
                async with self._stored_counter_lock:
                    current_count = int(await db.get(key) or 0)
                    count = current_count + 1
                    if not await db.set(key, count, expire=3600):
                        raise RuntimeError(
                            "Rate-limit violation write was not confirmed"
                        )

            logger.warning(f"Rate limit violation #{count} for {identifier}")
            return count

        except Exception as e:
            logger.error(f"Violation recording error: {e}")
            return 0

    async def _block_identifier(self, identifier: str, duration: int):
        try:
            key = f"{self.prefix_blocked}{identifier}"
            block_data = {
                "blocked_at": time.time(),
                "duration": duration,
                "reason": "rate_limit_violations",
                "block_id": hashlib.md5(
                    f"{identifier}{time.time()}".encode(), usedforsecurity=False
                ).hexdigest(),
                "environment": (
                    "production" if get_config().is_production else "development"
                ),
            }

            await db.set(key, block_data, expire=duration)
            await self._log_blocking_event(identifier, duration)
            logger.warning(
                f"Blocked {identifier} for {duration} seconds due to rate limit violations"
            )

        except Exception as e:
            logger.error(f"Blocking error: {e}")
            try:
                simple_key = f"{self.prefix_blocked}{identifier}"
                await db.set(simple_key, {"blocked": True}, expire=duration)
            except Exception as e:
                logger.warning(f"Could not block rate limit for {identifier}: {e}")

    async def reset_rate_limit(self, identifier: str):
        try:
            keys_to_delete = [
                f"{self.prefix_requests}{identifier}",
                f"{self.prefix_violations}{identifier}",
                f"{self.prefix_blocked}{identifier}",
                f"{self.prefix_failed}{identifier}",
            ]

            for key in keys_to_delete:
                await db.delete(key)

            logger.info(f"Rate limit reset for {identifier}")

        except Exception as e:
            logger.error(f"Rate limit reset error: {e}")

    async def record_failed_attempt(
        self, identifier: str, max_attempts: int = 5
    ) -> tuple[int, bool]:
        try:
            key = f"{self.prefix_failed}{identifier}"

            if (
                hasattr(db, "redis_backend")
                and db.redis_backend.client
                and await db._should_attempt_redis()
            ):
                attempts = await db.redis_backend.client.incr(key)
                if attempts == 1:
                    await db.redis_backend.client.expire(key, 900)
            else:
                async with self._stored_counter_lock:
                    current = await db.get(key) or 0
                    attempts = current + 1
                    if not await db.set(key, attempts, expire=900):
                        raise RuntimeError("Failed-attempt write was not confirmed")

            is_blocked = attempts >= max_attempts

            if is_blocked:
                block_duration = min(3600 * attempts, 86400)
                await self._block_identifier(identifier, block_duration)
                logger.warning(f"Blocked {identifier} after {attempts} failed attempts")

            return attempts, is_blocked

        except Exception as e:
            logger.error(f"Failed attempt recording error: {e}")
            return 0, False

    async def reset_failed_attempts(self, identifier: str):
        try:
            key = f"{self.prefix_failed}{identifier}"
            await db.delete(key)
            logger.debug(f"Reset failed attempts for {identifier}")

        except Exception as e:
            logger.error(f"Failed attempts reset error: {e}")

    async def get_rate_limit_status(self, identifier: str) -> dict[str, Any]:
        try:
            status = {
                "identifier": identifier,
                "timestamp": datetime.now(UTC).isoformat(),
            }

            if await self._is_blocked(identifier):
                status["blocked"] = True
                status["block_ttl"] = await self._get_block_ttl(identifier)
            else:
                status["blocked"] = False

            key = f"{self.prefix_requests}{identifier}"
            now = time.time()
            window_start = now - self.window_seconds

            if (
                hasattr(db, "redis_backend")
                and db.redis_backend.client
                and await db._should_attempt_redis()
            ):
                count, total_cost = await self._redis_window_totals(
                    key, window_start, now
                )
            else:
                active = self._active_stored_requests(
                    await db.get(key), window_start, now
                )
                count = len(active)
                total_cost = sum(weight for _, weight in active)

            status["current_requests"] = count
            status["current_cost"] = total_cost
            status["max_requests"] = self.max_requests

            violations_key = f"{self.prefix_violations}{identifier}"
            violations = await db.get(violations_key)
            status["violations"] = int(violations) if violations else 0

            failed_key = f"{self.prefix_failed}{identifier}"
            failed = await db.get(failed_key)
            status["failed_attempts"] = int(failed) if failed else 0

            return status

        except Exception as e:
            logger.error(f"Status retrieval error: {e}")
            return {"error": str(e)}

    async def cleanup_expired_entries(self):
        try:
            logger.debug("Rate limit cleanup completed")
        except Exception as e:
            logger.error(f"Cleanup error: {e}")

    async def _log_blocking_event(self, identifier: str, duration: int):
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="rate_limit_block",
                details={
                    "identifier": identifier,
                    "duration": duration,
                    "timestamp": datetime.now(UTC).isoformat(),
                },
                severity="high",
            )

        except Exception as e:
            logger.error(f"Failed to log blocking event: {e}")


redis_rate_limiter = RedisRateLimiter()
