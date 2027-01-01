#!/usr/bin/env python3

import asyncio
import time
from collections import OrderedDict
from enum import Enum
from functools import cache
from typing import Any

from ....core.database import db
from ...logging.logger_factory import get_module_logger
from .limiter import UnifiedRateLimiter, unified_rate_limiter
from .types import RateLimitStatus


class AuthRateLimitLevel(Enum):

    NORMAL = "normal"
    ELEVATED = "elevated"
    HIGH = "high"
    CRITICAL = "critical"
    BLOCKED = "blocked"


class EnhancedAuthRateLimiter:

    @staticmethod
    def _parse_rate_limit(rate_str: str) -> tuple[int, int]:
        from .types import parse_rate_limit

        return parse_rate_limit(rate_str)

    def __init__(self, base_limiter: UnifiedRateLimiter | None = None):
        self.base_limiter = (
            base_limiter if base_limiter is not None else UnifiedRateLimiter()
        )

        self._threat_level_cache: OrderedDict[str, tuple[AuthRateLimitLevel, float]] = (
            OrderedDict()
        )
        self._threat_cache_ttl: float = 30.0

        import os

        self.MAX_THREAT_CACHE_SIZE: int = int(
            os.getenv("ZT_MAX_THREAT_CACHE_SIZE", "1000")
        )

        self._cache_lock = asyncio.Lock()

        try:
            from ....core.config import get_config

            cfg = get_config()
            login_count, login_window = self._parse_rate_limit(
                cfg.security.AUTH_RATE_LIMIT
            )
        except (RuntimeError, ImportError):
            from ....core.config import _get_system_value

            login_count, login_window = self._parse_rate_limit(
                _get_system_value("RATE_LIMIT_LOGIN", "5/minute")
            )

        self.auth_limits = self._configured_auth_limits(login_count, login_window)

        try:
            self.failure_thresholds = {
                "elevated": cfg.security.AUTH_FAILURE_THRESHOLD_ELEVATED,
                "high": cfg.security.AUTH_FAILURE_THRESHOLD_HIGH,
                "critical": cfg.security.AUTH_FAILURE_THRESHOLD_CRITICAL,
                "blocked": cfg.security.AUTH_FAILURE_THRESHOLD_BLOCKED,
            }
        except (RuntimeError, NameError):
            from ....core.config import _get_system_value

            self.failure_thresholds = {
                "elevated": _get_system_value(
                    "AUTH_FAILURE_THRESHOLD_ELEVATED", 3, int
                ),
                "high": _get_system_value("AUTH_FAILURE_THRESHOLD_HIGH", 5, int),
                "critical": _get_system_value(
                    "AUTH_FAILURE_THRESHOLD_CRITICAL", 10, int
                ),
                "blocked": _get_system_value("AUTH_FAILURE_THRESHOLD_BLOCKED", 20, int),
            }

        try:
            self.block_durations = {
                "temporary": cfg.security.AUTH_BLOCK_TEMPORARY,
                "short": cfg.security.AUTH_BLOCK_SHORT,
                "medium": cfg.security.AUTH_BLOCK_MEDIUM,
                "long": cfg.security.AUTH_BLOCK_LONG,
                "permanent": cfg.security.AUTH_BLOCK_PERMANENT,
            }
        except (RuntimeError, NameError):
            from ....core.config import _get_system_value

            self.block_durations = {
                "temporary": _get_system_value("AUTH_BLOCK_TEMPORARY", 300, int),
                "short": _get_system_value("AUTH_BLOCK_SHORT", 1800, int),
                "medium": _get_system_value("AUTH_BLOCK_MEDIUM", 7200, int),
                "long": _get_system_value("AUTH_BLOCK_LONG", 86400, int),
                "permanent": _get_system_value("AUTH_BLOCK_PERMANENT", 2592000, int),
            }

        self.honeypot_patterns = [
            "admin",
            "root",
            "administrator",
            "test",
            "user",
            "123456",
            "password",
            "qwerty",
            "abc123",
        ]

        get_module_logger(__name__).info(
            "Enhanced authentication rate limiter initialized"
        )

    def _configured_auth_limits(
        self, login_count: int, login_window: int
    ) -> dict[str, dict[str, tuple[int, int]]]:
        from ....core.config import _get_system_value

        def tiers(prefix: str, defaults: tuple[str, str, str, str]):
            return {
                name: self._parse_rate_limit(
                    _get_system_value(f"{prefix}_{name.upper()}", default)
                )
                for name, default in zip(
                    ("normal", "elevated", "high", "critical"), defaults, strict=True
                )
            }

        return {
            "webauthn": tiers("WEBAUTHN_RATE", ("20/300", "10/300", "5/300", "3/600")),
            "certificate": tiers("CERT_PIN_RATE", ("5/60", "3/60", "2/60", "1/120")),
            "login": {
                "normal": (login_count, login_window),
                "elevated": (max(1, login_count // 2), login_window),
                "high": (max(1, login_count // 3), login_window),
                "critical": (1, max(login_window, 300)),
            },
        }

    async def check_auth_rate_limit(
        self, identifier: str, auth_type: str, request_metadata: dict | None = None
    ) -> tuple[bool, dict[str, Any]]:
        try:
            from ...setup import is_pre_admin_phase

            if await is_pre_admin_phase():
                return True, {
                    "allowed": True,
                    "threat_level": AuthRateLimitLevel.NORMAL.value,
                    "reason": "pre_admin_phase_bypass",
                }

            if await self._is_permanently_blocked(identifier):
                return False, {
                    "allowed": False,
                    "reason": "permanently_blocked",
                    "message": "Access permanently denied",
                }

            if request_metadata and await self._check_honeypot(request_metadata):
                await self._handle_honeypot_detection(identifier)
                return False, {
                    "allowed": False,
                    "reason": "honeypot_triggered",
                    "message": "Invalid request detected",
                }

            threat_level = await self._get_threat_level(identifier)

            if threat_level in [
                AuthRateLimitLevel.HIGH,
                AuthRateLimitLevel.CRITICAL,
                AuthRateLimitLevel.BLOCKED,
            ]:
                get_module_logger(__name__).warning(
                    f"Authentication blocked due to {threat_level.value} threat level: {identifier}"
                )
                return False, {
                    "allowed": False,
                    "reason": "threat_level_block",
                    "threat_level": threat_level.value,
                    "message": f"Access denied due to {threat_level.value} threat level",
                }

            limits = self.auth_limits.get(auth_type, self.auth_limits["login"])
            max_requests, window_seconds = limits.get(
                threat_level.value, limits["normal"]
            )

            status, details = await self.base_limiter.check_rate_limit(
                identifier=f"auth:{auth_type}:{identifier}",
                max_requests=max_requests,
                window_seconds=window_seconds,
            )

            return await self._apply_auth_rate_limit_result(
                identifier, threat_level, status, details
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Auth rate limit check error: {e}")
            return False, {
                "allowed": False,
                "reason": "rate_limit_error",
                "error": str(e),
            }

    async def _apply_auth_rate_limit_result(
        self,
        identifier: str,
        threat_level: AuthRateLimitLevel,
        status: RateLimitStatus,
        details: dict[str, Any],
    ) -> tuple[bool, dict[str, Any]]:
        if details.get("storage_failed"):
            return False, {"allowed": False, "reason": "rate_limit_error"}

        if status in [RateLimitStatus.BLOCKED, RateLimitStatus.LIMITED]:
            await self._escalate_threat_level(identifier)
            return False, {
                "allowed": False,
                "reason": "rate_limit_exceeded",
                "threat_level": threat_level.value,
                "retry_after": details.get("reset_at", 0) - time.time(),
            }

        if threat_level == AuthRateLimitLevel.ELEVATED:
            delay = await self._calculate_progressive_delay(identifier, threat_level)
            if delay > 0:
                return False, {
                    "allowed": False,
                    "reason": "progressive_delay",
                    "threat_level": threat_level.value,
                    "delay_seconds": delay,
                }

        return True, {
            "allowed": True,
            "threat_level": threat_level.value,
            "remaining": details.get("remaining", 0),
            "reset_at": details.get("reset_at", 0),
        }

    async def record_auth_failure(
        self,
        identifier: str,
        auth_type: str,
        failure_reason: str | None = None,
        reason: str | None = None,
    ):
        failure_reason = failure_reason or reason or "unspecified"
        try:
            failure_key = f"auth_failures:{identifier}"
            failures = await db.get(failure_key) or {"count": 0, "timestamps": []}

            failures["count"] += 1
            failures["timestamps"].append(time.time())

            cutoff_time = time.time() - 3600
            failures["timestamps"] = [
                ts for ts in failures["timestamps"] if ts > cutoff_time
            ]

            await db.set(failure_key, failures, expire=3600)

            await self._update_threat_level(identifier, failures["count"])

            get_module_logger(__name__).warning(
                f"Auth failure recorded for {identifier}: {auth_type}/{failure_reason}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to record auth failure: {e}")

    async def record_auth_success(self, identifier: str):
        try:
            threat_level = await self._get_threat_level(identifier)

            if threat_level not in [
                AuthRateLimitLevel.BLOCKED,
                AuthRateLimitLevel.CRITICAL,
            ]:
                await db.delete(f"auth_failures:{identifier}")

                if threat_level == AuthRateLimitLevel.HIGH:
                    await self._set_threat_level(
                        identifier, AuthRateLimitLevel.ELEVATED
                    )
                elif threat_level == AuthRateLimitLevel.ELEVATED:
                    await self._set_threat_level(identifier, AuthRateLimitLevel.NORMAL)

            get_module_logger(__name__).info(f"Auth success recorded for {identifier}")

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to record auth success: {e}")

    async def _get_threat_level(self, identifier: str) -> AuthRateLimitLevel:
        try:
            async with self._cache_lock:
                now = time.monotonic()
                cached = self._threat_level_cache.get(identifier)
                if cached and now - cached[1] < self._threat_cache_ttl:
                    self._threat_level_cache.move_to_end(identifier)
                    return cached[0]
                self._threat_level_cache.pop(identifier, None)

            record = await db.get(f"threat_level:{identifier}")
            level = AuthRateLimitLevel(
                record.get("level", "normal") if record else "normal"
            )
            async with self._cache_lock:
                cached = self._threat_level_cache.get(identifier)
                if cached and cached[1] >= now:
                    return cached[0]
                self._store_cached_threat_level(identifier, level, now)
            return level
        except Exception:
            return AuthRateLimitLevel.NORMAL

    def _store_cached_threat_level(
        self, identifier: str, level: AuthRateLimitLevel, observed_at: float
    ) -> None:
        self._threat_level_cache[identifier] = (level, observed_at)
        self._threat_level_cache.move_to_end(identifier)
        if len(self._threat_level_cache) > self.MAX_THREAT_CACHE_SIZE:
            self._threat_level_cache.popitem(last=False)

    async def _set_threat_level(self, identifier: str, level: AuthRateLimitLevel):
        try:
            threat_data = {"level": level.value, "updated_at": time.time()}

            expire_times = {
                AuthRateLimitLevel.NORMAL: 3600,
                AuthRateLimitLevel.ELEVATED: 7200,
                AuthRateLimitLevel.HIGH: 14400,
                AuthRateLimitLevel.CRITICAL: 86400,
                AuthRateLimitLevel.BLOCKED: 2592000,
            }

            expire = expire_times.get(level, 3600)
            await db.set(f"threat_level:{identifier}", threat_data, expire=expire)

            async with self._cache_lock:
                self._store_cached_threat_level(identifier, level, time.monotonic())

            get_module_logger(__name__).info(
                f"Threat level set to {level.value} for {identifier}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to set threat level: {e}")

    async def _update_threat_level(self, identifier: str, failure_count: int):
        if failure_count >= self.failure_thresholds["blocked"]:
            await self._set_threat_level(identifier, AuthRateLimitLevel.BLOCKED)
            await self._add_to_blocklist(identifier, "excessive_failures")
        elif failure_count >= self.failure_thresholds["critical"]:
            await self._set_threat_level(identifier, AuthRateLimitLevel.CRITICAL)
        elif failure_count >= self.failure_thresholds["high"]:
            await self._set_threat_level(identifier, AuthRateLimitLevel.HIGH)
        elif failure_count >= self.failure_thresholds["elevated"]:
            await self._set_threat_level(identifier, AuthRateLimitLevel.ELEVATED)

    async def _escalate_threat_level(self, identifier: str):
        current_level = await self._get_threat_level(identifier)

        escalation_map = {
            AuthRateLimitLevel.NORMAL: AuthRateLimitLevel.ELEVATED,
            AuthRateLimitLevel.ELEVATED: AuthRateLimitLevel.HIGH,
            AuthRateLimitLevel.HIGH: AuthRateLimitLevel.CRITICAL,
            AuthRateLimitLevel.CRITICAL: AuthRateLimitLevel.BLOCKED,
        }

        new_level = escalation_map.get(current_level, AuthRateLimitLevel.BLOCKED)
        await self._set_threat_level(identifier, new_level)

        if new_level == AuthRateLimitLevel.BLOCKED:
            await self._add_to_blocklist(identifier, "rate_limit_escalation")

    async def _calculate_progressive_delay(
        self, identifier: str, threat_level: AuthRateLimitLevel
    ) -> int:
        try:
            base_delays = {
                AuthRateLimitLevel.ELEVATED: 2,
                AuthRateLimitLevel.HIGH: 5,
                AuthRateLimitLevel.CRITICAL: 10,
            }

            base_delay = base_delays.get(threat_level, 0)

            attempt_key = f"auth_attempts:{identifier}"
            attempts = int(await db.get(attempt_key) or 0)

            exponential_factor = min(2 ** min(attempts, 5), 32)
            delay = base_delay * exponential_factor

            return min(delay, 300)

        except Exception:
            return 0

    async def _check_honeypot(self, request_metadata: dict) -> bool:
        try:
            username = request_metadata.get("username", "").lower()
            password = request_metadata.get("password", "").lower()

            for pattern in self.honeypot_patterns:
                if pattern in username or pattern in password:
                    get_module_logger(__name__).warning(
                        f"Honeypot pattern detected: {pattern}"
                    )
                    return True

            user_agent = request_metadata.get("user_agent", "").lower()
            suspicious_agents = ["bot", "scanner", "spider", "crawler", "hack"]

            for agent in suspicious_agents:
                if agent in user_agent:
                    get_module_logger(__name__).warning(
                        f"Suspicious user agent detected: {user_agent}"
                    )
                    return True

            return False

        except Exception:
            return False

    async def _handle_honeypot_detection(self, identifier: str):
        try:
            await self._set_threat_level(identifier, AuthRateLimitLevel.BLOCKED)
            await self._add_to_blocklist(identifier, "honeypot_triggered")

            get_module_logger(__name__).critical(
                f"Honeypot triggered - blocking {identifier}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to handle honeypot detection: {e}"
            )

    async def _is_permanently_blocked(self, identifier: str) -> bool:
        try:
            blocklist = await db.get(f"permanent_blocklist:{identifier}")
            return blocklist is not None

        except Exception:
            return False

    async def _add_to_blocklist(self, identifier: str, reason: str):
        try:
            blocklist_data = {
                "identifier": identifier,
                "reason": reason,
                "blocked_at": time.time(),
            }

            await db.set(
                f"permanent_blocklist:{identifier}",
                blocklist_data,
                expire=self.block_durations["permanent"],
            )

            get_module_logger(__name__).critical(
                f"Added {identifier} to permanent blocklist: {reason}"
            )

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to add to blocklist: {e}")

    async def get_rate_limit_status(self, identifier: str) -> dict:
        try:
            threat_level = await self._get_threat_level(identifier)
            failures = await db.get(f"auth_failures:{identifier}")
            is_blocked = await self._is_permanently_blocked(identifier)

            return {
                "identifier": identifier,
                "threat_level": threat_level.value,
                "failure_count": failures.get("count", 0) if failures else 0,
                "is_blocked": is_blocked,
                "timestamp": time.time(),
            }

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get rate limit status: {e}")
            return {}


@cache
def get_enhanced_auth_rate_limiter() -> EnhancedAuthRateLimiter:
    return EnhancedAuthRateLimiter(base_limiter=unified_rate_limiter)
