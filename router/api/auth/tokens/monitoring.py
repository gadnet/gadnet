#!/usr/bin/env python3

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.database import db
from ...core.db_utils.constants import TTL_AUDIT_LOG
from ...infrastructure.logging.logger_factory import get_module_logger


@dataclass
class TokenMetrics:

    total_tokens_created: int = 0
    total_tokens_refreshed: int = 0
    total_tokens_revoked: int = 0
    total_tokens_blacklisted: int = 0
    active_tokens: int = 0
    failed_refresh_attempts: int = 0
    blacklist_hits: int = 0
    average_token_lifetime_seconds: float = 0.0
    tokens_by_user: dict[str, int] = None
    recent_events: list[dict[str, Any]] = None

    def __post_init__(self):
        if self.tokens_by_user is None:
            self.tokens_by_user = {}
        if self.recent_events is None:
            self.recent_events = []


class TokenMonitor:

    def __init__(self):
        self.metrics = TokenMetrics()
        self._metrics_lock = asyncio.Lock()
        self._event_buffer = []
        self._max_events = 100

    async def record_token_refreshed(
        self, username: str, session_id: str, ip_address: str
    ):
        async with self._metrics_lock:
            self.metrics.total_tokens_refreshed += 1

            event = {
                "event_type": "token_refreshed",
                "timestamp": datetime.now(UTC).isoformat(),
                "username": username,
                "session_id": session_id,
                "ip_address": ip_address,
            }
            await self._add_event(event)

            await self._update_redis_metrics("token_refreshed", username)

        get_module_logger(__name__).debug(
            f"Token refreshed: {username} from {ip_address}"
        )

    async def record_failed_refresh(
        self, username: str | None, ip_address: str, reason: str
    ):
        async with self._metrics_lock:
            self.metrics.failed_refresh_attempts += 1

            event = {
                "event_type": "failed_refresh",
                "timestamp": datetime.now(UTC).isoformat(),
                "username": username or "unknown",
                "ip_address": ip_address,
                "reason": reason,
            }
            await self._add_event(event)

            await self._update_redis_metrics("failed_refresh", username or ip_address)

            await self._check_refresh_brute_force(ip_address)

        get_module_logger(__name__).warning(
            f"Failed token refresh: {username or 'unknown'} from {ip_address} ({reason})"
        )

    async def get_metrics(self) -> dict[str, Any]:
        async with self._metrics_lock:
            if self.metrics.total_tokens_revoked > 0:
                self.metrics.average_token_lifetime_seconds = 1800

            return {
                "summary": {
                    "total_created": self.metrics.total_tokens_created,
                    "total_refreshed": self.metrics.total_tokens_refreshed,
                    "total_revoked": self.metrics.total_tokens_revoked,
                    "total_blacklisted": self.metrics.total_tokens_blacklisted,
                    "currently_active": self.metrics.active_tokens,
                },
                "security": {
                    "failed_refresh_attempts": self.metrics.failed_refresh_attempts,
                    "blacklist_hits": self.metrics.blacklist_hits,
                    "suspicious_revocations": sum(
                        1
                        for e in self.metrics.recent_events
                        if e.get("event_type") == "token_revoked"
                        and e.get("reason") in ["security", "suspicious_activity"]
                    ),
                },
                "performance": {
                    "average_token_lifetime_seconds": self.metrics.average_token_lifetime_seconds,
                    "refresh_success_rate": self._calculate_refresh_success_rate(),
                },
                "per_user": self.metrics.tokens_by_user,
                "recent_events": self.metrics.recent_events[-20:],
                "generated_at": datetime.now(UTC).isoformat(),
            }

    async def get_user_token_stats(self, username: str) -> dict[str, Any]:
        try:
            user_events_key = f"token_events:user:{username}"
            user_data = await db.get(user_events_key) or {}

            return {
                "username": username,
                "active_tokens": self.metrics.tokens_by_user.get(username, 0),
                "total_created": user_data.get("created", 0),
                "total_refreshed": user_data.get("refreshed", 0),
                "total_revoked": user_data.get("revoked", 0),
                "last_activity": user_data.get("last_activity"),
                "suspicious_activity": user_data.get("suspicious", False),
            }

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to get user token stats for {username}: {e}"
            )
            return {"error": str(e)}

    async def _add_event(self, event: dict[str, Any]):
        self.metrics.recent_events.append(event)

        if len(self.metrics.recent_events) > self._max_events:
            self.metrics.recent_events = self.metrics.recent_events[-self._max_events :]

    async def _update_redis_metrics(self, event_type: str, identifier: str):
        try:
            metrics_key = (
                f"token_metrics:{event_type}:{datetime.now(UTC).date().isoformat()}"
            )

            current = await db.get(metrics_key) or {"count": 0}
            current["count"] = current.get("count", 0) + 1
            current["last_update"] = datetime.now(UTC).isoformat()

            await db.set(metrics_key, current, expire=86400 * 30)

            if identifier:
                user_key = f"token_events:user:{identifier}"
                user_data = await db.get(user_key) or {}

                event_field = event_type.replace("token_", "")
                user_data[event_field] = user_data.get(event_field, 0) + 1
                user_data["last_activity"] = datetime.now(UTC).isoformat()

                await db.set(user_key, user_data, expire=TTL_AUDIT_LOG)

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to update Redis metrics: {e}")

    async def _check_refresh_brute_force(self, ip_address: str):
        try:
            failed_key = f"token_refresh_failed:{ip_address}"
            failed_count = await db.get(failed_key) or 0

            if failed_count > 10:
                from ...security.manager import security_manager

                await security_manager.log_security_event(
                    severity="CRITICAL",
                    event_type="token_refresh_brute_force",
                    details={
                        "ip_address": ip_address,
                        "failed_attempts": failed_count,
                        "timestamp": datetime.now(UTC).isoformat(),
                        "recommendation": "Consider blocking this IP address",
                    },
                )

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to check refresh brute force: {e}"
            )

    def _calculate_refresh_success_rate(self) -> float:
        total = (
            self.metrics.total_tokens_refreshed + self.metrics.failed_refresh_attempts
        )
        if total == 0:
            return 1.0

        return self.metrics.total_tokens_refreshed / total


token_monitor = TokenMonitor()
