#!/usr/bin/env python3

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from .advanced_cache import advanced_cache

_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _spawn_bg(coro, name: str) -> asyncio.Task:
    from ..infrastructure.tasks import spawn_bg as _spawn_bg_impl

    return _spawn_bg_impl(coro, name, registry=_BACKGROUND_TASKS, module_name=__name__)


class InvalidationStrategy(Enum):

    IMMEDIATE = "immediate"
    DELAYED = "delayed"
    BATCH = "batch"
    TIME_BASED = "time_based"
    EVENT_DRIVEN = "event_driven"


class CacheInvalidationManager:

    def __init__(self):
        self.invalidation_rules: dict[str, dict] = {}
        self.pending_invalidations: set[str] = set()
        self.event_handlers: dict[str, list[Callable]] = {}
        self._batch_task = None
        self._running = False

    async def start(self):
        get_module_logger(__name__).info("Starting cache invalidation manager...")

        self._running = True
        self._batch_task = asyncio.create_task(self._batch_invalidation_loop())

        await self._register_default_rules()

        get_module_logger(__name__).info("Cache invalidation manager started")

    async def stop(self):
        get_module_logger(__name__).info("Stopping cache invalidation manager...")

        self._running = False

        if self._batch_task:
            self._batch_task.cancel()
            await asyncio.gather(self._batch_task, return_exceptions=True)

        await self._process_pending_invalidations()

        get_module_logger(__name__).info("Cache invalidation manager stopped")

    def register_invalidation_rule(
        self,
        event: str,
        cache_tags: list[str],
        strategy: InvalidationStrategy = InvalidationStrategy.IMMEDIATE,
        delay_seconds: int = 0,
    ):
        self.invalidation_rules[event] = {
            "cache_tags": cache_tags,
            "strategy": strategy,
            "delay_seconds": delay_seconds,
            "registered_at": datetime.now(UTC),
        }

        get_module_logger(__name__).debug(
            f"Registered invalidation rule: {event} -> {cache_tags} ({strategy.value})"
        )

    async def invalidate_on_event(
        self, event: str, context: dict[str, Any] | None = None
    ):
        try:
            if event not in self.invalidation_rules:
                get_module_logger(__name__).debug(
                    f"No invalidation rule for event: {event}"
                )
                return

            rule = self.invalidation_rules[event]
            cache_tags = rule["cache_tags"]

            if isinstance(rule["strategy"], InvalidationStrategy):
                strategy = rule["strategy"]
            else:
                strategy = InvalidationStrategy(rule["strategy"])

            get_module_logger(__name__).info(
                f"Invalidating cache for event '{event}' with tags: {cache_tags}"
            )

            if strategy == InvalidationStrategy.IMMEDIATE:
                await self._immediate_invalidation(cache_tags, context)

            elif strategy == InvalidationStrategy.DELAYED:
                await self._delayed_invalidation(
                    cache_tags, rule["delay_seconds"], context
                )

            elif strategy == InvalidationStrategy.BATCH:
                await self._batch_invalidation(cache_tags, context)

            elif strategy == InvalidationStrategy.EVENT_DRIVEN:
                await self._event_driven_invalidation(event, cache_tags, context)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Cache invalidation error for event {event}: {e}"
            )

    async def invalidate_user_cache(self, user_id: str):
        try:
            user_tags = [f"user:{user_id}", "user_data", "sessions"]
            await advanced_cache.invalidate_by_tags(user_tags)

            get_module_logger(__name__).info(f"Invalidated cache for user: {user_id}")

        except Exception as e:
            get_module_logger(__name__).error(
                f"User cache invalidation error for {user_id}: {e}"
            )

    async def _immediate_invalidation(
        self, cache_tags: list[str], context: dict[str, Any] | None = None
    ):
        invalidated_count = await advanced_cache.invalidate_by_tags(cache_tags)
        get_module_logger(__name__).debug(
            f"Immediately invalidated {invalidated_count} cache entries"
        )

    async def _delayed_invalidation(
        self,
        cache_tags: list[str],
        delay_seconds: int,
        context: dict[str, Any] | None = None,
    ):

        async def delayed_task():
            await asyncio.sleep(delay_seconds)
            await self._immediate_invalidation(cache_tags, context)

        def restore_cancelled(task: asyncio.Task) -> None:
            if task.cancelled():
                self.pending_invalidations.update(cache_tags)

        task = _spawn_bg(delayed_task(), "cache_delayed_invalidation")
        task.add_done_callback(restore_cancelled)
        get_module_logger(__name__).debug(
            f"Scheduled delayed invalidation in {delay_seconds} seconds"
        )

    async def _batch_invalidation(
        self, cache_tags: list[str], context: dict[str, Any] | None = None
    ):
        for tag in cache_tags:
            self.pending_invalidations.add(tag)

        get_module_logger(__name__).debug(
            f"Added {len(cache_tags)} tags to batch invalidation queue"
        )

    async def _event_driven_invalidation(
        self, event: str, cache_tags: list[str], context: dict[str, Any] | None = None
    ):
        if event in self.event_handlers:
            for handler in self.event_handlers[event]:
                try:
                    await handler(cache_tags, context)
                except Exception as e:
                    get_module_logger(__name__).error(
                        f"Event handler error for {event}: {e}"
                    )

        await self._immediate_invalidation(cache_tags, context)

    async def _batch_invalidation_loop(self):
        while self._running:
            try:
                await asyncio.sleep(30)

                if self.pending_invalidations:
                    await self._process_pending_invalidations()

            except asyncio.CancelledError:
                break
            except Exception as e:
                get_module_logger(__name__).error(f"Batch invalidation loop error: {e}")

    async def _process_pending_invalidations(self):
        if not self.pending_invalidations:
            return

        tags_to_invalidate = list(self.pending_invalidations)
        self.pending_invalidations.clear()

        try:
            invalidated_count = await advanced_cache.invalidate_by_tags(
                tags_to_invalidate
            )
        except asyncio.CancelledError:
            self.pending_invalidations.update(tags_to_invalidate)
            raise

        get_module_logger(__name__).info(
            f"Batch invalidated {invalidated_count} cache entries for tags: {tags_to_invalidate}"
        )

    async def _register_default_rules(self):
        self.register_invalidation_rule(
            "user_login", ["user_data", "sessions"], InvalidationStrategy.IMMEDIATE
        )

        self.register_invalidation_rule(
            "user_logout", ["user_data", "sessions"], InvalidationStrategy.IMMEDIATE
        )

        self.register_invalidation_rule(
            "user_profile_updated",
            ["user_data"],
            InvalidationStrategy.DELAYED,
            delay_seconds=5,
        )

        self.register_invalidation_rule(
            "device_connected",
            ["devices", "network", "interfaces"],
            InvalidationStrategy.IMMEDIATE,
        )

        self.register_invalidation_rule(
            "device_disconnected",
            ["devices", "network", "interfaces"],
            InvalidationStrategy.IMMEDIATE,
        )

        self.register_invalidation_rule(
            "device_zone_changed",
            ["devices", "network", "zones"],
            InvalidationStrategy.IMMEDIATE,
        )

        self.register_invalidation_rule(
            "network_config_changed",
            ["network", "interfaces", "routing"],
            InvalidationStrategy.IMMEDIATE,
        )

        self.register_invalidation_rule(
            "firewall_rule_added",
            ["network", "firewall", "security"],
            InvalidationStrategy.IMMEDIATE,
        )

        self.register_invalidation_rule(
            "monitoring_data_updated",
            ["monitoring", "stats"],
            InvalidationStrategy.BATCH,
        )

        self.register_invalidation_rule(
            "security_alert", ["security", "monitoring"], InvalidationStrategy.IMMEDIATE
        )

        self.register_invalidation_rule(
            "auth_failure",
            ["security", "user_data"],
            InvalidationStrategy.DELAYED,
            delay_seconds=10,
        )

        get_module_logger(__name__).info("Registered default cache invalidation rules")

    async def get_invalidation_stats(self) -> dict[str, Any]:
        return {
            "total_rules": len(self.invalidation_rules),
            "pending_invalidations": len(self.pending_invalidations),
            "event_handlers": {
                event: len(handlers) for event, handlers in self.event_handlers.items()
            },
            "rules": {
                event: {
                    "cache_tags": rule["cache_tags"],
                    "strategy": (
                        rule["strategy"].value
                        if isinstance(rule["strategy"], InvalidationStrategy)
                        else rule["strategy"]
                    ),
                    "registered_at": rule["registered_at"].isoformat(),
                }
                for event, rule in self.invalidation_rules.items()
            },
        }


cache_invalidation_manager = CacheInvalidationManager()
