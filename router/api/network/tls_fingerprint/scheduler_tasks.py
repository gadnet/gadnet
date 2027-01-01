#!/usr/bin/env python3

import asyncio
from collections.abc import Awaitable, Callable

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)


async def refresh_feeds_due() -> None:
    from datetime import UTC, datetime, timedelta

    from .feed_manager import refresh_feed
    from .manager import tls_fingerprint_manager

    feeds = await tls_fingerprint_manager.list_feeds()

    for feed in feeds:
        if not feed.enabled:
            continue

        if feed.last_refresh:
            next_refresh = feed.last_refresh + timedelta(
                minutes=feed.refresh_interval_minutes
            )
            if datetime.now(UTC) < next_refresh:
                continue

        try:
            result = await refresh_feed(feed.feed_id)
            if not result.get("success"):
                _logger.warning(
                    f"Feed '{feed.name}' refresh failed: {result.get('errors')}"
                )
        except Exception as e:
            _logger.error(f"Feed '{feed.name}' refresh error: {e}")


async def cleanup_expired_entries() -> None:
    from datetime import UTC, datetime

    from .manager import tls_fingerprint_manager

    now = datetime.now(UTC)
    entries, total = await tls_fingerprint_manager.list_entries(page=1, per_page=10000)

    removed = 0
    for entry in entries:
        if entry.expires_at and entry.expires_at < now:
            await tls_fingerprint_manager.delete_entry(entry.entry_id)
            removed += 1

    if removed:
        _logger.info(f"TLS-FP: Cleaned up {removed} expired entries")


async def cleanup_expired_rules() -> None:
    from .enforcer import tls_enforcer

    await tls_enforcer.cleanup_expired()
    await tls_enforcer.reconcile_blocks()


async def flush_observed_buffer() -> None:
    from .manager import tls_fingerprint_manager

    count = await tls_fingerprint_manager.flush_observed_buffer()
    if count:
        _logger.debug(f"TLS-FP: Flushed {count} observed fingerprints to Redis")


async def aggregate_connection_geography() -> None:
    from ..connection_geography import connection_geography_aggregator

    try:
        await connection_geography_aggregator.aggregate()
    except Exception as e:
        _logger.debug(f"Connection geography aggregation error: {e}")


async def setup_tls_fingerprint_scheduler() -> None:
    try:
        from api.scheduling import get_scheduler
        from api.scheduling.scheduler import warn_if_scheduler_idle

        scheduler = get_scheduler()
        if scheduler is None:
            _logger.warning("Scheduler not available for TLS fingerprint tasks")
            return

        scheduler.add_job(
            refresh_feeds_due,
            "interval",
            minutes=30,
            id="tls_fp_feed_refresh",
            replace_existing=True,
            name="TLS Fingerprint Feed Refresh",
        )

        scheduler.add_job(
            cleanup_expired_entries,
            "interval",
            hours=1,
            id="tls_fp_entry_cleanup",
            replace_existing=True,
            name="TLS Fingerprint Entry Cleanup",
        )

        scheduler.add_job(
            aggregate_connection_geography,
            "interval",
            seconds=60,
            id="tls_fp_connection_geography",
            replace_existing=True,
            name="TLS Fingerprint Connection Geography",
        )

        warn_if_scheduler_idle("setup_tls_fingerprint_scheduler")
        _logger.info("TLS fingerprint scheduler tasks registered")

    except Exception as e:
        _logger.warning(f"Failed to setup TLS fingerprint scheduler: {e}")


_web_job_tasks: list[asyncio.Task] = []


async def _interval_loop(
    coro_factory: Callable[[], Awaitable[None]],
    interval_seconds: float,
    name: str,
    *,
    run_first: bool = False,
) -> None:
    while True:
        try:
            if not run_first:
                await asyncio.sleep(interval_seconds)
            run_first = False
            await coro_factory()
            await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            _logger.info(f"TLS-FP {name} loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"TLS-FP {name} loop error: {e}")


def start_tls_fingerprint_web_jobs() -> None:
    global _web_job_tasks

    if any(not t.done() for t in _web_job_tasks):
        return

    from api.core.config import get_config

    try:
        cfg = get_config().security
        flush_sec = cfg.TLS_FP_OBSERVED_FLUSH_SEC
        cleanup_sec = cfg.TLS_FP_BLOCK_RECONCILE_INTERVAL_SEC or 60
    except Exception:
        flush_sec, cleanup_sec = 5, 60

    _web_job_tasks = [
        asyncio.create_task(
            _interval_loop(flush_observed_buffer, flush_sec, "flush-observed"),
            name="gadnet_tlsfp_flush_observed",
        ),
        asyncio.create_task(
            _interval_loop(
                cleanup_expired_rules,
                cleanup_sec,
                "rule-cleanup",
                run_first=True,
            ),
            name="gadnet_tlsfp_rule_cleanup",
        ),
    ]
    _logger.info(
        "TLS-FP web-side loops started (flush %ss, rule cleanup %ss)",
        flush_sec,
        cleanup_sec,
    )


async def stop_tls_fingerprint_web_jobs() -> None:
    global _web_job_tasks

    for task in _web_job_tasks:
        task.cancel()
    for task in _web_job_tasks:
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception as e:  # noqa: BLE001
            _logger.warning(f"TLS-FP web job stop failed: {e}")
    _web_job_tasks = []


__all__ = [
    "aggregate_connection_geography",
    "cleanup_expired_entries",
    "cleanup_expired_rules",
    "flush_observed_buffer",
    "refresh_feeds_due",
    "setup_tls_fingerprint_scheduler",
    "start_tls_fingerprint_web_jobs",
    "stop_tls_fingerprint_web_jobs",
]
