#!/usr/bin/env python3

from datetime import UTC, datetime, timedelta

try:
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
    from apscheduler.schedulers.base import STATE_RUNNING
    from apscheduler.triggers.interval import IntervalTrigger

    APSCHEDULER_AVAILABLE = True
except ImportError:
    APSCHEDULER_AVAILABLE = False
    AsyncIOScheduler = None
    IntervalTrigger = None

from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import derived_commits
from ...scheduling.scheduler import get_scheduler

_audit_silent_logger = get_module_logger(__name__)

JOB_ID_PREFIX = "dns_filter_refresh_"
CATEGORY_JOB_ID_PREFIX = "dns_category_refresh_"

OVERDUE_STAGGER_SECONDS = 30
FAILED_REFRESH_RETRY = timedelta(hours=1)


def _ensure_interval_job(
    scheduler,
    job_id: str,
    func,
    args: list,
    interval: timedelta,
    last_run: datetime | None,
    stagger_index: int,
    name: str,
    misfire_grace_time: int,
    *,
    advance: bool = False,
) -> bool:
    existing = scheduler.get_job(job_id)
    if existing is not None and getattr(existing.trigger, "interval", None) == interval:
        if advance:
            desired = datetime.now(UTC) + timedelta(
                seconds=OVERDUE_STAGGER_SECONDS * stagger_index
            )
            if existing.next_run_time is None or existing.next_run_time > desired:
                existing.modify(next_run_time=desired)
        return False

    now = datetime.now(UTC)
    next_run = (last_run + interval) if last_run and not advance else now
    if next_run <= now:
        next_run = now + timedelta(seconds=OVERDUE_STAGGER_SECONDS * stagger_index)

    scheduler.add_job(
        func,
        trigger=IntervalTrigger(seconds=int(interval.total_seconds())),
        id=job_id,
        name=name,
        args=args,
        replace_existing=True,
        next_run_time=next_run,
        misfire_grace_time=misfire_grace_time,
    )
    return True


def _retry_failed_job_soon(job_id: str) -> None:
    try:
        scheduler = get_scheduler()
        job = scheduler.get_job(job_id) if scheduler is not None else None
        if job is None:
            return
        interval = getattr(job.trigger, "interval", None) or FAILED_REFRESH_RETRY
        job.modify(
            next_run_time=datetime.now(UTC) + min(interval, FAILED_REFRESH_RETRY)
        )
    except Exception as _audit_exc:
        _audit_silent_logger.debug(
            "Could not reschedule failed refresh job %s", job_id, exc_info=_audit_exc
        )


async def refresh_source_task(source_id: str) -> None:
    try:
        from .manager import dns_filter_manager

        if not dns_filter_manager._initialized:
            await dns_filter_manager.initialize()

        with derived_commits():
            outcome = await dns_filter_manager.refresh_source_and_apply(source_id)

        if outcome.success:
            get_module_logger(__name__).debug(
                f"DNS source refresh completed: {source_id} - {outcome.message}"
            )
        elif outcome.error_code != "busy":
            get_module_logger(__name__).warning(
                f"DNS source refresh failed: {source_id} - {outcome.message}"
            )
            _retry_failed_job_soon(get_job_id(source_id))

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in DNS source refresh task for {source_id}: {e}"
        )


async def regenerate_all_rpz_task() -> None:
    try:
        from .manager import dns_filter_manager

        if not dns_filter_manager._initialized:
            await dns_filter_manager.initialize()

        with derived_commits():
            await dns_filter_manager.regenerate_all_zones_if_changed()

        get_module_logger(__name__).info("DNS filter RPZ regeneration completed")

    except Exception as e:
        get_module_logger(__name__).error(f"Error in RPZ regeneration task: {e}")


def get_job_id(source_id: str) -> str:
    return f"{JOB_ID_PREFIX}{source_id}"


async def schedule_source_refresh(
    source_id: str,
    interval_minutes: int,
    scheduler: AsyncIOScheduler | None = None,
    last_refresh: datetime | None = None,
    stagger_index: int = 0,
    catalog_changed: bool = False,
    rebuild_missing: bool = False,
) -> bool:
    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).debug(
            "APScheduler not available - cannot schedule source refresh"
        )
        return False

    try:
        if scheduler is None:
            scheduler = get_scheduler()
        if scheduler is None:
            return False

        created = _ensure_interval_job(
            scheduler,
            get_job_id(source_id),
            refresh_source_task,
            [source_id],
            timedelta(minutes=interval_minutes),
            last_refresh,
            stagger_index,
            name=f"DNS Filter Refresh: {source_id}",
            misfire_grace_time=60 * 5,
            advance=catalog_changed or rebuild_missing,
        )
        if created:
            get_module_logger(__name__).info(
                f"Scheduled DNS source refresh: {source_id} every "
                f"{interval_minutes} min"
            )
        return True

    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to schedule refresh for {source_id}: {e}"
        )
        return False


async def schedule_catalogue_refreshes(source_ids: list[str]) -> int:
    from .manager import dns_filter_manager

    scheduler = get_scheduler()
    if not dns_filter_manager._initialized or scheduler is None:
        return 0
    count = 0
    for source_id in dict.fromkeys(source_ids):
        source = await dns_filter_manager.get_source(source_id)
        if source is None or not source.enabled:
            continue
        count += bool(
            await schedule_source_refresh(
                source.source_id,
                source.refresh_interval_minutes,
                scheduler,
                last_refresh=source.last_refresh,
                stagger_index=count,
                catalog_changed=True,
            )
        )
    return count


async def unschedule_source_refresh(
    source_id: str, scheduler: AsyncIOScheduler | None = None
) -> bool:
    if not APSCHEDULER_AVAILABLE:
        return False

    try:
        if scheduler is None:
            scheduler = get_scheduler()
        if scheduler is None:
            return False

        job_id = get_job_id(source_id)
        scheduler.remove_job(job_id)

        get_module_logger(__name__).info(f"Unscheduled DNS source refresh: {source_id}")
        return True

    except Exception as e:
        get_module_logger(__name__).debug(
            f"Could not unschedule refresh for {source_id}: {e}"
        )
        return False


async def sync_scheduler_jobs() -> int:
    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).debug(
            "APScheduler not available - cannot sync scheduler jobs"
        )
        return 0

    try:
        from .manager import dns_filter_manager

        if not dns_filter_manager._initialized:
            await dns_filter_manager.initialize()

        scheduler = get_scheduler()
        if scheduler is None:
            return 0
        sources = await dns_filter_manager.list_sources()

        existing_jobs = {
            job.id for job in scheduler.get_jobs() if job.id.startswith(JOB_ID_PREFIX)
        }

        expected_jobs = {get_job_id(s.source_id) for s in sources if s.enabled}

        for job_id in existing_jobs - expected_jobs:
            try:
                scheduler.remove_job(job_id)
                get_module_logger(__name__).debug(f"Removed stale job: {job_id}")
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        count = 0
        for source in sources:
            if source.enabled:
                await schedule_source_refresh(
                    source.source_id,
                    source.refresh_interval_minutes,
                    scheduler,
                    last_refresh=source.last_refresh,
                    stagger_index=count,
                    rebuild_missing=(
                        source.last_refresh is None
                        and getattr(source, "last_attempt", None) is None
                        and getattr(source, "last_error", None) is None
                    ),
                    catalog_changed=bool(
                        getattr(source, "origin", None) == "gadnet"
                        and (
                            getattr(source, "status", None) == "error"
                            or (
                                getattr(source, "expected_sha256", None)
                                and source.expected_sha256
                                != getattr(source, "content_sha256", None)
                            )
                        )
                    ),
                )
                count += 1

        get_module_logger(__name__).info(
            f"DNS filter scheduler sync: {count} jobs active, "
            f"{len(existing_jobs - expected_jobs)} removed"
        )
        return count

    except Exception as e:
        get_module_logger(__name__).error(f"Failed to sync scheduler jobs: {e}")
        return 0


async def get_scheduled_jobs(
    *, include_categories: bool = False, require_active: bool = False
) -> dict[str, dict]:
    if not APSCHEDULER_AVAILABLE:
        if require_active:
            raise RuntimeError("DNS refresh scheduler unavailable")
        return {}

    try:
        scheduler = get_scheduler()
        if scheduler is None:
            if require_active:
                raise RuntimeError("DNS refresh scheduler unavailable")
            return {}
        if require_active and scheduler.state != STATE_RUNNING:
            raise RuntimeError("DNS refresh scheduler inactive")
        jobs = {}
        prefixes = (
            (JOB_ID_PREFIX, CATEGORY_JOB_ID_PREFIX)
            if include_categories
            else (JOB_ID_PREFIX,)
        )
        for job in scheduler.get_jobs():
            if prefix := next(
                (prefix for prefix in prefixes if job.id.startswith(prefix)), None
            ):
                next_run = getattr(job, "next_run_time", None)
                jobs[job.id] = {
                    "id": job.id,
                    "name": job.name,
                    "source_id": job.id.removeprefix(prefix),
                    "next_run": next_run.isoformat() if next_run else None,
                    "trigger": str(job.trigger),
                }

        return jobs

    except Exception as e:
        if require_active:
            raise
        get_module_logger(__name__).error(f"Failed to get scheduled jobs: {e}")
        return {}


async def trust_anchor_refresh_task() -> None:
    try:
        from .dns_protocol_manager import dns_protocol_manager

        if not getattr(dns_protocol_manager, "_initialized", False):
            await dns_protocol_manager.initialize()

        ok, msg = await dns_protocol_manager.update_trust_anchor()
        if ok:
            get_module_logger(__name__).info(f"DNSSEC trust anchor refresh OK: {msg}")
            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="dns_trust_anchor_refreshed",
                    username="system",
                    details={"detail": msg},
                    severity="low",
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F-DNS.2.9 audit best-effort)",
                    exc_info=_audit_exc,
                )
        else:
            get_module_logger(__name__).warning(
                f"DNSSEC trust anchor refresh FAILED: {msg}"
            )
            try:
                from ...infrastructure.logging.audit_logger import audit_logger

                await audit_logger.log_security_event(
                    event_type="dns_trust_anchor_refresh_failed",
                    username="system",
                    details={"error": msg},
                    severity="medium",
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F-DNS.2.9 audit best-effort)",
                    exc_info=_audit_exc,
                )
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in DNSSEC trust anchor refresh task: {e}", exc_info=True
        )


async def schedule_evaluator_task() -> None:
    try:
        from .schedule_evaluator import schedule_evaluator

        with derived_commits():
            await schedule_evaluator.tick()
    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in DNS schedule evaluator tick: {e}", exc_info=True
        )


async def setup_dns_filter_scheduler() -> None:
    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).warning(
            "APScheduler not available - DNS filter scheduler disabled"
        )
        return

    try:
        get_module_logger(__name__).info("Setting up DNS filter scheduler...")

        from .manager import dns_filter_manager

        await dns_filter_manager.initialize()

        from ...scheduling.scheduler import ensure_scheduler_started

        scheduler = ensure_scheduler_started()

        await sync_all_source_jobs()

        if scheduler is not None:
            from ...core.config import get_config

            dns_cfg = get_config().dns

            scheduler.add_job(
                regenerate_all_rpz_task,
                trigger=IntervalTrigger(seconds=dns_cfg.DNS_RPZ_REGEN_INTERVAL_SEC),
                id="dns_filter_rpz_regeneration",
                name="DNS Filter RPZ Regeneration",
                replace_existing=True,
                misfire_grace_time=60 * 30,
            )

            scheduler.add_job(
                trust_anchor_refresh_task,
                trigger=IntervalTrigger(weeks=1),
                id="dns_trust_anchor_refresh",
                name="DNSSEC Trust Anchor Refresh",
                replace_existing=True,
                misfire_grace_time=60 * 60 * 24,
            )
            get_module_logger(__name__).info(
                "Scheduled DNSSEC trust anchor refresh (weekly)"
            )

            scheduler.add_job(
                schedule_evaluator_task,
                trigger=IntervalTrigger(seconds=dns_cfg.DNS_SCHEDULE_TICK_SEC),
                id="dns_schedule_evaluator",
                name="DNS Schedule Evaluator",
                replace_existing=True,
                misfire_grace_time=120,
                next_run_time=datetime.now(UTC),
            )
            get_module_logger(__name__).info(
                "Scheduled DNS schedule evaluator (every %ss, first tick now)",
                dns_cfg.DNS_SCHEDULE_TICK_SEC,
            )

            if dns_cfg.DNS_SOURCE_SYNC_INTERVAL_SEC > 0:
                scheduler.add_job(
                    sync_all_source_jobs,
                    trigger=IntervalTrigger(
                        seconds=dns_cfg.DNS_SOURCE_SYNC_INTERVAL_SEC
                    ),
                    id="dns_filter_source_sync",
                    name="DNS Filter Source Job Sync",
                    replace_existing=True,
                    misfire_grace_time=300,
                )
                get_module_logger(__name__).info(
                    "Scheduled DNS filter source job sync (every %ss)",
                    dns_cfg.DNS_SOURCE_SYNC_INTERVAL_SEC,
                )

        from ...scheduling.scheduler import warn_if_scheduler_idle

        warn_if_scheduler_idle("setup_dns_filter_scheduler")

        get_module_logger(__name__).info("DNS filter scheduler setup complete")

    except Exception as e:
        get_module_logger(__name__).error(f"Failed to setup DNS filter scheduler: {e}")


async def sync_all_source_jobs() -> int:
    count = await sync_scheduler_jobs()
    try:
        from .category_manager import category_manager

        if not category_manager._initialized:
            await category_manager.initialize()
        count += await sync_category_scheduler_jobs()
    except Exception as e:
        get_module_logger(__name__).error(f"Category job sync failed: {e}")
    return count


async def refresh_sources_due() -> int:
    try:
        from .manager import dns_filter_manager

        if not dns_filter_manager._initialized:
            await dns_filter_manager.initialize()

        sources = await dns_filter_manager.list_sources()
        refreshed = 0
        now = datetime.now(UTC)

        for source in sources:
            if not source.enabled:
                continue

            if source.last_refresh:
                next_refresh = source.last_refresh + timedelta(
                    minutes=source.refresh_interval_minutes
                )
                if now < next_refresh:
                    continue

            outcome = await dns_filter_manager.refresh_source_detailed(source.source_id)
            if outcome.success and outcome.changed:
                refreshed += 1

        if refreshed > 0:
            get_module_logger(__name__).info(f"Refreshed {refreshed} DNS sources")
            await dns_filter_manager.apply_all_zones()

        return refreshed

    except Exception as e:
        get_module_logger(__name__).error(f"Error refreshing due sources: {e}")
        return 0


async def refresh_category_source_task(source_id: str) -> None:
    try:
        from .category_manager import category_manager

        if not category_manager._initialized:
            await category_manager.initialize()

        with derived_commits():
            success, message = await category_manager.refresh_category_source_and_apply(
                source_id
            )

        if success:
            get_module_logger(__name__).debug(
                f"Category source refresh completed: {source_id} - {message}"
            )
        else:
            get_module_logger(__name__).warning(
                f"Category source refresh failed: {source_id} - {message}"
            )
            _retry_failed_job_soon(get_category_job_id(source_id))

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in category source refresh task for {source_id}: {e}"
        )


async def regenerate_category_rpz_task() -> None:
    try:
        from .category_manager import category_manager

        if not category_manager._initialized:
            await category_manager.initialize()

        with derived_commits():
            ok, msg = await category_manager._trigger_reapply()
        get_module_logger(__name__).info(
            f"Category RPZ regeneration via single pipeline: ok={ok} {msg}"
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Error in category RPZ regeneration task: {e}"
        )


def get_category_job_id(source_id: str) -> str:
    return f"{CATEGORY_JOB_ID_PREFIX}{source_id}"


async def schedule_category_source_refresh(
    source_id: str,
    interval_hours: int,
    scheduler: AsyncIOScheduler | None = None,
    last_refresh: datetime | None = None,
    stagger_index: int = 0,
    rebuild_missing: bool = False,
) -> bool:
    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).debug(
            "APScheduler not available - cannot schedule category refresh"
        )
        return False

    try:
        if scheduler is None:
            scheduler = get_scheduler()
        if scheduler is None:
            return False

        created = _ensure_interval_job(
            scheduler,
            get_category_job_id(source_id),
            refresh_category_source_task,
            [source_id],
            timedelta(hours=interval_hours),
            last_refresh,
            stagger_index,
            name=f"Category Source Refresh: {source_id}",
            misfire_grace_time=60 * 30,
            advance=rebuild_missing,
        )
        if created:
            get_module_logger(__name__).info(
                f"Scheduled category source refresh: {source_id} every "
                f"{interval_hours} hours"
            )
        return True

    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to schedule category refresh for {source_id}: {e}"
        )
        return False


async def unschedule_category_source_refresh(
    source_id: str, scheduler: AsyncIOScheduler | None = None
) -> bool:
    if not APSCHEDULER_AVAILABLE:
        return False

    try:
        if scheduler is None:
            scheduler = get_scheduler()
        if scheduler is None:
            return False

        job_id = get_category_job_id(source_id)
        scheduler.remove_job(job_id)

        get_module_logger(__name__).info(
            f"Unscheduled category source refresh: {source_id}"
        )
        return True

    except Exception as e:
        get_module_logger(__name__).debug(
            f"Could not unschedule category refresh for {source_id}: {e}"
        )
        return False


async def sync_category_scheduler_jobs() -> int:
    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).debug(
            "APScheduler not available - cannot sync category scheduler jobs"
        )
        return 0

    try:
        from .category_manager import category_manager

        if not category_manager._initialized:
            await category_manager.initialize()

        scheduler = get_scheduler()
        if scheduler is None:
            return 0
        sources = await category_manager.list_category_sources()

        existing_jobs = {
            job.id
            for job in scheduler.get_jobs()
            if job.id.startswith(CATEGORY_JOB_ID_PREFIX)
        }

        expected_jobs = {get_category_job_id(s.source_id) for s in sources if s.enabled}

        for job_id in existing_jobs - expected_jobs:
            try:
                scheduler.remove_job(job_id)
                get_module_logger(__name__).debug(
                    f"Removed stale category job: {job_id}"
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

        count = 0
        for source in sources:
            if source.enabled:
                await schedule_category_source_refresh(
                    source.source_id,
                    source.refresh_hours,
                    scheduler,
                    last_refresh=source.last_refresh,
                    stagger_index=count,
                    rebuild_missing=(
                        source.last_refresh is None
                        and getattr(source, "last_error", None) is None
                    ),
                )
                count += 1

        get_module_logger(__name__).info(
            f"Category scheduler sync: {count} jobs active, "
            f"{len(existing_jobs - expected_jobs)} removed"
        )
        return count

    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to sync category scheduler jobs: {e}"
        )
        return 0


async def setup_category_scheduler() -> None:
    if not APSCHEDULER_AVAILABLE:
        get_module_logger(__name__).warning(
            "APScheduler not available - category scheduler disabled"
        )
        return

    try:
        get_module_logger(__name__).info("Setting up category scheduler...")

        from .category_manager import category_manager

        await category_manager.initialize()

        await sync_category_scheduler_jobs()

        get_module_logger(__name__).info("Category scheduler setup complete")

    except Exception as e:
        get_module_logger(__name__).error(f"Failed to setup category scheduler: {e}")


async def refresh_category_sources_due() -> int:
    try:
        from .category_manager import category_manager

        if not category_manager._initialized:
            await category_manager.initialize()

        sources = await category_manager.list_category_sources()
        refreshed = 0
        now = datetime.now(UTC)

        for source in sources:
            if not source.enabled:
                continue

            if source.last_refresh:
                next_refresh = source.last_refresh + timedelta(
                    hours=source.refresh_hours
                )
                if now < next_refresh:
                    continue

            success, _ = await category_manager.refresh_category_source(
                source.source_id
            )
            if success:
                refreshed += 1

        if refreshed > 0:
            get_module_logger(__name__).info(f"Refreshed {refreshed} category sources")

        return refreshed

    except Exception as e:
        get_module_logger(__name__).error(f"Error refreshing due category sources: {e}")
        return 0


async def start_conditional_monitor() -> None:
    from .conditional_manager import conditional_block_manager

    try:
        conditional_block_manager.start_reconciler()
    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to start conditional enforcement reconciler: {e}"
        )

    try:
        from .dns_stats import dns_stats_aggregator

        await dns_stats_aggregator.start_persistence()
    except Exception as e:
        get_module_logger(__name__).warning(f"DNS statistics restore failed: {e}")

    try:
        from .dns_query_monitor import dns_query_monitor

        await dns_query_monitor.start()

        get_module_logger(__name__).info("Conditional DNS blocking monitor started")

    except Exception as e:
        get_module_logger(__name__).error(f"Failed to start conditional monitor: {e}")


async def stop_conditional_monitor() -> None:
    try:
        from .conditional_manager import conditional_block_manager
        from .dns_query_monitor import dns_query_monitor

        await dns_query_monitor.stop()
        await conditional_block_manager.cleanup_timers()

        get_module_logger(__name__).info("Conditional DNS blocking monitor stopped")

    except Exception as e:
        get_module_logger(__name__).error(f"Failed to stop conditional monitor: {e}")

    try:
        from .dns_stats import dns_stats_aggregator

        await dns_stats_aggregator.stop_persistence()
    except Exception as e:
        get_module_logger(__name__).warning(f"DNS statistics save failed: {e}")


__all__ = [
    "refresh_source_task",
    "regenerate_all_rpz_task",
    "schedule_source_refresh",
    "unschedule_source_refresh",
    "sync_scheduler_jobs",
    "sync_all_source_jobs",
    "get_scheduled_jobs",
    "setup_dns_filter_scheduler",
    "refresh_sources_due",
    "refresh_category_source_task",
    "regenerate_category_rpz_task",
    "schedule_category_source_refresh",
    "unschedule_category_source_refresh",
    "sync_category_scheduler_jobs",
    "setup_category_scheduler",
    "refresh_category_sources_due",
    "start_conditional_monitor",
    "stop_conditional_monitor",
]
