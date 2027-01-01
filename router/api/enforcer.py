from __future__ import annotations

import asyncio
import logging

from api.core.process_bootstrap import (
    bootstrap_environment,
    install_stop_event,
    start_metrics_server,
    stop_metrics_server,
)

_logger = logging.getLogger("gadnet.enforcer")

_PROCESS_NAME = "gadnet-enforcer"


async def _dns_stats_mirror_loop() -> None:
    from api.core.config import get_config
    from api.network.dns_filter.dns_stats import dns_stats_aggregator

    try:
        interval = get_config().monitoring.METRICS_HISTORY_SAMPLE_SEC
    except Exception:
        interval = 30

    while True:
        try:
            await asyncio.sleep(interval)
            await dns_stats_aggregator.mirror_snapshot_to_redis()
        except asyncio.CancelledError:
            _logger.info("%s: DNS stats mirror loop cancelled", _PROCESS_NAME)
            break
        except Exception as exc:
            _logger.warning("%s: DNS stats mirror failed: %s", _PROCESS_NAME, exc)


async def _run() -> None:
    from api.network.dns_filter.conditional_manager import conditional_block_manager
    from api.network.dns_filter.enforcement_control import (
        enforcement_control_subscriber,
    )
    from api.network.dns_filter.scheduler_tasks import (
        setup_dns_filter_scheduler,
        start_conditional_monitor,
        stop_conditional_monitor,
    )

    control_task: asyncio.Task | None = None
    mirror_task: asyncio.Task | None = None
    monitor_started = False

    metrics_server = start_metrics_server(
        _PROCESS_NAME,
        _logger,
        port_key="GADNET_ENFORCER_METRICS_PORT",
        addr_key="GADNET_ENFORCER_METRICS_ADDR",
        default_port=9110,
    )

    try:
        from api.network.zones.manager import zone_manager

        await zone_manager.soft_initialize(read_only=True)
        _logger.info("%s: zone manager mirrored (read-only)", _PROCESS_NAME)
    except Exception as exc:
        _logger.warning(
            "%s: zone manager soft init failed — RPZ regeneration will refuse "
            "to write a tag-less config: %s",
            _PROCESS_NAME,
            exc,
        )

    try:
        await conditional_block_manager.initialize()
        _logger.info("%s: conditional block manager initialized", _PROCESS_NAME)
    except Exception as exc:
        _logger.warning(
            "%s: conditional block manager init failed: %s", _PROCESS_NAME, exc
        )

    try:
        await conditional_block_manager.resync_enforcement()
    except Exception as exc:
        _logger.warning("%s: startup resync failed: %s", _PROCESS_NAME, exc)

    try:
        control_task = asyncio.create_task(
            enforcement_control_subscriber(), name="gadnet_enforcer_control"
        )
        _logger.info("%s: enforcement control subscriber started", _PROCESS_NAME)
    except Exception as exc:
        _logger.warning(
            "%s: enforcement control subscriber failed: %s", _PROCESS_NAME, exc
        )

    try:
        await start_conditional_monitor()
        monitor_started = True
        _logger.info("%s: DNS query monitor started", _PROCESS_NAME)
    except Exception as exc:
        _logger.warning("%s: DNS query monitor failed to start: %s", _PROCESS_NAME, exc)

    try:
        await setup_dns_filter_scheduler()
        _logger.info("%s: DNS filter scheduler registered", _PROCESS_NAME)
    except Exception as exc:
        _logger.warning(
            "%s: DNS filter scheduler failed to register: %s", _PROCESS_NAME, exc
        )

    if monitor_started:
        mirror_task = asyncio.create_task(
            _dns_stats_mirror_loop(), name="gadnet_enforcer_dns_stats_mirror"
        )

    stop_event = install_stop_event()
    _logger.info("%s: running (awaiting SIGTERM)", _PROCESS_NAME)
    try:
        await stop_event.wait()
    except asyncio.CancelledError:
        pass

    _logger.info("%s: shutting down", _PROCESS_NAME)
    if mirror_task is not None:
        mirror_task.cancel()
        try:
            await mirror_task
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            _logger.warning("%s: mirror task stop failed: %s", _PROCESS_NAME, exc)
    if monitor_started:
        try:
            await stop_conditional_monitor()
        except Exception as exc:
            _logger.warning("%s: monitor stop failed: %s", _PROCESS_NAME, exc)
    if control_task is not None:
        control_task.cancel()
        try:
            await control_task
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            _logger.warning("%s: control task stop failed: %s", _PROCESS_NAME, exc)
    try:
        from api.scheduling.scheduler import get_scheduler

        _sched = get_scheduler()
        if _sched is not None and _sched.running:
            _sched.shutdown(wait=False)
            _logger.info("%s: scheduler stopped", _PROCESS_NAME)
    except Exception as exc:
        _logger.warning("%s: scheduler stop failed: %s", _PROCESS_NAME, exc)
    for _mgr_mod, _mgr_attr in (
        ("api.network.dns_filter.manager", "dns_filter_manager"),
        ("api.network.dns_filter.category_manager", "category_manager"),
    ):
        try:
            import importlib

            _mgr = getattr(importlib.import_module(_mgr_mod), _mgr_attr, None)
            if _mgr is not None and getattr(_mgr, "_initialized", False):
                await _mgr.shutdown()
        except Exception as exc:
            _logger.debug("%s: %s shutdown failed: %s", _PROCESS_NAME, _mgr_attr, exc)
    stop_metrics_server(_PROCESS_NAME, _logger, metrics_server)
    _logger.info("%s: stopped", _PROCESS_NAME)


def main() -> None:
    bootstrap_environment(_PROCESS_NAME, _logger)

    from api.core.enforcer_mode import get_enforcer_mode, is_separate_enforcer_mode

    if not is_separate_enforcer_mode():
        _logger.info(
            "%s: GADNET_ENFORCER_MODE=%s — dormant, nothing to run",
            _PROCESS_NAME,
            get_enforcer_mode(),
        )
        return

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        _logger.info("%s: interrupted", _PROCESS_NAME)


if __name__ == "__main__":
    main()
