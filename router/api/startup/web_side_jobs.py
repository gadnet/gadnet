#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from api.infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from api.core.lifespan_context import LifespanContext

_logger = get_module_logger(__name__)


async def _lbu_commit_loop(interval_seconds: float) -> None:
    from api.infrastructure.system.lbu_debounce import commit_lbu_if_dirty

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await commit_lbu_if_dirty(reason="periodic (web-side)")
        except asyncio.CancelledError:
            _logger.info("web-side LBU commit loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side LBU commit loop error: {e}")


async def _post_update_reboot_loop(interval_seconds: float) -> None:
    from api.updates.post_update_reboot import run_job

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await run_job()
        except asyncio.CancelledError:
            _logger.info("web-side post-update reboot loop cancelled")
            break


async def _dns_stats_mirror_loop(interval_seconds: float) -> None:
    from api.network.dns_filter.dns_stats import dns_stats_aggregator

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await dns_stats_aggregator.mirror_snapshot_to_redis()
        except asyncio.CancelledError:
            _logger.info("web-side DNS stats mirror loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side DNS stats mirror loop error: {e}")


async def _household_cert_loop(interval_seconds: float) -> None:
    from api.certificates.household_cert import renew_household_certificate_job

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await renew_household_certificate_job()
        except asyncio.CancelledError:
            _logger.info("web-side household certificate loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side household certificate loop error: {e}")


async def _key_rotation_loop(interval_seconds: float) -> None:
    from api.scheduling.scheduler import auto_rotate_expired_keys, cleanup_old_keys
    from api.security.key_manager import key_manager

    while True:
        try:
            await cleanup_old_keys()
            await auto_rotate_expired_keys()
            await asyncio.to_thread(key_manager.get_or_create_key, "audit_pii_hmac")
        except asyncio.CancelledError:
            _logger.info("web-side key rotation loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side key rotation loop error: {e}")
        try:
            await asyncio.sleep(interval_seconds)
        except asyncio.CancelledError:
            _logger.info("web-side key rotation loop cancelled")
            break


async def _update_check_loop(interval_seconds: float) -> None:
    from api.updates.checker import run_update_check

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await run_update_check(triggered_by="scheduler")
        except asyncio.CancelledError:
            _logger.info("web-side update check loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side update check loop error: {e}")


async def _update_window_loop(interval_seconds: float) -> None:
    from api.scheduling.scheduler import maybe_apply_scheduled_update

    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await maybe_apply_scheduled_update()
        except asyncio.CancelledError:
            _logger.info("web-side update window loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side update window loop error: {e}")


async def _wp_agent_offline_loop(first_delay: float, interval_seconds: float) -> None:
    from api.wp_agent.ingest import check_offline_agents

    delay = first_delay
    while True:
        try:
            await asyncio.sleep(delay)
            delay = interval_seconds
            await check_offline_agents()
        except asyncio.CancelledError:
            _logger.info("web-side WordPress agent check loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side WordPress agent check loop error: {e}")


async def _wp_agent_vulnerability_loop(
    first_delay: float, interval_seconds: float
) -> None:
    from api.wp_agent.ingest import check_vulnerabilities

    delay = first_delay
    while True:
        try:
            await asyncio.sleep(delay)
            delay = interval_seconds
            await check_vulnerabilities()
        except asyncio.CancelledError:
            _logger.info("web-side WordPress vulnerability loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side WordPress vulnerability loop error: {e}")


async def _wp_agent_site_loop(first_delay: float, interval_seconds: float) -> None:
    from api.wp_agent.ingest import check_sites

    delay = first_delay
    while True:
        try:
            await asyncio.sleep(delay)
            delay = interval_seconds
            await check_sites()
        except asyncio.CancelledError:
            _logger.info("web-side WordPress site check loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side WordPress site check loop error: {e}")


async def _filter_lists_loop(first_delay: float, interval_seconds: float) -> None:
    from api.browser.filter_lists import refresh_filter_lists

    delay = first_delay
    while True:
        try:
            await asyncio.sleep(delay)
            delay = interval_seconds
            await refresh_filter_lists()
        except asyncio.CancelledError:
            _logger.info("web-side filter list loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side filter list loop error: {e}")


async def _prewarm_loop(interval_seconds: float, name: str, coro_name: str) -> None:
    from api.admin import dashboard_prewarm

    coro = getattr(dashboard_prewarm, coro_name)
    while True:
        try:
            await asyncio.sleep(interval_seconds)
            await coro()
        except asyncio.CancelledError:
            _logger.info(f"web-side {name} loop cancelled")
            break
        except Exception as e:  # noqa: BLE001
            _logger.error(f"web-side {name} loop error: {e}")


def start_web_side_jobs(ctx: LifespanContext) -> None:
    from api.core.worker_mode import is_separate_worker_mode

    if not is_separate_worker_mode():
        return

    from api.core.config import get_config

    try:
        lbu_minutes = get_config().network.LBU_COMMIT_INTERVAL_MINUTES
    except Exception:
        lbu_minutes = 15
    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _lbu_commit_loop(lbu_minutes * 60),
            name="gadnet_web_lbu_commit",
        )
    )

    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _post_update_reboot_loop(60),
            name="gadnet_web_post_update_reboot",
        )
    )

    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _household_cert_loop(6 * 3600),
            name="gadnet_web_household_cert",
        )
    )

    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _key_rotation_loop(6 * 3600),
            name="gadnet_web_key_rotation",
        )
    )

    try:
        updates = get_config().updates
        check_hours = updates.CHECK_INTERVAL_HOURS if updates.ENABLED else None
    except Exception:
        check_hours = None
    if check_hours is not None:
        ctx.web_side_job_tasks.append(
            asyncio.create_task(
                _update_check_loop(check_hours * 3600),
                name="gadnet_web_update_check",
            )
        )
        ctx.web_side_job_tasks.append(
            asyncio.create_task(
                _update_window_loop(60),
                name="gadnet_web_update_window",
            )
        )

    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _filter_lists_loop(120, 3600),
            name="gadnet_web_filter_lists",
        )
    )

    from api.wp_agent.ingest import OFFLINE_FIRST_CHECK_SECONDS
    from api.wp_agent.vulnerabilities import CHECK_INTERVAL_SECONDS

    try:
        from api.core.config import WPAgentConfig

        wp_cfg = WPAgentConfig()
        wp_agent_seconds = wp_cfg.WP_AGENT_OFFLINE_CHECK_INTERVAL_SECONDS
        wp_site_seconds = wp_cfg.WP_AGENT_SITE_CHECK_INTERVAL_SECONDS
    except Exception:
        wp_agent_seconds, wp_site_seconds = 60, 300
    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _wp_agent_offline_loop(OFFLINE_FIRST_CHECK_SECONDS, wp_agent_seconds),
            name="gadnet_web_wp_agent_offline",
        )
    )
    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _wp_agent_vulnerability_loop(180, CHECK_INTERVAL_SECONDS),
            name="gadnet_web_wp_agent_vulnerabilities",
        )
    )
    ctx.web_side_job_tasks.append(
        asyncio.create_task(
            _wp_agent_site_loop(240, wp_site_seconds),
            name="gadnet_web_wp_agent_sites",
        )
    )

    from api.core.enforcer_mode import enforcement_runs_in_web

    if enforcement_runs_in_web():
        try:
            dns_mirror_sec = get_config().monitoring.METRICS_HISTORY_SAMPLE_SEC
        except Exception:
            dns_mirror_sec = 30
        ctx.web_side_job_tasks.append(
            asyncio.create_task(
                _dns_stats_mirror_loop(dns_mirror_sec),
                name="gadnet_web_dns_stats_mirror",
            )
        )

    try:
        from api.admin.dashboard_prewarm import (
            admin_prewarm_keepwarm_interval_seconds,
            prewarm_interval_seconds,
        )

        ctx.web_side_job_tasks.append(
            asyncio.create_task(
                _prewarm_loop(
                    prewarm_interval_seconds(), "dashboard-prewarm", "prewarm_dashboard"
                ),
                name="gadnet_web_dashboard_prewarm",
            )
        )
        ctx.web_side_job_tasks.append(
            asyncio.create_task(
                _prewarm_loop(
                    admin_prewarm_keepwarm_interval_seconds(),
                    "admin-datasets-prewarm",
                    "prewarm_admin_datasets",
                ),
                name="gadnet_web_admin_datasets_prewarm",
            )
        )
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"web-side prewarm loops failed to start: {e}")

    _logger.info(
        "Web-side jobs started (separate_process mode): "
        f"{len(ctx.web_side_job_tasks)} loop(s)"
    )
