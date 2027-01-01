from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from logging import Logger


async def _initialize_tls_fingerprint(logger: Logger) -> None:
    try:
        from ..core.worker_mode import scheduler_runs_in_web
        from ..network.tls_fingerprint import (
            setup_tls_fingerprint_scheduler,
            start_tls_fingerprint_web_jobs,
            tls_fingerprint_manager,
        )

        await tls_fingerprint_manager.initialize()
        logger.info("  TLS fingerprint manager initialized")

        start_tls_fingerprint_web_jobs()
        logger.info("  TLS fingerprint web-side loops started")

        if scheduler_runs_in_web():
            await setup_tls_fingerprint_scheduler()
            logger.info("  TLS fingerprint scheduler setup complete")
    except Exception as e:
        logger.warning(
            f"  TLS fingerprint manager initialization failed: {e}", exc_info=True
        )


async def _initialize_conditional_blocking(logger: Logger) -> None:
    try:
        from ..core.enforcer_mode import enforcement_runs_in_web
        from ..network.dns_filter.conditional_manager import conditional_block_manager
        from ..network.dns_filter.scheduler_tasks import (
            setup_dns_filter_scheduler,
            start_conditional_monitor,
        )

        enforce_here = enforcement_runs_in_web()

        await conditional_block_manager.initialize(read_only=not enforce_here)
        logger.info(
            "  Conditional block manager initialized%s",
            "" if enforce_here else " (read-only - gadnet-enforcer enforces)",
        )
        if enforce_here:
            await start_conditional_monitor()
            logger.info("  Conditional DNS monitor started")

            await setup_dns_filter_scheduler()
            logger.info("  DNS filter scheduler setup complete (web enforces)")

        try:
            health = await conditional_block_manager.get_health()
            if not health["healthy"]:
                for issue in health["issues"]:
                    logger.warning(f"  Conditional blocking: {issue}")
            else:
                logger.info("  Conditional blocking health check: all prerequisites OK")
        except Exception as he:
            logger.warning(
                f"  Conditional blocking health check failed: {he}", exc_info=True
            )
    except Exception as e:
        logger.warning(
            f"  Conditional block manager initialization failed: {e}", exc_info=True
        )


async def initialize_admin_managers(logger_name: str) -> None:
    from ..auth.credentials import credential_manager
    from ..infrastructure.logging.logger_factory import get_module_logger
    from ..network.dns_filter import (
        category_manager,
        dns_filter_manager,
    )
    from ..network.dns_filter.dns_protocol_manager import dns_protocol_manager
    from ..network.wireless.wifi_config import wifi_config_manager

    logger = get_module_logger(logger_name)
    logger.info("Initializing Admin API managers...")

    try:
        await wifi_config_manager.initialize()
        logger.info("  WiFi config manager initialized")
    except Exception as e:
        logger.warning(
            f"  WiFi config manager initialization failed: {e}", exc_info=True
        )

    try:
        await credential_manager.initialize()
        logger.info("  Credential manager initialized")
    except Exception as e:
        logger.warning(
            f"  Credential manager initialization failed: {e}", exc_info=True
        )

    try:
        await dns_filter_manager.initialize()
        logger.info("  DNS filter manager initialized")
    except Exception as e:
        logger.warning(
            f"  DNS filter manager initialization failed: {e}", exc_info=True
        )

    try:
        await dns_protocol_manager.initialize()
        logger.info("  DNS protocol manager initialized")
    except Exception as e:
        logger.warning(
            f"  DNS protocol manager initialization failed: {e}", exc_info=True
        )

    try:
        await category_manager.initialize()
        logger.info("  Category manager initialized")
    except Exception as e:
        logger.warning(f"  Category manager initialization failed: {e}", exc_info=True)

    await _initialize_tls_fingerprint(logger)
    await _initialize_conditional_blocking(logger)

    logger.info("Admin API managers initialization complete")
