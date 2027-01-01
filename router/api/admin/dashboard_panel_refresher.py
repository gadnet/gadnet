from __future__ import annotations

import asyncio

from ..core.config import _get_system_value
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

ACTIVE_ADMINS_SET_KEY = "admin:active_last_5min"


async def _has_active_admin() -> bool:
    try:
        return bool(await db.exists(ACTIVE_ADMINS_SET_KEY))
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"active-admins exists failed: {exc}")
        return False


async def refresh_heavy_panels(force: bool = False) -> None:
    if not force and not await _has_active_admin():
        return

    try:
        from .pwa import (
            HEAVY_PANEL_NAMES,
            _record_panel_health,
            compute_and_cache_panel,
        )

        panel_timeout = panel_refresh_timeout_seconds()
        for name in HEAVY_PANEL_NAMES:
            try:
                await asyncio.wait_for(
                    compute_and_cache_panel(name), timeout=panel_timeout
                )
            except TimeoutError:
                _logger.warning(
                    "heavy panel refresh for %s exceeded %ss budget - skipped",
                    name,
                    panel_timeout,
                )
                await _record_panel_health(name, ok=False)
            except Exception as exc:  # noqa: BLE001
                _logger.warning(
                    f"heavy panel refresh failed for {name}: {exc}", exc_info=True
                )
        _logger.debug("heavy dashboard panels refreshed")
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"heavy panel refresh tick failed: {exc}", exc_info=True)


def refresh_interval_seconds() -> int:
    return int(_get_system_value("DASHBOARD_PANEL_REFRESH_INTERVAL_SEC", 30, int))


def panel_refresh_timeout_seconds() -> int:
    return int(_get_system_value("DASHBOARD_PANEL_REFRESH_TIMEOUT_SEC", 10, int))
