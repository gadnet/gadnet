from __future__ import annotations

import asyncio
from pathlib import Path

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .orchestrator import SwitchOrchestrator

logger = get_module_logger(__name__)

BOOT_MARKER = Path("/run/gadnet/switch-boot-refresh")
UPTIME_FILE = Path("/proc/uptime")
BOOT_WINDOW_SECONDS = 1800
ATTEMPTS = 6
ATTEMPT_INTERVAL_SECONDS = 30


def _enabled() -> bool:
    value = str(_get_system_value("SWITCH_RESTART_AFTER_BOOT", "true"))
    return value.strip().lower() == "true"


def _delay_seconds() -> int:
    try:
        value = int(_get_system_value("SWITCH_RESTART_DELAY_SECONDS", "60"))
    except (TypeError, ValueError):
        value = 60
    return max(0, min(value, 600))


def _router_just_booted() -> bool:
    try:
        if BOOT_MARKER.exists():
            return False
        uptime = float(UPTIME_FILE.read_text(encoding="ascii").split()[0])
    except (OSError, ValueError, IndexError):
        return False
    return uptime < BOOT_WINDOW_SECONDS


def _claim_boot() -> bool:
    try:
        BOOT_MARKER.touch(exist_ok=False)
    except OSError as exc:
        logger.warning("Switch restart after boot skipped: %s", exc)
        return False
    return True


async def refresh_after_boot(orchestrator: SwitchOrchestrator) -> list[str]:
    if not _enabled() or not await asyncio.to_thread(_router_just_booted):
        return []
    from ...core.admin_state import is_admin_configured

    if not await is_admin_configured():
        return []
    await asyncio.sleep(_delay_seconds())
    if not await asyncio.to_thread(_claim_boot):
        return []

    restarted: list[str] = []
    for attempt in range(ATTEMPTS):
        if attempt:
            await asyncio.sleep(ATTEMPT_INTERVAL_SECONDS)
            await orchestrator.reconnect_missing()
        for mac in orchestrator.restartable_macs() - set(restarted):
            if await orchestrator.restart_switch(mac):
                restarted.append(mac)
                await _audit(mac)
        known = {s.mac.upper() for s in await orchestrator.get_all_switches()}
        if known and known <= set(restarted):
            break
    if restarted:
        logger.info("Restarted %d switch(es) after the router boot", len(restarted))
    return restarted


async def _audit(mac: str) -> None:
    from ...infrastructure.logging.audit_logger import audit_logger

    try:
        await audit_logger.log_event(
            "switch_restarted_after_boot", username="system", details={"mac": mac}
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("audit switch_restarted_after_boot not recorded: %s", exc)
