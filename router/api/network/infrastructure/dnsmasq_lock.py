from __future__ import annotations

import asyncio
import time

_LOCK: asyncio.Lock | None = None

_LAST_RESTART: float | None = None

FRESH_RESTART_SECONDS = 15.0


def dnsmasq_service_lock() -> asyncio.Lock:
    global _LOCK
    if _LOCK is None:
        _LOCK = asyncio.Lock()
    return _LOCK


def note_dnsmasq_restarted() -> None:
    global _LAST_RESTART
    _LAST_RESTART = time.monotonic()


def dnsmasq_restarted_recently(within: float = FRESH_RESTART_SECONDS) -> bool:
    if _LAST_RESTART is None:
        return False
    return (time.monotonic() - _LAST_RESTART) < within
