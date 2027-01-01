from __future__ import annotations

import functools
import inspect
from contextlib import asynccontextmanager
from time import monotonic
from typing import Any

from ..logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)


_active_ticks: dict[str, float] = {}
_recently_ended: dict[str, float] = {}

_TRAILING_WINDOW_SEC: float = 0.5


@asynccontextmanager
async def track_tick(job_id: str):
    start = monotonic()
    _active_ticks[job_id] = start
    try:
        yield
    finally:
        ended_at = monotonic()
        duration_ms = (ended_at - start) * 1000.0
        _active_ticks.pop(job_id, None)
        _recently_ended[job_id] = ended_at
        _gc_recently_ended(now=ended_at)
        if duration_ms >= 200.0:
            _logger.debug(
                "scheduler_tick job_id=%s duration_ms=%.1f",
                job_id,
                duration_ms,
            )


def wrap_job(job_id: str):

    def _decorator(func):
        if not inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def _sync_wrapper(*args, **kwargs):
                async with track_tick(job_id):
                    return func(*args, **kwargs)

            return _sync_wrapper

        @functools.wraps(func)
        async def _async_wrapper(*args, **kwargs):
            async with track_tick(job_id):
                return await func(*args, **kwargs)

        return _async_wrapper

    return _decorator


def current_collision() -> dict[str, Any] | None:
    now = monotonic()
    candidate: tuple[str, float] | None = None
    for job_id, start in _active_ticks.items():
        elapsed = now - start
        if candidate is None or elapsed > candidate[1]:
            candidate = (job_id, elapsed)
    if candidate is not None:
        return {
            "job_id": candidate[0],
            "phase": "active",
            "elapsed_ms": round(candidate[1] * 1000.0, 1),
        }
    _gc_recently_ended(now=now)
    if not _recently_ended:
        return None
    most_recent = max(_recently_ended.items(), key=lambda kv: kv[1])
    age_sec = now - most_recent[1]
    if age_sec <= _TRAILING_WINDOW_SEC:
        return {
            "job_id": most_recent[0],
            "phase": "trailing",
            "elapsed_ms": round(age_sec * 1000.0, 1),
        }
    return None


def _gc_recently_ended(now: float | None = None) -> None:
    if not _recently_ended:
        return
    now = now if now is not None else monotonic()
    expired = [
        job_id
        for job_id, ended_at in _recently_ended.items()
        if now - ended_at > _TRAILING_WINDOW_SEC
    ]
    for job_id in expired:
        _recently_ended.pop(job_id, None)


def reset_for_tests() -> None:
    _active_ticks.clear()
    _recently_ended.clear()


__all__ = [
    "current_collision",
    "reset_for_tests",
    "track_tick",
    "wrap_job",
]
