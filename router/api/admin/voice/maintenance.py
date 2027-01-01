from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Coroutine
from contextlib import suppress
from threading import Event
from typing import Any

import anyio

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from . import service
from .assistant_context import context_refresh_seconds, load_context_counts

logger = get_module_logger(__name__)
latest: dict[str, Any] = {}
_measurement: asyncio.Task[None] | None = None
_last_measurement = 0.0
_last_interactive = 0.0
_wake_up = asyncio.Event()


def status() -> dict[str, Any]:
    return {
        key: latest[key]
        for key in ("measuring", "benchmark", "updated_at", "counts", "load_average")
        if key in latest
    }


async def foreground_started() -> None:
    global _last_interactive
    _last_interactive = time.monotonic()
    job = _measurement
    if job is not None and not job.done():
        await asyncio.shield(job)


async def cancel_background() -> None:
    job = _measurement
    if job is not None and not job.done():
        job.cancel()
        with suppress(asyncio.CancelledError):
            await job


def _needs_warmup() -> bool:
    return (
        service.keep_in_memory()
        and service.engine.is_available()
        and not service.engine.is_planner_warm()
    )


def request_warmup() -> None:
    if service.is_enabled() and _measurement is None and _needs_warmup():
        _wake_up.set()


async def _warm_planner() -> None:
    cancelled = Event()
    async with service.command_lock:
        started = time.monotonic()
        try:
            await anyio.to_thread.run_sync(
                service.engine.warm_planner, cancelled, abandon_on_cancel=True
            )
            logger.info(
                "Assistant planner warmed: elapsed_seconds=%.3f",
                time.monotonic() - started,
            )
        except asyncio.CancelledError:
            cancelled.set()
            await asyncio.shield(anyio.to_thread.run_sync(service.engine.unload_model))
            raise
        except Exception as exc:
            logger.warning("Assistant warmup failed: error_type=%s", type(exc).__name__)


async def _measure() -> None:
    engine = service.engine
    cancelled = Event()
    started = time.monotonic()
    async with service.command_lock:
        latest["measuring"] = True
        try:
            plan = await anyio.to_thread.run_sync(
                lambda: engine.classify_device_read(
                    "What is the IP address of the office laptop?",
                    cancel_event=cancelled,
                ),
                abandon_on_cancel=True,
            )
            valid = (
                plan is not None
                and not plan.question
                and len(plan.steps) == 1
                and plan.steps[0].operation == "get_device"
            )
            latest["benchmark"] = {
                "mode": "device_read",
                "measured_at": time.time(),
                "seconds": round(time.monotonic() - started, 3),
                "success": valid,
            }
            logger.info(
                "Assistant idle measurement finished: success=%s elapsed_seconds=%.3f",
                valid,
                time.monotonic() - started,
            )
        except asyncio.CancelledError:
            cancelled.set()
            await asyncio.shield(anyio.to_thread.run_sync(engine.unload_model))
            raise
        except Exception as exc:
            latest["benchmark"] = {
                "measured_at": time.time(),
                "seconds": round(time.monotonic() - started, 3),
                "success": False,
                "error_type": type(exc).__name__,
            }
            logger.warning(
                "Assistant idle measurement failed: error_type=%s", type(exc).__name__
            )
        finally:
            latest["measuring"] = False
            if not service.keep_in_memory():
                await anyio.to_thread.run_sync(engine.unload_model)


async def tick() -> None:
    global _last_measurement
    from .presence import active_count

    if not active_count():
        return
    if not service.is_enabled():
        latest.clear()
        return
    if (
        not service.command_lock.locked()
        and not service.speech_lock.locked()
        and _needs_warmup()
    ):
        _last_measurement = time.monotonic()
        await _run_background(_warm_planner(), "gadnet_voice_warmup")
        return
    counts = await load_context_counts()
    latest.update(
        updated_at=time.time(),
        counts=counts,
        load_average=os.getloadavg()[0] if hasattr(os, "getloadavg") else None,
    )
    interval = max(
        60, _get_system_value("VOICE_ASSISTANT_BENCHMARK_INTERVAL", 900, int)
    )
    now = time.monotonic()
    if (
        not _get_system_value("VOICE_ASSISTANT_BENCHMARK_ENABLED", True, bool)
        or not active_count()
        or service.command_lock.locked()
        or service.speech_lock.locked()
        or now - _last_interactive < 60
        or now - _last_measurement < interval
    ):
        return
    _last_measurement = now
    await _run_background(_measure(), "gadnet_voice_idle_measurement")


async def _run_background(job: Coroutine[Any, Any, None], name: str) -> None:
    global _measurement
    _measurement = asyncio.create_task(job, name=name)
    try:
        await _measurement
    except asyncio.CancelledError:
        task = asyncio.current_task()
        if task is not None and task.cancelling():
            raise
    finally:
        _measurement = None


async def run() -> None:
    interval = 15
    while True:
        try:
            with suppress(TimeoutError):
                await asyncio.wait_for(_wake_up.wait(), interval)
            _wake_up.clear()
            await tick()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Assistant context refresh failed: error_type=%s", type(exc).__name__
            )
        interval = context_refresh_seconds()


def start(ctx) -> None:
    from .presence import run as watch_presence

    ctx.web_side_job_tasks.append(
        asyncio.create_task(watch_presence(), name="gadnet_voice_presence")
    )
    ctx.web_side_job_tasks.append(
        asyncio.create_task(run(), name="gadnet_voice_maintenance")
    )
