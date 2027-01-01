from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

from .logging.logger_factory import get_module_logger

_ALL_REGISTRIES: dict[str, set[asyncio.Task]] = {}


def register_bg_registry(module_name: str, registry: set[asyncio.Task]) -> None:
    _ALL_REGISTRIES[module_name] = registry


def iter_bg_registries() -> list[tuple[str, set[asyncio.Task]]]:
    return list(_ALL_REGISTRIES.items())


def spawn_bg(
    coro: Coroutine[Any, Any, Any],
    name: str,
    *,
    registry: set[asyncio.Task],
    module_name: str,
) -> asyncio.Task:
    logger = get_module_logger(module_name)
    register_bg_registry(module_name, registry)
    started = False

    async def _wrapped() -> None:
        nonlocal started
        started = True
        try:
            await coro
        except asyncio.CancelledError:
            logger.debug(f"background task '{name}' cancelled")
            raise
        except Exception:
            logger.exception(f"background task '{name}' failed")

    def _finished(task: asyncio.Task) -> None:
        registry.discard(task)
        if not started:
            coro.close()

    wrapped = _wrapped()
    try:
        task = asyncio.create_task(wrapped, name=name)
    except BaseException:
        wrapped.close()
        coro.close()
        raise
    registry.add(task)
    task.add_done_callback(_finished)
    return task
