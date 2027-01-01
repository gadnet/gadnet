from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from ...core.config import _get_system_value

if TYPE_CHECKING:
    from ...cache.advanced_cache import AdvancedCache

_ENCRYPTED_PANELS = frozenset({"traffic_summary", "attention"})


async def timed_panel(name: str, coro: Awaitable[Any]) -> tuple[str, Any, float]:
    start = time.monotonic()
    try:
        value = await coro
        return name, value, (time.monotonic() - start) * 1000.0
    except BaseException as exc:  # noqa: BLE001
        return name, exc, (time.monotonic() - start) * 1000.0


async def collect_panels(
    panels: dict[str, Awaitable[Any]],
) -> tuple[list[Any], dict[str, float]]:
    timed_results = await asyncio.gather(
        *(timed_panel(name, read) for name, read in panels.items()),
        return_exceptions=True,
    )
    results = []
    timings: dict[str, float] = {}
    for entry in timed_results:
        if isinstance(entry, tuple) and len(entry) == 3:
            name, value, ms = entry
            timings[name] = round(ms, 1)
            results.append(value)
        else:
            results.append(entry)
    return results, timings


async def cached_panel(
    cache: AdvancedCache,
    name: str,
    env_key: str,
    fallback_ttl: int,
    compute: Callable[[], Any],
) -> Any:
    return await cache.get_or_compute(
        key=f"cache:admin:dashboard:panel:{name}",
        compute_fn=compute,
        ttl=int(_get_system_value(env_key, fallback_ttl, int)),
        tags=[f"dashboard:{name}"],
        encrypt=name in _ENCRYPTED_PANELS,
    )
