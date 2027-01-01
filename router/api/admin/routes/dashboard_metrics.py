#!/usr/bin/env python3

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from ...auth import require_admin
from ...infrastructure.logging.logger_factory import get_module_logger
from ...monitoring import metrics_history

dashboard_metrics_router = APIRouter(
    tags=["Dashboard Metrics"],
    dependencies=[Depends(require_admin)],
)

_logger = get_module_logger(__name__)


@dashboard_metrics_router.get("/dns/stats")
async def dns_stats(
    top_n: int = Query(10, ge=1, le=50),
    hours: int = Query(
        24,
        description="Window in hours: 1, 6 or 24 (the aggregator keeps 24 h).",
    ),
) -> dict[str, Any]:
    from ...cache.advanced_cache import advanced_cache
    from ...network.dns_filter.dns_stats import WINDOW_HOURS

    if hours not in WINDOW_HOURS:
        raise HTTPException(
            status_code=422,
            detail=f"hours must be one of {', '.join(map(str, WINDOW_HOURS))}",
        )

    async def _compute():
        try:
            from ...network.dns_filter.dns_stats import dns_stats_aggregator

            return await dns_stats_aggregator.get_stats(top_n=top_n, hours=hours)
        except Exception as exc:
            _logger.warning("dns_stats endpoint failed: %r", exc, exc_info=True)
            return {
                "qps": 0.0,
                "queries": 0,
                "blocked": 0,
                "allowed": 0,
                "block_rate": 0.0,
                "blocked_by_list": [],
                "query_types": [],
                "timeline": [],
                "top_queried": [],
                "top_blocked": [],
                "window_hours": hours,
                "since": None,
                "unavailable": True,
            }

    return await advanced_cache.get_or_compute(
        key=f"cache:admin:metrics:dns_stats:{top_n}:{hours}",
        compute_fn=_compute,
        ttl=30,
        tags=["metrics", "dns"],
    )


@dashboard_metrics_router.get("/metrics/history")
async def metrics_history_endpoint(
    series: str = Query(
        ...,
        description=(
            "Series name or comma-separated list. Allowed: "
            "cpu_percent, cpu_temp, ram_percent, dns_qps, dns_blocked_per_min, "
            "threats_blocked, failed_auth."
        ),
    ),
    window: int | None = Query(
        None,
        ge=60,
        description="Lookback window in seconds (clamped to configured window).",
    ),
) -> dict[str, Any]:
    import time as _time

    from ...cache.advanced_cache import advanced_cache

    async def _compute():
        requested = [s.strip() for s in series.split(",") if s.strip()]
        meta = {
            "window": metrics_history.window_for(window),
            "window_max": metrics_history.window_for(None),
            "until": round(_time.time(), 3),
        }
        if len(requested) == 1:
            name = requested[0]
            return {
                "series": name,
                "points": await metrics_history.series(name, window),
                **meta,
            }

        out: dict[str, list[dict]] = {}
        for name in requested:
            out[name] = await metrics_history.series(name, window)
        return {"series": out, **meta}

    return await advanced_cache.get_or_compute(
        key=f"cache:admin:metrics:history:{series}:{window}",
        compute_fn=_compute,
        ttl=30,
        tags=["metrics", "history"],
    )
