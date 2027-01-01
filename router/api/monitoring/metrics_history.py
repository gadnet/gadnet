from __future__ import annotations

import asyncio
import json
import math
import time
from itertools import pairwise
from statistics import fmean

from ..core.config import get_config
from ..core.database import db
from ..core.db_utils.constants import KeyPrefix
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

SERIES: tuple[str, ...] = (
    "cpu_percent",
    "cpu_temp",
    "ram_percent",
    "dns_qps",
    "dns_blocked_per_min",
    "threats_blocked",
    "failed_auth",
)


_MAX_READ_POINTS = 20000


def _key(series: str) -> str:
    return f"{KeyPrefix.METRICS_HISTORY}{series}"


def _window_seconds() -> int:
    return int(get_config().monitoring.METRICS_HISTORY_WINDOW_SEC)


def _max_points() -> int:
    return int(get_config().monitoring.METRICS_HISTORY_MAX_POINTS)


async def record(series: str, value: float, *, ts: float | None = None) -> None:
    if series not in SERIES:
        _logger.debug("metrics_history.record: unknown series %r ignored", series)
        return
    if value is None:
        return
    try:
        fvalue = float(value)
    except (TypeError, ValueError):
        return
    if math.isnan(fvalue) or math.isinf(fvalue):
        return

    now = time.time() if ts is None else float(ts)
    key = _key(series)
    window = _window_seconds()
    member = json.dumps({"t": round(now, 3), "v": fvalue}, separators=(",", ":"))
    try:
        await db.zadd(key, member, now)
        await db.zremrangebyscore(key, 0, now - window)
        await db.expire(key, window + 60)
    except Exception as exc:
        _logger.debug("metrics_history.record failed for %s: %r", series, exc)


async def series(
    name: str,
    window_seconds: int | None = None,
    *,
    max_points: int | None = None,
) -> list[dict]:
    if name not in SERIES:
        return []
    win = window_for(window_seconds)
    cap = _max_points() if max_points is None else min(int(max_points), _max_points())
    now = time.time()
    try:
        raw = await db.zrevrangebyscore(
            _key(name), now - win, now, count=_MAX_READ_POINTS
        )
    except Exception as exc:
        _logger.debug("metrics_history.series failed for %s: %r", name, exc)
        return []

    points = _decode_points(raw)
    return downsample(points, now - win, now, cap)


def _decode_points(raw: list) -> list[dict]:
    points: list[dict] = []
    for entry in raw:
        try:
            obj = json.loads(entry)
            stamp, value = float(obj["t"]), float(obj["v"])
        except (ValueError, KeyError, TypeError, OverflowError):
            continue
        if math.isfinite(stamp) and math.isfinite(value):
            points.append({"t": stamp, "v": value})
    points.reverse()
    return points


def _summarize(
    raw: list, start: float, end: float, window: int, cadence: int
) -> dict | None:
    points = [
        point
        for point in _decode_points(raw[:_MAX_READ_POINTS])
        if start - 0.001 <= point["t"] <= end + 0.001
    ]
    if not points:
        return None
    stamps = [start, *(point["t"] for point in points), end]
    has_gaps = any(later - earlier > cadence * 2 for earlier, later in pairwise(stamps))
    values = [point["v"] for point in points]
    truncated = len(raw) > _MAX_READ_POINTS
    return {
        "window_seconds": window,
        "window_start": start,
        "window_end": end,
        "sample_count": len(points),
        "average": round(fmean(values), 2),
        "minimum": round(min(values), 2),
        "maximum": round(max(values), 2),
        "first": round(values[0], 2),
        "latest": round(values[-1], 2),
        "oldest_sample_at": points[0]["t"],
        "latest_sample_at": points[-1]["t"],
        "latest_sample_age_seconds": max(0, int(end - points[-1]["t"])),
        "partial": has_gaps or truncated or len(points) < len(raw),
        "sample_limit_reached": truncated,
    }


async def summarize_series(name: str, window_seconds: int) -> dict | None:
    if name not in SERIES:
        return None
    window = window_for(window_seconds)
    end = time.time()
    start = end - window
    raw = await db.zrevrangebyscore(_key(name), start, end, count=_MAX_READ_POINTS + 1)
    cadence = int(get_config().monitoring.METRICS_HISTORY_SAMPLE_SEC)
    return await asyncio.to_thread(_summarize, raw, start, end, window, cadence)


def window_for(window_seconds: int | None) -> int:
    cfg_window = _window_seconds()
    if not isinstance(window_seconds, (int, float)) or window_seconds <= 0:
        return cfg_window
    return min(int(window_seconds), cfg_window)


def downsample(points: list[dict], start: float, end: float, cap: int) -> list[dict]:
    if len(points) <= cap or end <= start:
        return points
    width = (end - start) / cap
    sums: dict[int, list[float]] = {}
    for p in points:
        index = min(cap - 1, max(0, int((p["t"] - start) / width)))
        acc = sums.setdefault(index, [0.0, 0.0, 0])
        acc[0] += p["t"]
        acc[1] += p["v"]
        acc[2] += 1
    return [
        {"t": round(t / n, 3), "v": round(v / n, 4)}
        for _i, (t, v, n) in sorted(sums.items())
    ]
