from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import islice
from typing import Any

from ...core.database_keys import DatabaseKeys
from ...infrastructure.logging.logger_factory import get_module_logger
from .classify import TRAFFIC_CLASSES

_logger = get_module_logger(__name__)

_CHUNK = 500


@dataclass(frozen=True)
class HistoryRange:
    seconds: int
    step: int | None


RANGES: dict[str, HistoryRange] = {
    "1h": HistoryRange(3600, None),
    "24h": HistoryRange(86400, None),
    "7d": HistoryRange(7 * 86400, 3600),
    "30d": HistoryRange(30 * 86400, 4 * 3600),
}


def _int(value: object) -> int:
    if isinstance(value, bytes):
        value = value.decode()
    if not isinstance(value, (int, str)):
        return 0
    try:
        return int(value)
    except ValueError:
        return 0


def _volume(row: dict | None) -> dict[str, int]:
    row = {
        (k.decode() if isinstance(k, bytes) else str(k)): v
        for k, v in (row or {}).items()
    }
    out: dict[str, int] = {}
    for cls in TRAFFIC_CLASSES:
        out[f"{cls}_out"] = _int(row.get(f"{cls}_out"))
        out[f"{cls}_in"] = _int(row.get(f"{cls}_in"))
    return out


def _add(into: dict[str, int], more: dict[str, int]) -> None:
    for key, value in more.items():
        into[key] = into.get(key, 0) + value


async def _hgetall_many(client, keys: list[str]) -> list[dict]:
    rows: list[dict] = []
    it = iter(keys)
    while chunk := list(islice(it, _CHUNK)):
        pipe = client.pipeline(transaction=False)
        for key in chunk:
            pipe.hgetall(key)
        rows.extend(await pipe.execute())
    return rows


async def _redis_client():
    from ...core.database import db

    if not (
        hasattr(db, "redis_backend")
        and db.redis_backend.client is not None
        and await db._should_attempt_redis()
    ):
        return None
    return db.redis_backend.client


async def _bucket_volumes(
    client, device_id: str, first: int, last: int
) -> dict[int, dict[str, int]]:
    buckets = list(range(first, last + 1))
    keys = [DatabaseKeys.traffic_series_key(device_id, b) for b in buckets]
    rows = await _hgetall_many(client, keys)
    return {b: _volume(r) for b, r in zip(buckets, rows, strict=False) if r}


async def _hour_volumes(
    client, device_id: str, first_hour: int, last_hour: int, interval: int
) -> dict[int, dict[str, int]]:
    from ...core.config import get_config

    retention = int(get_config().monitoring.effective_aggregate_ttl_seconds())
    now_ts = (last_hour + 1) * 3600
    bucket_floor = -(-(now_ts - retention + interval) // 3600)
    hours = list(range(first_hour, last_hour + 1))
    old = [h for h in hours if h < bucket_floor]
    rows = await _hgetall_many(
        client, [DatabaseKeys.traffic_hourly_key(device_id, h) for h in old]
    )
    out = {h: _volume(r) for h, r in zip(old, rows, strict=False) if r}
    from_buckets = [h for h in hours if h not in out]
    if from_buckets:
        lo = from_buckets[0] * 3600 // interval
        hi = (from_buckets[-1] * 3600 + 3599) // interval
        by_bucket = await _bucket_volumes(client, device_id, lo, hi)
        wanted = set(from_buckets)
        for bucket, volume in by_bucket.items():
            hour = bucket * interval // 3600
            if hour in wanted:
                _add(out.setdefault(hour, {}), volume)
    return out


async def device_history(
    device_id: str, range_key: str, *, now: datetime | None = None
) -> dict[str, Any]:
    from ...core.config import get_config

    spec = RANGES[range_key]
    mon = get_config().monitoring
    interval = max(60, int(mon.TRAFFIC_ACCT_BUCKET_SECONDS))
    now = now or datetime.now(UTC)
    end = int(now.timestamp())
    start = end - spec.seconds
    step = spec.step or interval
    result: dict[str, Any] = {
        "device_id": device_id,
        "range": range_key,
        "step_seconds": step,
        "since": datetime.fromtimestamp(start, UTC).isoformat(),
        "until": now.isoformat(),
        "points": [],
        "history_days": int(mon.TRAFFIC_ACCT_HISTORY_DAYS),
    }
    client = await _redis_client()
    if client is None:
        return result

    try:
        if spec.step is None:
            first, last = start // interval, end // interval
            volumes = await _bucket_volumes(client, device_id, first, last)
            slots = [(b * interval, volumes.get(b, {})) for b in range(first, last + 1)]
        else:
            hours = await _hour_volumes(
                client, device_id, start // 3600, end // 3600, interval
            )
            first_slot = start // step
            grouped: dict[int, dict[str, int]] = {}
            for hour, volume in hours.items():
                _add(grouped.setdefault(hour * 3600 // step, {}), volume)
            slots = [
                (slot * step, grouped.get(slot, {}))
                for slot in range(first_slot, end // step + 1)
            ]
    except Exception as exc:  # noqa: BLE001
        _logger.debug("traffic history read failed for %s: %s", device_id, exc)
        return result

    points = []
    recorded_from = None
    for ts, volume in slots:
        point = {
            "start": datetime.fromtimestamp(ts, UTC).isoformat(),
            "internet_out": volume.get("internet_out", 0),
            "internet_in": volume.get("internet_in", 0),
            "local_out": volume.get("local_out", 0),
            "local_in": volume.get("local_in", 0),
        }
        if recorded_from is None and any(point[k] for k in point if k != "start"):
            recorded_from = point["start"]
        points.append(point)
    result["points"] = points
    result["first_data_at"] = recorded_from
    return result


async def hourly_internet_upload(
    device_id: str, *, days: int, now: datetime | None = None
) -> dict[int, int]:
    from ...core.config import get_config

    client = await _redis_client()
    if client is None:
        return {}
    interval = max(60, int(get_config().monitoring.TRAFFIC_ACCT_BUCKET_SECONDS))
    end_hour = int((now or datetime.now(UTC)).timestamp()) // 3600
    try:
        hours = await _hour_volumes(
            client, device_id, end_hour - days * 24, end_hour, interval
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("hourly upload read failed for %s: %s", device_id, exc)
        return {}
    return {h: v.get("internet_out", 0) for h, v in hours.items()}
