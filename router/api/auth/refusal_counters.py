from __future__ import annotations

import time

from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

THREAT = "threat"
RATE_LIMITED = "rate_limited"
NETWORK_DENIED = "network_denied"
KINDS = (THREAT, RATE_LIMITED, NETWORK_DENIED)

_KEY = "dashboard:refused:{kind}:{hour}"
_BUCKET_TTL_SEC = 8 * 24 * 3600


def _hour(ts: float) -> int:
    return int(ts // 3600)


async def record_refusal(kind: str) -> None:
    key = _KEY.format(kind=kind, hour=_hour(time.time()))
    try:
        if await db.incr(key) == 1:
            await db.expire(key, _BUCKET_TTL_SEC)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"refusal counter {kind} not recorded: {exc}")


async def count_refusals(
    start_ts: float, end_ts: float, *, strict: bool = False
) -> dict[str, int]:
    first, last = _hour(start_ts), _hour(end_ts)
    hours = range(first, last + 1)
    first_share = 1.0 - (start_ts - first * 3600) / 3600
    totals = dict.fromkeys(KINDS, 0)
    for kind in KINDS:
        keys = [_KEY.format(kind=kind, hour=h) for h in hours]
        try:
            values = await db.mget(keys)
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"refusal counter {kind} unreadable: {exc}")
            if strict:
                raise OSError("Refusal counters unavailable") from exc
            continue
        if strict and (not isinstance(values, list) or len(values) != len(keys)):
            raise OSError("Incomplete refusal counter read")
        counted = 0.0
        for hour, value in zip(hours, values or (), strict=False):
            if isinstance(value, bytes):
                value = value.decode("ascii", "ignore")
            try:
                n = int(value)
            except (TypeError, ValueError):
                if strict and value is not None:
                    raise OSError("Invalid refusal counter value") from None
                continue
            counted += n * first_share if hour == first and first != last else n
        totals[kind] = round(counted)
    return totals
