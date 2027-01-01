from __future__ import annotations

import logging
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

CLOCK_SANITY_FLOOR = datetime(2020, 1, 1, tzinfo=UTC)

BUILD_TIMESTAMP_PATH = "/etc/gadnet/build-timestamp"

DEFAULT_CERT_CLOCK_SKEW_HOURS = 24


def _mtime_utc(path: str | os.PathLike[str]) -> datetime | None:
    try:
        return datetime.fromtimestamp(Path(path).stat().st_mtime, tz=UTC)
    except OSError:
        return None


def clock_floor(anchor_path: str | os.PathLike[str] | None = None) -> datetime:
    floor = CLOCK_SANITY_FLOOR
    built = _mtime_utc(anchor_path if anchor_path is not None else BUILD_TIMESTAMP_PATH)
    if built is not None:
        floor = max(floor, built)
    return floor


def trustworthy_now(
    now: datetime, anchor_path: str | os.PathLike[str] | None = None
) -> datetime | None:
    floor = clock_floor(anchor_path)
    if now < floor:
        logger.warning(
            "Device clock reads %s, before the floor of %s - ignoring validity "
            "windows until the clock is set",
            now.isoformat(),
            floor.isoformat(),
        )
        return None
    return now


def cert_skew_allowance() -> timedelta:
    hours = DEFAULT_CERT_CLOCK_SKEW_HOURS
    try:
        from .config import _get_system_value

        raw = str(_get_system_value("CERT_CLOCK_SKEW_HOURS", "") or "").strip()
        if raw:
            hours = int(raw)
    except (ImportError, TypeError, ValueError):
        pass
    if hours < 0:
        hours = DEFAULT_CERT_CLOCK_SKEW_HOURS
    return timedelta(hours=hours)


def certificate_validity_window(
    validity_days: int,
    *,
    now: datetime | None = None,
    anchor_path: str | os.PathLike[str] | None = None,
) -> tuple[datetime, datetime]:
    current = now or datetime.now(UTC)
    floor = clock_floor(anchor_path)
    not_before = current - cert_skew_allowance()
    not_after = max(current, floor) + timedelta(days=validity_days)
    if current < floor:
        logger.info(
            "Clock reads %s, behind the image build time %s - measuring "
            "certificate expiry from the build time so the full %d-day "
            "lifetime survives the next NTP step",
            current.isoformat(),
            floor.isoformat(),
            validity_days,
        )
    return not_before, not_after
