from __future__ import annotations

import asyncio
from datetime import date, datetime, timedelta

from ...core.config import (
    _resolve_printer_daily_bytes_quota,
    _resolve_printer_daily_page_quota,
)
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

SENSITIVE_KEY_PREFIXES_PRINTING = ("printer:quota:",)


def _today_key() -> str:
    return date.today().isoformat()


def _seconds_to_local_midnight() -> tuple[int, bool]:
    try:
        now = datetime.now().astimezone()
        tomorrow = (now + timedelta(days=1)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        return (max(int((tomorrow - now).total_seconds()), 60), False)
    except (OSError, ValueError) as exc:
        _logger.warning(f"local TZ unavailable — quota TTL falls back to 24h: {exc!r}")
        return (86_400, True)


def _key(mac: str, kind: str, *, day: str | None = None) -> str:
    return f"printer:quota:{mac.lower()}:{day or _today_key()}:{kind}"


def _configured_limits() -> tuple[int, int]:
    return _resolve_printer_daily_page_quota(), _resolve_printer_daily_bytes_quota()


async def daily_limits() -> tuple[int, int]:
    return await asyncio.to_thread(_configured_limits)


async def reserve_quota(
    *,
    redis_client,
    mac: str,
    pages_requested: int,
    bytes_requested: int,
) -> tuple[bool, str | None]:
    page_cap, byte_cap = await daily_limits()

    page_key = _key(mac, "pages")
    byte_key = _key(mac, "bytes")

    try:
        pages_now = int(await redis_client.get(page_key) or 0)
        bytes_now = int(await redis_client.get(byte_key) or 0)
    except Exception as exc:  # noqa: BLE001
        await audit_logger.log_event(
            "printing:quota_check_failed",
            details={"owner_mac": mac, "stage": "read", "error": repr(exc)},
            severity="WARNING",
        )
        return (False, "redis_unreachable")

    if page_cap > 0 and pages_now + pages_requested > page_cap:
        await audit_logger.log_event(
            "printing:quota_exceeded",
            details={
                "owner_mac": mac,
                "quota_type": "pages",
                "requested": pages_requested,
                "daily_used": pages_now,
                "daily_cap": page_cap,
            },
            severity="WARNING",
        )
        return (False, "pages")
    if byte_cap > 0 and bytes_now + bytes_requested > byte_cap:
        await audit_logger.log_event(
            "printing:quota_exceeded",
            details={
                "owner_mac": mac,
                "quota_type": "bytes",
                "requested": bytes_requested,
                "daily_used": bytes_now,
                "daily_cap": byte_cap,
            },
            severity="WARNING",
        )
        return (False, "bytes")

    ttl, tz_fell_back = _seconds_to_local_midnight()
    if tz_fell_back:
        await audit_logger.log_event(
            "printing:quota_tz_fallback",
            details={"owner_mac": mac, "ttl_seconds": ttl},
            severity="WARNING",
        )
    pipe = redis_client.pipeline()
    pipe.incrby(page_key, pages_requested)
    pipe.expire(page_key, ttl)
    pipe.incrby(byte_key, bytes_requested)
    pipe.expire(byte_key, ttl)
    try:
        await pipe.execute()
    except Exception as exc:  # noqa: BLE001
        await audit_logger.log_event(
            "printing:quota_check_failed",
            details={"owner_mac": mac, "stage": "commit", "error": repr(exc)},
            severity="WARNING",
        )
        return (False, "redis_unreachable")
    return (True, None)


async def release_quota(
    *,
    redis_client,
    mac: str,
    pages_to_release: int,
    bytes_to_release: int,
) -> None:
    try:
        page_key = _key(mac, "pages")
        byte_key = _key(mac, "bytes")
        pipe = redis_client.pipeline()
        if pages_to_release > 0:
            pipe.decrby(page_key, pages_to_release)
        if bytes_to_release > 0:
            pipe.decrby(byte_key, bytes_to_release)
        await pipe.execute()
    except Exception as exc:  # noqa: BLE001
        _logger.info(f"quota release failed (non-fatal): {exc!r}")


async def current_usage(*, redis_client, mac: str) -> tuple[int, int]:
    day = _today_key()
    async with redis_client.pipeline() as pipe:
        pipe.get(_key(mac, "pages", day=day))
        pipe.get(_key(mac, "bytes", day=day))
        pages_raw, bytes_raw = await pipe.execute()
    pages, bytes_used = int(pages_raw or 0), int(bytes_raw or 0)
    if pages < 0 or bytes_used < 0:
        raise ValueError("Invalid print quota counter")
    return pages, bytes_used


__all__ = [
    "SENSITIVE_KEY_PREFIXES_PRINTING",
    "current_usage",
    "daily_limits",
    "release_quota",
    "reserve_quota",
]
