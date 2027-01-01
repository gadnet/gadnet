from __future__ import annotations

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger

_KEY_PREFIX = "wifi:router_disassoc:"
_TTL_DEFAULT_SECONDS = 30

_logger = get_module_logger(__name__)


def _key(mac_address: str) -> str:
    return f"{_KEY_PREFIX}{mac_address.strip().lower()}"


def _ttl_seconds() -> int:
    try:
        ttl = int(
            _get_system_value(
                "WIFI_ROUTER_DISASSOC_MARKER_TTL_SECONDS", _TTL_DEFAULT_SECONDS, int
            )
        )
    except (TypeError, ValueError):
        ttl = _TTL_DEFAULT_SECONDS
    return max(1, ttl)


async def mark_router_disassociation(mac_address: str, reason: str = "") -> None:
    if not mac_address:
        return
    try:
        from ...core.database import db

        await db.set(
            _key(mac_address), {"reason": reason or "router"}, expire=_ttl_seconds()
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"router disassociation marker for {mac_address} not set: {exc}")


async def is_router_disassociation(mac_address: str) -> bool:
    if not mac_address:
        return False
    try:
        from ...core.database import db

        return bool(await db.get(_key(mac_address)))
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"router disassociation marker lookup failed: {exc}")
        return False
