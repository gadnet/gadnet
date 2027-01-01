from __future__ import annotations

import time

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

KEY = "browser:policy_generation"


def check_seconds() -> float:
    try:
        value = int(
            _get_system_value("BROWSER_POLICY_GENERATION_CHECK_SECONDS", 1, int)
        )
    except (TypeError, ValueError):
        value = 1
    return float(max(0, min(value, 30)))


async def bump() -> int | None:
    try:
        from ..core.database import db

        value = await db.incr(KEY)
        return int(value) if value is not None else None
    except Exception as exc:  # noqa: BLE001
        _logger.debug("browser policy generation not bumped: %s", exc)
        return None


async def read(*, primary_only: bool = False) -> int | None:
    try:
        from ..core.database import db

        if primary_only:
            (raw,) = await db.mget_primary([KEY])
        else:
            raw = await db.get(KEY)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("browser policy generation unreadable: %s", exc)
        return None
    if raw is None:
        return 0
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


class GenerationWatch:

    def __init__(self) -> None:
        self._value: int | None = None
        self._at = 0.0

    async def current(self, *, force: bool = False) -> int | None:
        now = time.monotonic()
        if not force and self._at and now - self._at < check_seconds():
            return self._value
        self._at = now
        value = await read()
        if value is not None:
            self._value = value
        return self._value

    def reset(self) -> None:
        self._value = None
        self._at = 0.0
