import asyncio
from datetime import UTC, datetime
from typing import Literal

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger

POLICY_APPLY_KEY = "dns_filter:policy_apply:last"
POLICY_APPLY_TTL_SECONDS = 86400
PolicyApplyState = Literal["reloaded", "unchanged", "failed"]
_logger = get_module_logger(__name__)


async def record_policy_apply(state: PolicyApplyState, duration_ms: int) -> None:
    entry = {
        "state": state,
        "completed_at": datetime.now(UTC).isoformat(),
        "duration_ms": duration_ms,
    }
    try:
        async with asyncio.timeout(0.35):
            await db.set(
                POLICY_APPLY_KEY, entry, expire=POLICY_APPLY_TTL_SECONDS, durable=False
            )
    except Exception as exc:
        _logger.debug(
            "DNS policy apply observation unavailable: %s", type(exc).__name__
        )
