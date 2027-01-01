import time

from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.system.privileged import (
    PrivilegedOperationError,
    priv_priority_tags_async,
)

_last_sync = float("-inf")
logger = get_module_logger(__name__)


async def reconcile(*, changed: bool = False) -> None:
    global _last_sync
    now = time.monotonic()
    if not changed and now - _last_sync < 30:
        return
    _last_sync = now
    try:
        await priv_priority_tags_async()
    except (PrivilegedOperationError, OSError) as exc:
        logger.warning("VID 0 normalization unavailable: %s", exc)
