from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any, TypeVar

from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)
_ResultT = TypeVar("_ResultT")


class OwnedOperationCancelled(RuntimeError):
    pass


async def drain_owned(
    operation: Coroutine[Any, Any, _ResultT], *, context: str
) -> _ResultT:
    worker = asyncio.create_task(operation)
    interruption = None
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError as exc:
            if worker.cancelled():
                break
            interruption = exc
        except Exception:
            break
    if worker.cancelled():
        if interruption is not None:
            raise interruption
        raise OwnedOperationCancelled("Owned certificate operation was cancelled")
    try:
        result = worker.result()
    except Exception as exc:
        if interruption is not None:
            logger.error(
                "Owned certificate operation failed (%s): %s",
                context,
                type(exc).__name__,
            )
            raise interruption from exc
        raise
    if interruption is not None:
        raise interruption
    return result
