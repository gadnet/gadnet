from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from inspect import isawaitable
from typing import Any

from api.core.config import _get_system_value

__all__ = ("PUBSUB_POLL_TIMEOUT_SEC", "iter_pubsub_messages")


def _poll_timeout() -> float:
    try:
        return float(_get_system_value("PUBSUB_POLL_TIMEOUT_SEC", 15.0, float))
    except Exception:
        return 15.0


PUBSUB_POLL_TIMEOUT_SEC = _poll_timeout()


async def iter_pubsub_messages(
    pubsub: Any,
    *,
    pattern: bool = False,
    timeout: float | None = None,
    on_idle: Callable[[], None | Awaitable[None]] | None = None,
) -> AsyncIterator[dict]:
    wanted = "pmessage" if pattern else "message"
    poll = _poll_timeout() if timeout is None else timeout
    while True:
        message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=poll)
        if message is None:
            if on_idle is not None:
                result = on_idle()
                if isawaitable(result):
                    await result
            continue
        if message.get("type") != wanted:
            continue
        yield message
