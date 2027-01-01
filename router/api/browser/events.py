from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

CHANNEL = "browser"
EVENT_DIRTY = "policy_dirty"
DEBOUNCE_SECONDS = 2.0


def _int_setting(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(str(_get_system_value(name, str(default))))
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, value))


def keepalive_seconds() -> int:
    return _int_setting("BROWSER_EVENTS_KEEPALIVE_SECONDS", 25, 5, 300)


def recheck_seconds() -> int:
    return _int_setting("BROWSER_EVENTS_RECHECK_SECONDS", 60, 10, 3600)


def max_connections() -> int:
    return _int_setting("BROWSER_EVENTS_MAX_CONNECTIONS", 64, 1, 1024)


def max_per_session() -> int:
    return _int_setting("BROWSER_EVENTS_MAX_PER_SESSION", 2, 1, 64)


def notify_browser_policy_dirty(
    usernames: Iterable[str] | None = None, *, reason: str = ""
) -> None:
    users: list[str] | str = "*" if usernames is None else sorted(set(usernames))
    if users == []:
        return
    _invalidate_local_caches()
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    async def _publish() -> None:
        from .policy_generation import bump

        await bump()
        try:
            from ..admin.routes.websocket import broadcast

            await broadcast(
                CHANNEL,
                EVENT_DIRTY,
                {"users": users, "reason": reason[:60]},
                persist=False,
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug("browser policy signal not published: %s", exc)

    try:
        from ..infrastructure.tasks import spawn_bg

        spawn_bg(
            _publish(),
            f"browser-policy-dirty:{reason[:30]}",
            registry=_BACKGROUND_TASKS,
            module_name=__name__,
        )
    except Exception:  # noqa: BLE001
        task = loop.create_task(_publish())
        _BACKGROUND_TASKS.add(task)
        task.add_done_callback(_BACKGROUND_TASKS.discard)


_BACKGROUND_TASKS: set[asyncio.Task] = set()


def _invalidate_local_caches() -> None:
    try:
        from .content_blocking import invalidate as invalidate_places
        from .policy import invalidate_scoped_inputs

        invalidate_scoped_inputs()
        invalidate_places()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("browser policy caches not dropped: %s", exc)


@dataclass(eq=False)
class _Stream:
    username: str
    session_id: str | None = None
    client_ip: str | None = None
    wake: asyncio.Event = field(default_factory=asyncio.Event)


_streams: set[_Stream] = set()
_streams_lock = asyncio.Lock()
_dispatcher: asyncio.Task | None = None


def wake_streams(users: Any) -> int:
    _invalidate_local_caches()
    names = None if users == "*" else {str(u) for u in (users or [])}
    woken = 0
    for stream in list(_streams):
        if names is None or stream.username in names:
            stream.wake.set()
            woken += 1
    return woken


async def _dispatch(queue: asyncio.Queue) -> None:
    from ..admin.routes.websocket import _detach

    try:
        while True:
            envelope = await queue.get()
            data = envelope.get("data") if isinstance(envelope, dict) else None
            if isinstance(data, dict):
                wake_streams(data.get("users"))
    finally:
        await _detach(queue, [CHANNEL])


async def _ensure_dispatcher() -> None:
    global _dispatcher
    loop = asyncio.get_running_loop()
    if (
        _dispatcher is not None
        and not _dispatcher.done()
        and _dispatcher.get_loop() is loop
    ):
        return
    from ..admin.routes.websocket import _attach

    queue: asyncio.Queue = asyncio.Queue(maxsize=256)
    if not await _attach(queue, [CHANNEL]):
        _logger.warning("browser policy push: no SSE slot for the dispatcher")
        return
    _dispatcher = loop.create_task(_dispatch(queue))


async def register_stream(
    username: str, session_id: str | None = None, client_ip: str | None = None
) -> _Stream | None:
    async with _streams_lock:
        if len(_streams) >= max_connections():
            return None
        if session_id is not None and (
            sum(1 for s in _streams if s.session_id == session_id) >= max_per_session()
        ):
            return None
        stream = _Stream(username=username, session_id=session_id, client_ip=client_ip)
        _streams.add(stream)
    await _ensure_dispatcher()
    return stream


async def unregister_stream(stream: _Stream) -> None:
    async with _streams_lock:
        _streams.discard(stream)


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


async def _current_version(username: str, client_ip: str | None = None) -> str | None:
    from .policy import cached_policy_snapshot

    entry = await cached_policy_snapshot(username, client_ip)
    return None if entry is None else entry.version


async def policy_event_stream(
    stream: _Stream,
    *,
    is_disconnected,
    still_authorised,
    on_check,
) -> AsyncIterator[str]:
    try:
        version = await _current_version(stream.username, stream.client_ip)
        if version is None:
            yield _sse("reauth", {"reason": "unknown_user"})
            return
        yield _sse("policy", {"version": version})
        await on_check()

        keepalive = keepalive_seconds()
        recheck = recheck_seconds()
        next_recheck = time.monotonic() + recheck
        while True:
            timeout = max(0.0, min(keepalive, next_recheck - time.monotonic()))
            woken = False
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stream.wake.wait(), timeout=timeout)
                woken = True
            if await is_disconnected():
                return
            due = time.monotonic() >= next_recheck
            if not woken and not due:
                yield ": keepalive\n\n"
                continue
            if woken:
                await asyncio.sleep(DEBOUNCE_SECONDS)
                stream.wake.clear()
            next_recheck = time.monotonic() + recheck
            if not await still_authorised():
                yield _sse("reauth", {"reason": "session_ended"})
                return
            await on_check()
            fresh = await _current_version(stream.username, stream.client_ip)
            if fresh is None:
                yield _sse("reauth", {"reason": "unknown_user"})
                return
            if fresh != version:
                version = fresh
                yield _sse("policy", {"version": version})
            else:
                yield ": unchanged\n\n"
    finally:
        await unregister_stream(stream)
