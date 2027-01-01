#!/usr/bin/env python3

import asyncio
import contextlib
import contextvars
import json
import os
import time
from collections.abc import Iterator

from ..logging.logger_factory import get_module_logger
from .maintenance_commit_hold import maintenance_commit_active
from .privileged import lbu_commit_timeout_seconds, priv_lbu_commit_async

_UPDATE_COMMIT_PHASES = frozenset(
    {"applying_swap", "restarting", "probing", "awaiting_commit", "rolling_back"}
)
_UPDATE_HOLD_POLL_SECONDS = 5.0

_LBU_COMMIT_DEBOUNCE_SECONDS = 5.0
_LBU_COMMIT_MAX_WAIT_SECONDS = 60.0

_lbu_commit_task: asyncio.Task | None = None
_lbu_commit_lock = asyncio.Lock()
_pending_reason: str = "config write"
_dirty: bool = False
_dirty_generation: int = 0
_first_pending_monotonic: float | None = None

_DERIVED_COMMIT_INTERVAL_DEFAULT = 3600
_derived_context: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "lbu_derived_commit", default=False
)
_derived_dirty: bool = False
_first_derived_monotonic: float | None = None
_derived_reason: str = "derived state"
_derived_commit_task: asyncio.Task | None = None
_derived_generation: int = 0


def _update_hold_seconds() -> float:
    from ...core.config import _get_system_value

    try:
        probes = int(_get_system_value("UPDATE_PROBE_ATTEMPTS", "12")) * int(
            _get_system_value("UPDATE_PROBE_INTERVAL_SEC", "5")
        )
        commit = int(_get_system_value("UPDATE_COMMIT_WAIT_SEC", "180"))
    except (TypeError, ValueError):
        probes, commit = 60, 180
    return float(probes + max(commit, lbu_commit_timeout_seconds() + 60) + 300)


def update_commit_due() -> bool:
    from ...core.config import _get_system_value

    path = os.path.join(
        str(_get_system_value("UPDATE_STAGING_DIR", "/var/lib/gadnet/updates")),
        "state.json",
    )
    try:
        if time.time() - os.stat(path).st_mtime > _update_hold_seconds():
            return False
        with open(path, encoding="utf-8") as handle:
            phase = json.load(handle).get("phase")
    except (OSError, ValueError, AttributeError):
        return False
    return phase in _UPDATE_COMMIT_PHASES


def _automatic_commit_held() -> bool:
    return update_commit_due() or maintenance_commit_active()


def schedule_lbu_commit_debounced(reason: str = "config write") -> None:
    global _pending_reason, _dirty, _first_pending_monotonic, _dirty_generation
    if _derived_context.get() and _derived_interval_seconds() > 0:
        _schedule_derived_commit(reason)
        return
    _pending_reason = reason
    _dirty_generation += 1
    _dirty = True
    if _first_pending_monotonic is None:
        _first_pending_monotonic = time.monotonic()
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    loop.create_task(_reschedule_lbu_commit())


def lbu_commit_pending() -> bool:
    return _dirty


def _derived_interval_seconds() -> float:
    from ...core.config import _get_system_value

    try:
        return float(
            _get_system_value(
                "LBU_DERIVED_COMMIT_INTERVAL_SEC",
                str(_DERIVED_COMMIT_INTERVAL_DEFAULT),
            )
        )
    except (TypeError, ValueError):
        return float(_DERIVED_COMMIT_INTERVAL_DEFAULT)


@contextlib.contextmanager
def derived_commits() -> Iterator[None]:
    token = _derived_context.set(True)
    try:
        yield
    finally:
        _derived_context.reset(token)


def _schedule_derived_commit(reason: str) -> None:
    global _derived_dirty, _first_derived_monotonic, _derived_reason
    global _derived_commit_task, _derived_generation
    _derived_reason = reason
    _derived_dirty = True
    _derived_generation += 1
    if _first_derived_monotonic is None:
        _first_derived_monotonic = time.monotonic()
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if (
        _derived_commit_task is None
        or _derived_commit_task.done()
        or _derived_commit_task.get_loop() is not loop
    ):
        _derived_commit_task = loop.create_task(_derived_commit_after_interval())


def _derived_commit_overdue() -> bool:
    return (
        _derived_dirty
        and _first_derived_monotonic is not None
        and time.monotonic() - _first_derived_monotonic >= _derived_interval_seconds()
    )


async def _derived_commit_after_interval() -> None:
    global _first_derived_monotonic
    try:
        while _derived_dirty and _first_derived_monotonic is not None:
            remaining = (
                _first_derived_monotonic
                + _derived_interval_seconds()
                - time.monotonic()
            )
            if remaining > 0:
                await asyncio.sleep(remaining)
                continue
            while _automatic_commit_held():
                await asyncio.sleep(_UPDATE_HOLD_POLL_SECONDS)
            if await _commit_and_clear(_derived_reason, force=False) is False:
                _first_derived_monotonic = time.monotonic()
    except asyncio.CancelledError:
        return


async def _reschedule_lbu_commit() -> None:
    global _lbu_commit_task

    async with _lbu_commit_lock:
        if _lbu_commit_task is not None and not _lbu_commit_task.done():
            _lbu_commit_task.cancel()
        _lbu_commit_task = asyncio.create_task(_lbu_commit_after_quiet())


async def _lbu_commit_after_quiet() -> None:
    deadline = (
        _first_pending_monotonic or time.monotonic()
    ) + _LBU_COMMIT_MAX_WAIT_SECONDS
    wait = min(_LBU_COMMIT_DEBOUNCE_SECONDS, deadline - time.monotonic())
    if wait < 0:
        wait = 0.0
    try:
        await asyncio.sleep(wait)
        while _automatic_commit_held():
            await asyncio.sleep(_UPDATE_HOLD_POLL_SECONDS)
    except asyncio.CancelledError:
        return
    await _commit_and_clear(_pending_reason, force=False)


async def _commit_and_clear_locked(reason: str, *, force: bool) -> bool | None:
    global _dirty, _first_pending_monotonic
    global _derived_dirty, _first_derived_monotonic
    logger = get_module_logger(__name__)

    if not force and not _dirty and not _derived_dirty:
        return None
    if not force and _automatic_commit_held():
        return None
    derived_before = _derived_generation
    ordinary_before = _dirty_generation
    try:
        committed = await priv_lbu_commit_async()
    except Exception as e:
        logger.warning(
            "lbu commit (%s) failed: %s "
            "(stays dirty; reverts on reboot until a commit succeeds)",
            reason,
            e,
        )
        return False

    if committed:
        if _dirty_generation == ordinary_before:
            _dirty = False
            _first_pending_monotonic = None
        if _derived_generation == derived_before:
            _derived_dirty = False
            _first_derived_monotonic = None
        elif _derived_dirty:
            _first_derived_monotonic = time.monotonic()
        logger.info("lbu commit succeeded after %s", reason)
    else:
        logger.warning(
            "lbu commit after %s skipped "
            "(low disk; stays dirty, reverts on reboot until next commit)",
            reason,
        )
    return committed


async def _commit_and_clear(reason: str, *, force: bool) -> bool | None:
    async with _lbu_commit_lock:
        return await _commit_and_clear_locked(reason, force=force)


async def flush_lbu_commit_now(
    reason: str = "pre-reboot", *, lock_acquire_timeout: float | None = None
) -> bool:
    global _lbu_commit_task

    if _lbu_commit_task is not None and not _lbu_commit_task.done():
        _lbu_commit_task.cancel()
    _lbu_commit_task = None

    if lock_acquire_timeout is None:
        return bool(await _commit_and_clear(reason, force=True))

    logger = get_module_logger(__name__)
    try:
        await asyncio.wait_for(_lbu_commit_lock.acquire(), lock_acquire_timeout)
    except TimeoutError:
        logger.warning(
            "flush lbu (%s): lock busy after %.1fs — SKIPPING lbu commit for the "
            "power action (a debounced/periodic commit holds it, likely stuck on "
            "failing media; periodic commit already captured prior state)",
            reason,
            lock_acquire_timeout,
        )
        return False
    try:
        return bool(await _commit_and_clear_locked(reason, force=True))
    finally:
        _lbu_commit_lock.release()


async def flush_lbu_commit_until(
    reason: str,
    deadline: float,
    *,
    min_attempt_seconds: float | None = None,
    retry_delay_seconds: float = 3.0,
) -> bool:
    logger = get_module_logger(__name__)
    if min_attempt_seconds is None:
        min_attempt_seconds = lbu_commit_timeout_seconds()
    attempt = 1
    while True:
        if await flush_lbu_commit_now(reason=reason):
            return True
        remaining = deadline - time.monotonic() - retry_delay_seconds
        if remaining < min_attempt_seconds:
            return False
        attempt += 1
        logger.info(
            "lbu commit (%s) retry %d, %.0fs of budget left", reason, attempt, remaining
        )
        await asyncio.sleep(retry_delay_seconds)


def request_startup_lbu_commit(reason: str) -> bool:
    from ...core.admin_state import is_stage2_in_progress

    logger = get_module_logger(__name__)
    if is_stage2_in_progress():
        logger.info(
            "lbu commit (%s) deferred to Stage 2 finalize (Phase 15 commits once)",
            reason,
        )
        return False
    schedule_lbu_commit_debounced(reason)
    return True


def lbu_commit_guard() -> asyncio.Lock:
    return _lbu_commit_lock


async def commit_lbu_if_dirty(reason: str = "periodic") -> bool | None:
    global _lbu_commit_task

    if not _dirty and not _derived_commit_overdue():
        return None
    if _automatic_commit_held():
        return None

    async with _lbu_commit_lock:
        if _lbu_commit_task is not None and not _lbu_commit_task.done():
            _lbu_commit_task.cancel()
        _lbu_commit_task = None

    return await _commit_and_clear(reason, force=False)
