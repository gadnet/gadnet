#!/usr/bin/env python3

import asyncio
import json
from collections.abc import Awaitable, Callable
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Any, TypeVar

from ...infrastructure.logging.logger_factory import get_module_logger
from ..decorators.retry import (
    DEFAULT_BASE_DELAY,
    DEFAULT_MAX_ATTEMPTS,
    is_redis_watch_error,
)

T = TypeVar("T")


class OptimisticLockError(Exception):

    def __init__(
        self, message: str, attempts: int = 0, last_error: Exception | None = None
    ):
        self.attempts = attempts
        self.last_error = last_error
        super().__init__(message)


async def with_optimistic_lock(
    redis_client,
    key: str,
    operation: Callable[[dict[str, Any]], Awaitable[tuple[bool, T, str | None]]],
    default_data: dict[str, Any] | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    base_delay: float = DEFAULT_BASE_DELAY,
    db_fallback=None,
) -> tuple[bool, T | None, str | None]:
    if redis_client is None:
        if db_fallback is not None:
            return await _execute_with_lock_fallback(
                db_fallback, key, operation, default_data
            )
        return False, None, "Redis client not available"

    for attempt in range(max_attempts):
        try:
            if db_fallback is not None:
                return await _execute_with_lock_fallback(
                    db_fallback, key, operation, default_data
                )
            outcome = await _execute_watched_operation(
                redis_client, key, operation, default_data
            )
            if outcome is not None:
                return outcome
        except Exception as exc:
            if not is_redis_watch_error(exc):
                get_module_logger(__name__).warning(
                    f"Optimistic lock attempt {attempt + 1}/{max_attempts} failed for key {key}: {exc}"
                )
                if attempt >= max_attempts - 1:
                    return (
                        False,
                        None,
                        f"Operation failed after {max_attempts} attempts: {exc!s}",
                    )

        if attempt + 1 < max_attempts:
            await asyncio.sleep(base_delay * (2**attempt))

    return False, None, f"Operation failed: maximum retries ({max_attempts}) exceeded"


async def _execute_watched_operation(
    redis_client,
    key: str,
    operation: Callable[[dict[str, Any]], Awaitable[tuple[bool, T, str | None]]],
    default_data: dict[str, Any] | None,
) -> tuple[bool, T, str | None] | None:
    async with redis_client.pipeline(transaction=True) as pipe:
        await pipe.watch(key)
        raw_data = await pipe.get(key)
        data = default_data.copy() if default_data else {}
        if raw_data:
            try:
                data = json.loads(raw_data)
            except (json.JSONDecodeError, TypeError):
                pass

        success, result, error = await operation(data)
        if not success and error:
            return success, result, error

        pipe.multi()
        pipe.set(key, json.dumps(data))
        if await pipe.execute() is None:
            return None
        return success, result, error


async def _execute_with_lock_fallback(
    db_instance,
    key: str,
    operation: Callable[[dict[str, Any]], Awaitable[tuple[bool, T, str | None]]],
    default_data: dict[str, Any] | None = None,
) -> tuple[bool, T | None, str | None]:
    operation_lock = getattr(db_instance, "_get_operation_lock", None)
    async with operation_lock() if callable(operation_lock) else nullcontext():
        data = await db_instance.get(key) or (
            default_data.copy() if default_data else {}
        )

        success, result, error = await operation(data)

        if success and not await db_instance.set(key, data):
            return False, None, "Storage did not confirm the update"

        return success, result, error


async def atomic_list_add(
    redis_client,
    key: str,
    list_field: str,
    item: Any,
    default_data: dict[str, Any] | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    base_delay: float = DEFAULT_BASE_DELAY,
    db_fallback=None,
    timestamp_field: str | None = None,
) -> tuple[bool, list[Any] | None, str | None]:

    async def operation(data: dict[str, Any]) -> tuple[bool, list[Any], str | None]:
        current_list = data.get(list_field, [])

        if item in current_list:
            return False, current_list, f"Item already exists in {list_field}"

        new_list = current_list + [item]
        data[list_field] = new_list

        if timestamp_field:
            data[timestamp_field] = datetime.now(UTC).isoformat()

        return True, new_list, None

    return await with_optimistic_lock(
        redis_client=redis_client,
        key=key,
        operation=operation,
        default_data=default_data,
        max_attempts=max_attempts,
        base_delay=base_delay,
        db_fallback=db_fallback,
    )


async def atomic_list_remove(
    redis_client,
    key: str,
    list_field: str,
    item: Any,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    base_delay: float = DEFAULT_BASE_DELAY,
    db_fallback=None,
    timestamp_field: str | None = None,
) -> tuple[bool, list[Any] | None, str | None]:

    async def operation(data: dict[str, Any]) -> tuple[bool, list[Any], str | None]:
        current_list = data.get(list_field, [])

        if item not in current_list:
            return False, current_list, f"Item not found in {list_field}"

        new_list = [x for x in current_list if x != item]
        data[list_field] = new_list

        if timestamp_field:
            data[timestamp_field] = datetime.now(UTC).isoformat()

        return True, new_list, None

    return await with_optimistic_lock(
        redis_client=redis_client,
        key=key,
        operation=operation,
        default_data={},
        max_attempts=max_attempts,
        base_delay=base_delay,
        db_fallback=db_fallback,
    )
