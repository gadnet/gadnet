from __future__ import annotations

import heapq
from contextvars import ContextVar
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

_TOP_N = 3

_TRACED_METHODS: tuple[str, ...] = (
    "get",
    "set",
    "set_nx",
    "mget",
    "delete",
    "exists",
    "incr",
    "expire",
    "scan",
    "keys",
    "sadd",
    "srem",
    "smembers",
    "sismember",
    "zadd",
    "zrevrangebyscore",
    "zcard",
    "zcount",
    "zremrangebyscore",
    "delete_pattern",
    "pipeline_operations",
    "execute_lua",
)


@dataclass
class _SlowOp:
    duration_ms: float
    method: str
    key: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "key": self.key,
            "duration_ms": round(self.duration_ms, 2),
        }


@dataclass
class RedisOpStats:

    count: int = 0
    total_ms: float = 0.0
    slowlog_floor_ms: float = 30.0
    _top: list[tuple[float, str, str]] = field(default_factory=list)

    def record(self, method: str, key: Any, duration_ms: float) -> None:
        self.count += 1
        self.total_ms += duration_ms
        if duration_ms < self.slowlog_floor_ms:
            return
        key_str = _short_key(key)
        entry = (duration_ms, method, key_str)
        if len(self._top) < _TOP_N:
            heapq.heappush(self._top, entry)
        elif entry > self._top[0]:
            heapq.heapreplace(self._top, entry)

    def top(self) -> list[_SlowOp]:
        return [
            _SlowOp(duration_ms=d, method=m, key=k)
            for (d, m, k) in sorted(self._top, reverse=True)
        ]


def _short_key(key: Any) -> str:
    if key is None:
        return ""
    if isinstance(key, bytes):
        try:
            key = key.decode("utf-8", errors="replace")
        except Exception:
            key = repr(key)
    if not isinstance(key, str):
        key = repr(key)
    return key[:40]


_aggregator: ContextVar[RedisOpStats | None] = ContextVar(
    "_redis_op_aggregator", default=None
)


def begin_request_aggregation(slowlog_floor_ms: float = 30.0) -> RedisOpStats:
    stats = RedisOpStats(slowlog_floor_ms=slowlog_floor_ms)
    _aggregator.set(stats)
    return stats


def end_request_aggregation() -> RedisOpStats | None:
    stats = _aggregator.get()
    _aggregator.set(None)
    return stats


def current_aggregation() -> RedisOpStats | None:
    return _aggregator.get()


def record_op(method: str, key: Any, duration_ms: float) -> None:
    stats = _aggregator.get()
    if stats is None:
        return
    stats.record(method, key, duration_ms)


_INSTALLED: bool = False


def install_redis_tracing() -> bool:
    global _INSTALLED
    if _INSTALLED:
        return False

    try:
        from api.core.database import RedisBackend
    except Exception:
        return False

    for method_name in _TRACED_METHODS:
        original = getattr(RedisBackend, method_name, None)
        if original is None or getattr(original, "_perf_traced", False):
            continue
        setattr(RedisBackend, method_name, _wrap_method(method_name, original))

    _INSTALLED = True
    return True


def _wrap_method(method_name: str, original):

    async def _wrapper(self, *args, **kwargs):
        if _aggregator.get() is None:
            return await original(self, *args, **kwargs)
        start = perf_counter()
        try:
            return await original(self, *args, **kwargs)
        finally:
            key = args[0] if args else method_name
            record_op(method_name, key, (perf_counter() - start) * 1000.0)

    _wrapper._perf_traced = True
    _wrapper.__name__ = method_name
    _wrapper.__qualname__ = f"RedisBackend.{method_name}"
    return _wrapper


__all__ = [
    "RedisOpStats",
    "begin_request_aggregation",
    "current_aggregation",
    "end_request_aggregation",
    "install_redis_tracing",
    "record_op",
]
