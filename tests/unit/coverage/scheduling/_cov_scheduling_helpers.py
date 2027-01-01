from __future__ import annotations

import fnmatch
from typing import Any


class FakeDb:
    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.expiries: dict[str, int | None] = {}
        self.fail: dict[str, Exception] = {}
        self.calls: list[tuple] = []

    def _maybe_fail(self, op: str) -> None:
        exc = self.fail.get(op)
        if exc is not None:
            raise exc

    async def get(self, key, default=None):
        self.calls.append(("get", key))
        self._maybe_fail("get")
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self.calls.append(("set", key, value, expire))
        self._maybe_fail("set")
        self.store[key] = value
        self.expiries[key] = expire
        return True

    async def set_nx(self, key, value, expire=None):
        self.calls.append(("set_nx", key))
        self._maybe_fail("set_nx")
        if key in self.store:
            return False
        self.store[key] = value
        self.expiries[key] = expire
        return True

    async def delete(self, key):
        self.calls.append(("delete", key))
        return self.store.pop(key, None) is not None

    async def keys(self, pattern="*", user_context=None):
        self.calls.append(("keys", pattern))
        self._maybe_fail("keys")
        return sorted(k for k in self.store if fnmatch.fnmatch(k, pattern))

    async def mget(self, keys):
        self.calls.append(("mget", tuple(keys)))
        return [self.store.get(k) for k in keys]

    async def smembers(self, key):
        self.calls.append(("smembers", key))
        self._maybe_fail("smembers")
        return set(self.sets.get(key, set()))


class RecordingLogger:
    def __init__(self) -> None:
        self.records: list[tuple[str, str]] = []

    def _rec(self, level, msg, *args, **_kw):
        try:
            text = msg % args if args else str(msg)
        except Exception:
            text = str(msg)
        self.records.append((level, text))

    def debug(self, msg, *a, **kw):
        self._rec("debug", msg, *a, **kw)

    def info(self, msg, *a, **kw):
        self._rec("info", msg, *a, **kw)

    def warning(self, msg, *a, **kw):
        self._rec("warning", msg, *a, **kw)

    def error(self, msg, *a, **kw):
        self._rec("error", msg, *a, **kw)

    def critical(self, msg, *a, **kw):
        self._rec("critical", msg, *a, **kw)

    def at(self, level: str) -> list[str]:
        return [t for lvl, t in self.records if lvl == level]

    def any(self, level: str, needle: str) -> bool:
        return any(needle in t for t in self.at(level))


class RecordingScheduler:
    def __init__(self, running: bool = True) -> None:
        self.running = running
        self.jobs: dict[str, dict] = {}
        self.listeners: list[tuple] = []
        self.started = 0
        self.shutdowns: list[bool] = []

    def add_job(self, func, *args, **kwargs):
        self.jobs[kwargs.get("id")] = {"func": func, "kwargs": kwargs}
        return self.jobs[kwargs.get("id")]

    def add_listener(self, fn, mask):
        self.listeners.append((fn, mask))

    def get_jobs(self):
        return list(self.jobs.values())

    def remove_job(self, job_id):
        self.jobs.pop(job_id, None)

    def start(self):
        self.started += 1
        self.running = True

    def shutdown(self, wait: bool = True):
        self.shutdowns.append(wait)
        self.running = False
