from __future__ import annotations

from threading import Lock
from time import monotonic

_MAX_TRACKED_KEYS = 4096


class PersistThrottle:

    def __init__(self) -> None:
        self._last: dict[str, float] = {}
        self._lock = Lock()

    def should_persist(self, key: str, interval_sec: float) -> bool:
        if interval_sec <= 0:
            return True
        now = monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and (now - last) < interval_sec:
                return False
            if len(self._last) >= _MAX_TRACKED_KEYS and key not in self._last:
                self._prune_locked(now, interval_sec)
            self._last[key] = now
            return True

    def _prune_locked(self, now: float, interval_sec: float) -> None:
        stale = [k for k, t in self._last.items() if (now - t) >= interval_sec]
        if stale:
            for k in stale:
                self._last.pop(k, None)
            return
        for k in sorted(self._last, key=self._last.__getitem__)[
            : max(1, len(self._last) // 2)
        ]:
            self._last.pop(k, None)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._last.clear()
            else:
                self._last.pop(key, None)


__all__ = ["PersistThrottle"]
