from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from threading import Lock
from time import monotonic
from typing import Any

from .portscan_tail import KernelLogTailer, _source_mac

_PREFIX = re.compile(r"\bkernel:\s*(?:\[[^\]]+\]\s*)?GADNET_ADMIN_DROP:\s")
_FIELDS = re.compile(r"\b(SRC|DST|SPT|MAC)=(\S*)")
ADMIN_ACCESS_WINDOW_SECONDS = 60
ADMIN_ACCESS_MIN_ATTEMPTS = 3
_MAX_SOURCES = 1024


class AdminAccessDrops:

    def __init__(self, path: str, *, clock: Callable[[], float] = monotonic) -> None:
        self._tail = KernelLogTailer(path)
        self._tail_lock = Lock()
        self._clock = clock
        self._attempts: OrderedDict[str, dict[tuple[str, int], float]] = OrderedDict()

    def close(self) -> None:
        with self._tail_lock:
            self._tail.close()

    def poll(self) -> list[dict[str, Any]]:
        with self._tail_lock:
            return self.observe(self._tail.read_new_lines())

    def observe(self, lines: Iterable[str]) -> list[dict[str, Any]]:
        now = self._clock()
        cutoff = now - ADMIN_ACCESS_WINDOW_SECONDS
        events = []
        for line in lines:
            prefix = _PREFIX.search(line)
            if prefix is None:
                continue
            fields = dict(_FIELDS.findall(line[prefix.end() :]))
            try:
                source = str(ipaddress.ip_address(fields["SRC"]))
                dest = str(ipaddress.ip_address(fields["DST"]))
                port = int(fields["SPT"])
            except (ValueError, KeyError):
                continue
            if not 0 < port <= 65535:
                continue
            mac = _source_mac(fields.get("MAC", ""))
            identity = mac or source
            attempts = {
                key: seen
                for key, seen in self._attempts.pop(identity, {}).items()
                if seen >= cutoff
            }
            self._attempts[identity] = attempts
            if len(self._attempts) > _MAX_SOURCES:
                self._attempts.popitem(last=False)
            key = (dest, port)
            if key in attempts:
                continue
            attempts[key] = now
            if len(attempts) == ADMIN_ACCESS_MIN_ATTEMPTS:
                events.append(
                    {
                        "event_type": "admin_access_dropped",
                        "source": "kernel_log",
                        "source_ip": source,
                        "source_mac": mac,
                        "dropped_attempts": len(attempts),
                        "timestamp": datetime.now(UTC),
                    }
                )
            if len(attempts) > ADMIN_ACCESS_MIN_ATTEMPTS:
                attempts.pop(next(iter(attempts)))
        return events
