import json
import re
import sys
import threading
import time
from collections.abc import Callable

_LABEL = re.compile(r"api(?:\.[A-Za-z_][A-Za-z_0-9]*)+:[A-Za-z_][A-Za-z_0-9]*\Z")
_FORWARDERS = frozenset(
    {
        "keys",
        "scan",
        "scan_iter",
        "_collect_keys_from_backends",
        "_try_redis_operation",
        "_try_redis_keys",
    }
)


class ScanDiagnostics:

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self.started = clock()
        self.lock = threading.Lock()
        self.rows: dict[str, dict[str, int | float]] = {}
        self.diagnostic_failures = 0

    def record(
        self,
        source: str,
        started: float,
        pages: int,
        completed: int,
        failed: int,
        cancelled: int,
        fallback: int,
    ) -> None:
        try:
            now = self.clock()
            source = (
                source if len(source) <= 192 and _LABEL.fullmatch(source) else "other"
            )
            payload = None
            with self.lock:
                if (
                    source not in self.rows
                    and sum(k != "other" for k in self.rows) >= 32
                ):
                    source = "other"
                row = self.rows.setdefault(
                    source,
                    {
                        "calls": 0,
                        "pages": 0,
                        "completed": 0,
                        "failed": 0,
                        "cancelled": 0,
                        "fallback": 0,
                        "wall_seconds": 0.0,
                    },
                )
                for name, value in (
                    ("calls", 1),
                    ("pages", pages),
                    ("completed", completed),
                    ("failed", failed),
                    ("cancelled", cancelled),
                    ("fallback", fallback),
                ):
                    row[name] += value
                row["wall_seconds"] += max(0.0, now - started)
                if now - self.started >= 60.0:
                    payload = {
                        "window_seconds": round(now - self.started, 6),
                        "sources": self.rows,
                        "diagnostic_failures": self.diagnostic_failures,
                    }
                    self.rows = {}
                    self.started = now
            if payload is not None:
                from ...infrastructure.logging.logger_factory import get_module_logger

                get_module_logger(__name__).info(
                    "Redis SCAN diagnostics: %s",
                    json.dumps(payload, separators=(",", ":")),
                )
        except Exception:
            self.diagnostic_failures += 1


_COLLECTOR = ScanDiagnostics()


def begin_scan() -> tuple[float, str]:
    source = "other"
    frame = None
    try:
        frame = sys._getframe(1)
        for _ in range(8):
            if frame is None:
                break
            module = frame.f_globals.get("__name__", "")
            name = frame.f_code.co_name
            if isinstance(module, str) and module.startswith("api."):
                forwarded = (module == "api.core.database" and name in _FORWARDERS) or (
                    module == "api.infrastructure.observability.redis_op_tracer"
                    and name == "_wrapper"
                )
                if not forwarded:
                    candidate = f"{module}:{name}"
                    if len(candidate) <= 192 and _LABEL.fullmatch(candidate):
                        source = candidate
                    break
            frame = frame.f_back
    except Exception:
        pass
    finally:
        del frame
    return time.monotonic(), source


def record_scan(
    source: str,
    started: float,
    pages: int,
    completed: int,
    failed: int,
    cancelled: int,
    fallback: int,
) -> None:
    _COLLECTOR.record(source, started, pages, completed, failed, cancelled, fallback)
