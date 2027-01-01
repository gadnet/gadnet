from __future__ import annotations

import asyncio
import os
import re
import time
from collections import OrderedDict
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.system.privileged_tail import PrivilegedTail

_logger = get_module_logger(__name__)

LOG_PREFIX = "GADNET_PSCAN:"
_FIELDS = re.compile(r"\b(SRC|DST|DPT|PROTO|MAC)=(\S*)")
_MAX_SOURCES = 1024
_READ_CHUNK = 1 << 20


def _source_mac(mac_field: str) -> str | None:
    parts = mac_field.split(":")
    if len(parts) < 12:
        return None
    mac = ":".join(parts[6:12]).lower()
    return mac if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else None


class PortScanDetector:

    def __init__(
        self,
        *,
        threshold: int,
        window_seconds: float,
        cooldown_seconds: float,
        ignore_sources: set[str] | frozenset[str] = frozenset(),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.threshold = max(2, int(threshold))
        self.window = max(5.0, float(window_seconds))
        self.cooldown = max(0.0, float(cooldown_seconds))
        self.ignore = set(ignore_sources)
        self._clock = clock
        self._seen: OrderedDict[str, dict[tuple[str, str], float]] = OrderedDict()
        self._mac: dict[str, str] = {}
        self._quiet_until: dict[str, float] = {}

    def observe(self, line: str) -> dict[str, Any] | None:
        if LOG_PREFIX not in line:
            return None
        fields = dict(_FIELDS.findall(line))
        src, dst, dport = fields.get("SRC"), fields.get("DST"), fields.get("DPT")
        if not src or not dst or not dport or src in self.ignore:
            return None
        now = self._clock()
        if self._quiet_until.get(src, 0.0) > now:
            return None
        pairs = self._seen.pop(src, {})
        self._seen[src] = pairs
        pairs[(dst, dport)] = now
        cutoff = now - self.window
        for key in [k for k, seen in pairs.items() if seen < cutoff]:
            del pairs[key]
        mac = _source_mac(fields.get("MAC", ""))
        if mac:
            self._mac[src] = mac
        while len(self._seen) > _MAX_SOURCES:
            old, _ = self._seen.popitem(last=False)
            self._mac.pop(old, None)
        if len(pairs) < self.threshold:
            return None

        hosts = {d for d, _p in pairs}
        ports = {p for _d, p in pairs}
        event = {
            "event_type": "port_scan_attempt",
            "source_ip": src,
            "unique_ports": len(pairs),
            "distinct_hosts": len(hosts),
            "distinct_ports": len(ports),
            "window_seconds": int(self.window),
            "protocol": fields.get("PROTO", ""),
            "timestamp": datetime.now(UTC),
            "source": "kernel_log",
            "reason": "horizontal" if len(hosts) > len(ports) else "vertical",
        }
        if src in self._mac:
            event["source_mac"] = self._mac[src]
        del self._seen[src]
        self._quiet_until[src] = now + self.cooldown
        return event


class KernelLogTailer:

    def __init__(self, path: str) -> None:
        self.path = path
        self._inode: int | None = None
        self._position = 0
        self._partial = ""
        self._warned = False
        self._privileged: PrivilegedTail | None = None

    def close(self) -> None:
        if self._privileged is not None:
            self._privileged.close()

    def read_new_lines(self) -> list[str]:
        if self._privileged is not None:
            return self._privileged.read_new_lines()
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        if self._inode is None:
            self._inode, self._position = st.st_ino, st.st_size
            return []
        if st.st_ino != self._inode or st.st_size < self._position:
            self._inode, self._position, self._partial = st.st_ino, 0, ""
        if st.st_size == self._position:
            return []
        try:
            with open(self.path, "rb") as handle:
                handle.seek(self._position)
                chunk = handle.read(_READ_CHUNK)
        except PermissionError:
            self._privileged = PrivilegedTail(self.path)
            if self._privileged.start():
                return []
            if not self._warned:
                self._warned = True
                _logger.warning(f"Port-scan detection cannot read {self.path}")
            return []
        self._position += len(chunk)
        text = self._partial + chunk.decode("utf-8", errors="replace")
        lines = text.split("\n")
        self._partial = lines.pop()
        return [line.rstrip("\r") for line in lines]


class PortScanProducer:

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._detector: PortScanDetector | None = None

    @staticmethod
    def _ignored_sources(net: Any, mon: Any) -> set[str]:
        ignored = {"127.0.0.1", str(getattr(net, "ROUTER_IP", "") or "")}
        for zone in ("ADMIN", "TRUSTED", "GUEST", "IOT", "ISOLATION"):
            ignored.add(str(getattr(net, f"{zone}_GATEWAY", "") or ""))
        allow = str(getattr(mon, "PORTSCAN_ALLOW_SOURCES", "") or "")
        ignored.update(part.strip() for part in allow.split(",") if part.strip())
        ignored.discard("")
        return ignored

    async def start(self) -> bool:
        from ..core.config import get_config

        cfg = get_config()
        mon = cfg.monitoring
        if not mon.PORTSCAN_DETECTION_ENABLED:
            _logger.info("Port-scan detection disabled (PORTSCAN_DETECTION_ENABLED)")
            return False
        detector = PortScanDetector(
            threshold=mon.ML_TIER1_UNIQUE_PORTS_THRESHOLD,
            window_seconds=mon.PORTSCAN_WINDOW_SECONDS,
            cooldown_seconds=mon.PORTSCAN_COOLDOWN_SECONDS,
            ignore_sources=self._ignored_sources(cfg.network, mon),
        )
        tailer = KernelLogTailer(str(mon.KERNEL_LOG_PATH))
        self._detector = detector
        self._task = asyncio.create_task(
            self._loop(tailer, detector), name="gadnet_worker_portscan"
        )
        _logger.info(f"Port-scan detection following {tailer.path}")
        return True

    async def reconfigure(self) -> None:
        from ..core.config import get_config

        cfg = get_config()
        enabled = bool(cfg.monitoring.PORTSCAN_DETECTION_ENABLED)
        if not enabled:
            await self.stop()
            return
        if self._task is None:
            await self.start()
            return
        if self._detector is not None:
            self._detector.ignore = self._ignored_sources(cfg.network, cfg.monitoring)

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
            self._detector = None

    @staticmethod
    async def _loop(tailer: KernelLogTailer, detector: PortScanDetector) -> None:
        from .volumetric import publish_detection_events

        while True:
            try:
                lines = await asyncio.to_thread(tailer.read_new_lines)
                events = [e for e in map(detector.observe, lines) if e]
                if events:
                    publish_detection_events(events)
                    for event in events:
                        _logger.warning(
                            f"Port scan from {event['source_ip']}: "
                            f"{event['unique_ports']} targets in "
                            f"{event['window_seconds']} s"
                        )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"port-scan tail pass failed: {exc}")
            await asyncio.sleep(1.0)


portscan_producer = PortScanProducer()
