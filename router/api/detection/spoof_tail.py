from __future__ import annotations

import asyncio
import re
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from .portscan_tail import KernelLogTailer, _source_mac

_logger = get_module_logger(__name__)

_PREFIX = re.compile(
    r"\b(?:(UNLEASED_(?:ADMIN_|DNS_)?SRC)|MAC_SPOOF_(?:IN_)?([A-Za-z0-9_-]+?)"
    r"|(IPV6_SPOOF)):"
)
_FIELDS = re.compile(r"\b(SRC|MAC|DPT)=(\S*)")
_MAX_PENDING = 512
_EVALUATE_EVERY = 5.0

KIND_UNLEASED = "unleased"
KIND_MAC_MISMATCH = "mac_mismatch"
KIND_IPV6_FOREIGN = "ipv6_foreign_prefix"


@dataclass
class SpoofCandidate:

    source_ip: str
    mac: str | None
    kind: str
    zone: str | None
    first_seen: float
    last_seen: float
    hits: int = 1


def parse_line(line: str) -> tuple[str, str, str | None, str | None] | None:
    match = _PREFIX.search(line)
    if match is None:
        return None
    fields = dict(_FIELDS.findall(line[match.end() :]))
    src = fields.get("SRC")
    if not src:
        return None
    mac = _source_mac(fields.get("MAC", ""))
    if match.group(1):
        return KIND_UNLEASED, src, mac, None
    if match.group(3):
        return KIND_IPV6_FOREIGN, src, mac, None
    return KIND_MAC_MISMATCH, src, mac, match.group(2)


class SpoofDetector:

    def __init__(
        self,
        *,
        grace_seconds: float,
        cooldown_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.grace = max(10.0, float(grace_seconds))
        self.cooldown = max(0.0, float(cooldown_seconds))
        self._clock = clock
        self._pending: OrderedDict[tuple[str, str | None], SpoofCandidate] = (
            OrderedDict()
        )
        self._quiet_until: dict[str, float] = {}

    @staticmethod
    def _who(candidate: SpoofCandidate) -> str:
        return candidate.mac or candidate.source_ip

    def observe(self, line: str) -> None:
        parsed = parse_line(line)
        if parsed is None:
            return
        kind, src, mac, zone = parsed
        now = self._clock()
        if self._quiet_until.get(mac or src, 0.0) > now:
            return
        key = (src, mac)
        cand = self._pending.pop(key, None)
        if cand is None:
            cand = SpoofCandidate(src, mac, kind, zone, now, now, 0)
        cand.last_seen = now
        cand.hits += 1
        if kind == KIND_MAC_MISMATCH:
            cand.kind, cand.zone = kind, zone
        self._pending[key] = cand
        while len(self._pending) > _MAX_PENDING:
            self._pending.popitem(last=False)

    def due(self) -> list[SpoofCandidate]:
        now = self._clock()
        ready: list[SpoofCandidate] = []
        for key, cand in list(self._pending.items()):
            if now - cand.last_seen > self.grace:
                del self._pending[key]
            elif cand.last_seen - cand.first_seen >= self.grace:
                del self._pending[key]
                ready.append(cand)
        return ready

    def mark_alerted(self, candidate: SpoofCandidate) -> None:
        self._quiet_until[self._who(candidate)] = self._clock() + self.cooldown
        if len(self._quiet_until) > _MAX_PENDING:
            now = self._clock()
            for who in [w for w, t in self._quiet_until.items() if t <= now]:
                del self._quiet_until[who]


def _message(cand: SpoofCandidate, label: str) -> tuple[str, str]:
    if cand.kind == KIND_MAC_MISMATCH:
        return (
            "Device impersonating another address",
            f"{label} sent traffic as {cand.source_ip}, an address leased to "
            "another device. The router is blocking it.",
        )
    if cand.kind == KIND_IPV6_FOREIGN:
        return (
            "Device using another zone's IPv6 address",
            f"{label} is using {cand.source_ip}, an IPv6 address from a zone "
            "it is not assigned to. The router is blocking it.",
        )
    return (
        "Device using an address it was not given",
        f"{label} set its own address {cand.source_ip} instead of taking one "
        "from the router. The router is blocking its traffic and DNS.",
    )


class SpoofAlertProducer:

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._detector: SpoofDetector | None = None

    async def start(self) -> bool:
        from ..core.admin_state import is_admin_configured
        from ..core.config import get_config

        mon = get_config().monitoring
        if not mon.SPOOF_ALERT_ENABLED:
            _logger.info("Address-misuse alerts disabled (SPOOF_ALERT_ENABLED)")
            return False
        if not await is_admin_configured():
            return False
        if self._task is not None:
            return True
        detector = SpoofDetector(
            grace_seconds=mon.SPOOF_ALERT_GRACE_SECONDS,
            cooldown_seconds=mon.SPOOF_ALERT_COOLDOWN_SECONDS,
        )
        tailer = KernelLogTailer(str(mon.KERNEL_LOG_PATH))
        self._detector = detector
        self._task = asyncio.create_task(
            self._loop(tailer, detector), name="gadnet_spoof_alert"
        )
        _logger.info(f"Address-misuse alerts following {tailer.path}")
        return True

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
            self._detector = None

    async def _loop(self, tailer: KernelLogTailer, detector: SpoofDetector) -> None:
        next_check = 0.0
        while True:
            try:
                for line in await asyncio.to_thread(tailer.read_new_lines):
                    detector.observe(line)
                now = time.monotonic()
                if now >= next_check:
                    next_check = now + _EVALUATE_EVERY
                    for cand in detector.due():
                        if await self.handle(cand):
                            detector.mark_alerted(cand)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"address-misuse tail pass failed: {exc}")
            await asyncio.sleep(1.0)

    @staticmethod
    def _firewall_service() -> Any | None:
        try:
            from ..network.zones.manager import zone_manager

            return getattr(zone_manager, "_firewall_svc", None)
        except Exception:  # noqa: BLE001
            return None

    async def handle(self, cand: SpoofCandidate) -> bool:
        svc = self._firewall_service()
        if cand.kind != KIND_IPV6_FOREIGN and svc is not None and cand.mac:
            try:
                pins = await svc._collect_lease_pins()
            except Exception as exc:  # noqa: BLE001
                _logger.debug(f"lease re-check failed: {exc}")
                pins = {}
            holder = pins.get(cand.source_ip)
            if holder is not None and holder[0].lower() == cand.mac:
                ok, msg = await svc.reconcile_mac_ip_pinning()
                _logger.info(
                    f"{cand.source_ip} ({cand.mac}) holds a lease after "
                    f"{cand.hits} drops - pins rebuilt instead of alerting "
                    f"({'ok' if ok else msg})"
                )
                return False
        if await self._is_registered_switch(cand):
            _logger.info(
                f"{cand.source_ip} ({cand.mac}) is a registered switch - "
                "address-misuse alert skipped"
            )
            return True
        await self._alert(cand)
        return True

    @staticmethod
    async def _is_registered_switch(cand: SpoofCandidate) -> bool:
        if not cand.mac:
            return False
        try:
            from ..core.database import db
            from ..network.zones.services.firewall_service import (
                registered_switches,
            )

            switches = await registered_switches(db)
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"switch registry check failed: {exc}")
            return False
        mac = cand.mac.lower()
        return any(
            ip == cand.source_ip and mac in (bridge, pin)
            for bridge, pin, ip in switches
        )

    @staticmethod
    async def _label(mac: str | None) -> str:
        if not mac:
            return "A device"
        try:
            from ..core.database import db
            from ..core.database_keys import DatabaseKeys

            info = await db.get(DatabaseKeys.device_info_key(mac)) or {}
            name = str(
                info.get("custom_name")
                or info.get("name")
                or info.get("hostname")
                or ""
            ).strip()
        except Exception:  # noqa: BLE001
            name = ""
        return f"{name} ({mac})" if name else f"Device {mac}"

    async def _alert(self, cand: SpoofCandidate) -> None:
        label = await self._label(cand.mac)
        title, body = _message(cand, label)
        _logger.warning(f"{title}: {body}")
        try:
            from ..core.database import db
            from ..infrastructure.notifications.dispatch import notify_admins

            await notify_admins(
                db,
                notification_type="ip_spoof",
                title=title,
                body=body,
                url="/admin/devices",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"address-misuse push failed: {exc}")
        try:
            from ..infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="ip_spoof",
                ip_address=cand.source_ip,
                details={
                    "kind": cand.kind,
                    "mac": cand.mac,
                    "zone": cand.zone,
                    "drops_logged": cand.hits,
                    "seconds": int(cand.last_seen - cand.first_seen),
                },
                severity="high",
            )
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"address-misuse audit failed: {exc}")


spoof_alert_producer = SpoofAlertProducer()
