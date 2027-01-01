from __future__ import annotations

import asyncio
import contextlib
import os
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .bridge_fdb import learned_ports
from .zones import physical_of

logger = get_module_logger(__name__)

SYSFS_ROOT = "/sys"
MODES = ("block", "alert", "off")
BR_STATE_DISABLED = "0"
BR_STATE_FORWARDING = "3"
BR_STATE_BLOCKING = "4"


def _int_setting(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(key, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def guard_mode() -> str:
    mode = str(_get_system_value("LOOP_GUARD_MODE", "block")).strip().lower()
    return mode if mode in MODES else "block"


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return None


def bridges(sysfs_root: str = SYSFS_ROOT, *, strict: bool = False) -> list[str]:
    net = os.path.join(sysfs_root, "class", "net")
    try:
        names = sorted(os.listdir(net))
    except OSError:
        if strict:
            raise
        return []
    return [n for n in names if os.path.isdir(os.path.join(net, n, "bridge"))]


def is_wireless(name: str, sysfs_root: str = SYSFS_ROOT) -> bool:
    base = os.path.join(sysfs_root, "class", "net", name)
    return os.path.exists(os.path.join(base, "wireless")) or os.path.exists(
        os.path.join(base, "phy80211")
    )


def wired_members(
    bridge: str, sysfs_root: str = SYSFS_ROOT, *, strict: bool = False
) -> list[str]:
    brif = os.path.join(sysfs_root, "class", "net", bridge, "brif")
    try:
        names = sorted(os.listdir(brif))
    except OSError:
        if strict:
            raise
        return []
    return [n for n in names if not is_wireless(n, sysfs_root)]


def port_state(bridge: str, port: str, sysfs_root: str = SYSFS_ROOT) -> str | None:
    return _read(
        os.path.join(sysfs_root, "class", "net", bridge, "brif", port, "state")
    )


def _port_gone(bridge: str, port: str, sysfs_root: str) -> bool:
    try:
        os.stat(os.path.join(sysfs_root, "class", "net", bridge, "brif", port))
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        pass
    return False


def _port_no(bridge: str, port: str, sysfs_root: str) -> int:
    raw = _read(
        os.path.join(sysfs_root, "class", "net", bridge, "brif", port, "port_no")
    )
    try:
        return int(raw or "0", 0)
    except ValueError:
        return 0


def pick_port(bridge: str, ports: set[str], sysfs_root: str = SYSFS_ROOT) -> str:
    return max(
        ports,
        key=lambda p: ("." not in p, _port_no(bridge, p, sysfs_root), p),
    )


def _stp_state(bridge: str, sysfs_root: str) -> str | None:
    path = os.path.join(sysfs_root, "class", "net", bridge, "bridge", "stp_state")
    return _read(path)


def stp_off(bridge: str, sysfs_root: str = SYSFS_ROOT) -> bool:
    return _stp_state(bridge, sysfs_root) == "0"


def _observe_bridges(
    sysfs_root: str, target: str | None
) -> dict[str, tuple[str | None, dict[str, str | None] | None]]:
    reports: dict[str, tuple[str | None, dict[str, str | None] | None]] = {}
    for bridge in bridges(sysfs_root, strict=True):
        if target is not None and bridge != target:
            continue
        stp = _stp_state(bridge, sysfs_root)
        try:
            members = wired_members(bridge, sysfs_root, strict=True)
        except OSError:
            reports[bridge] = (stp, None)
            continue
        reports[bridge] = (
            stp,
            {port: port_state(bridge, port, sysfs_root) for port in members},
        )
    return reports


def router_macs(sysfs_root: str = SYSFS_ROOT) -> set[str]:
    out: set[str] = set()
    for bridge in bridges(sysfs_root):
        mac = _read(os.path.join(sysfs_root, "class", "net", bridge, "address"))
        if mac:
            out.add(mac.lower())
    return out


def _admin_range(ip: str) -> bool:
    from ipaddress import ip_address

    from ...onboarding.hosting import _in_flat_range, _in_zone_subnet

    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    return _in_flat_range(
        addr, "FLAT_ADMIN_IP_START", "FLAT_ADMIN_IP_END"
    ) or _in_zone_subnet(addr, "ADMIN_SUBNET", str(_get_system_value("ROUTER_IP", "")))


async def _admin_ports(proc_arp: str = "/proc/net/arp") -> set[str]:
    from .service import admin_port_name

    try:
        with open(proc_arp, encoding="utf-8") as fh:
            next(fh, None)
            ips = [cols[0] for cols in (line.split() for line in fh) if cols]
    except OSError:
        return set()
    out: set[str] = set()
    for ip in ips:
        if not _admin_range(ip):
            continue
        try:
            port = await admin_port_name(ip)
        except Exception as exc:  # noqa: BLE001
            logger.debug("admin port of %s not read: %s", ip, exc)
            continue
        if port:
            out.add(port)
    return out


async def _set_state(port: str, state: str) -> tuple[int, str]:
    from .service import _ip

    return await _ip("link", "set", "dev", port, "type", "bridge_slave", "state", state)


async def _audit(event: str, details: dict[str, Any]) -> None:
    try:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_event(event, username="system", details=details)
    except Exception as exc:  # noqa: BLE001
        logger.debug("audit %s not recorded: %s", event, exc)


async def _notify(event_key: str, title: str, body: str) -> None:
    try:
        from ...infrastructure.notifications.dispatch import notify_admin_alert

        await notify_admin_alert(
            "network_loop",
            event_key=event_key,
            title=title,
            body=body,
            severity="high",
            url="/admin/ports",
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("Loop alert not sent: %s", exc)


@dataclass
class _Block:
    until: float
    hold: int
    release_reason: str | None = None


class LoopGuard:
    def __init__(
        self,
        sysfs_root: str = SYSFS_ROOT,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._sysfs = sysfs_root
        self._clock = clock
        self._task: asyncio.Task[None] | None = None
        self._where: dict[str, dict[str, str]] = {}
        self._moves: dict[tuple[str, str], deque[tuple[float, str, str]]] = {}
        self._blocked: dict[tuple[str, str], _Block] = {}
        self._released: dict[tuple[str, str], tuple[float, int]] = {}
        self._alerted: dict[tuple[str, frozenset[str]], float] = {}
        self._recovered = False
        self.reasserts = 0

    @property
    def blocked(self) -> dict[tuple[str, str], float]:
        return {k: b.until for k, b in self._blocked.items()}

    async def observe(self, target: str | None = None) -> dict:
        reports = await asyncio.to_thread(_observe_bridges, self._sysfs, target)
        running = self._task is not None and not self._task.done()
        observed = []
        for bridge, (stp, members) in reports.items():
            blocking = []
            unavailable = None
            tracked = {
                port: block
                for (bridge_name, port), block in self._blocked.items()
                if bridge_name == bridge
            }
            if members is not None:
                unavailable = sum(
                    state not in {"0", "1", "2", "3", "4"} for state in members.values()
                )
                for port, state in members.items():
                    if state == BR_STATE_BLOCKING:
                        block = tracked.pop(port, None)
                        blocking.append(
                            {
                                "port": port,
                                "tracked_by_guard": block is not None,
                                "release_pending": block is not None
                                and block.release_reason is not None,
                            }
                        )
            observed.append(
                {
                    "bridge": bridge,
                    "stp": {"0": "off", "1": "kernel", "2": "userspace"}.get(stp or ""),
                    "wired_ports": len(members) if members is not None else None,
                    "unavailable_port_states": unavailable,
                    "blocking_ports": blocking,
                    "unconfirmed_guard_blocks": sorted(tracked),
                }
            )
        return {
            "mode": guard_mode(),
            "running": running,
            "initial_recovery_complete": running and self._recovered,
            "bridges": observed,
        }

    async def tick(self) -> None:
        mode = guard_mode()
        now = self._clock()
        if not self._recovered:
            self._recovered = await self._lift_stale_blocks()
        if mode == "off":
            await self._release(lambda _b: True, now, "guard switched off")
            self._where.clear()
            self._moves.clear()
            return
        await self._release(lambda b: now >= b.until, now, "hold expired")
        await self._reassert()
        window = _int_setting("LOOP_GUARD_WINDOW_SECONDS", 30, 5, 600)
        flaps = _int_setting("LOOP_GUARD_FLAPS", 3, 2, 50)
        min_macs = _int_setting("LOOP_GUARD_MIN_MACS", 2, 1, 50)
        own = router_macs(self._sysfs)
        seen: set[str] = set()
        for bridge in bridges(self._sysfs):
            seen.add(bridge)
            wired = set(wired_members(bridge, self._sysfs))
            table = await asyncio.to_thread(learned_ports, bridge, self._sysfs)
            if table is None:
                continue
            previous = self._where.get(bridge, {})
            for mac, port in table.items():
                old = previous.get(mac)
                if old and old != port and old in wired and port in wired:
                    self._moves.setdefault((bridge, mac), deque()).append(
                        (now, old, port)
                    )
            self._where[bridge] = table
            echoed = {p for m, p in table.items() if m in own and p in wired}
            groups: dict[frozenset[str], list[str]] = {}
            for (br, mac), moves in list(self._moves.items()):
                if br != bridge:
                    continue
                while moves and now - moves[0][0] > window:
                    moves.popleft()
                if not moves:
                    del self._moves[(br, mac)]
                elif len(moves) >= flaps:
                    pair = frozenset(p for m in moves for p in m[1:]) & wired
                    groups.setdefault(pair, []).append(mac)
            for pair, macs in groups.items():
                if len(pair) < 2 or (len(macs) < min_macs and not pair & echoed):
                    continue
                await self._on_loop(bridge, set(pair), sorted(macs), mode, now)
                if bridge not in self._where:
                    break
        for gone in set(self._where) - seen:
            self._where.pop(gone, None)

    async def _reassert(self) -> None:
        for (bridge, port), block in list(self._blocked.items()):
            if block.release_reason is not None:
                continue
            state = port_state(bridge, port, self._sysfs)
            if state in (None, BR_STATE_BLOCKING, BR_STATE_DISABLED):
                continue
            rc, err = await _set_state(port, BR_STATE_BLOCKING)
            if rc != 0:
                logger.warning("Could not re-block %s on %s: %s", port, bridge, err)
                continue
            self.reasserts += 1
            logger.info("Port %s on %s blocked again (was %s)", port, bridge, state)

    async def _lift_stale_blocks(self) -> bool:
        recovered = True
        for bridge in bridges(self._sysfs):
            if not stp_off(bridge, self._sysfs):
                continue
            for port in wired_members(bridge, self._sysfs):
                if (bridge, port) in self._blocked or (
                    port_state(bridge, port, self._sysfs) != BR_STATE_BLOCKING
                ):
                    continue
                rc, err = await _set_state(port, BR_STATE_FORWARDING)
                if rc != 0:
                    recovered = False
                    logger.warning("Could not unblock %s on %s: %s", port, bridge, err)
                else:
                    logger.info("Port %s on %s: stale loop block lifted", port, bridge)
        return recovered

    async def _alert(
        self, bridge: str, involved: set[str], details: dict[str, Any], now: float
    ) -> None:
        ports_text = ", ".join(sorted(involved))
        key = (bridge, frozenset(involved))
        hold = _int_setting("LOOP_GUARD_HOLD_SECONDS", 300, 30, 86400)
        if now - self._alerted.get(key, -1e18) < hold:
            return
        self._alerted[key] = now
        logger.warning("Network loop on %s between %s", bridge, ports_text)
        await _audit("network_loop_detected", details)
        await _notify(
            f"detected:{bridge}:{ports_text}:{int(time.time())}",
            "Network loop detected",
            f"The same devices keep appearing behind {ports_text} ({bridge}): "
            "two cables close a loop, for example both into one switch. "
            "Unplug one of them.",
        )

    async def _on_loop(
        self, bridge: str, involved: set[str], macs: list[str], mode: str, now: float
    ) -> None:
        free = {p for p in involved if (bridge, p) not in self._blocked}
        ports_text = ", ".join(sorted(involved))
        details = {"bridge": bridge, "ports": sorted(involved), "macs": macs[:10]}
        if mode == "alert" or len(free) < 2:
            await self._alert(bridge, involved, details, now)
            return
        admin = await _admin_ports()
        candidates = {
            p
            for p in free
            if p not in admin and physical_of(p, self._sysfs) not in admin
        }
        if not candidates:
            await self._alert(bridge, involved, details, now)
            return
        port = pick_port(bridge, candidates, self._sysfs)
        hold = self._next_hold(bridge, port, now)
        rc, err = await _set_state(port, BR_STATE_BLOCKING)
        for key in [k for k in self._moves if k[0] == bridge]:
            del self._moves[key]
        self._where.pop(bridge, None)
        if rc != 0:
            logger.warning("Could not block %s on %s: %s", port, bridge, err)
            await _audit(
                "network_loop_block_failed", {**details, "port": port, "error": err}
            )
            return
        self._blocked[(bridge, port)] = _Block(until=now + hold, hold=hold)
        logger.warning(
            "Network loop on %s between %s: %s blocked for %d s",
            bridge,
            ports_text,
            port,
            hold,
        )
        await _audit(
            "network_loop_blocked", {**details, "port": port, "hold_seconds": hold}
        )
        await _notify(
            f"blocked:{bridge}:{port}:{int(time.time())}",
            f"Port {port} blocked: network loop",
            f"The same devices kept appearing behind {ports_text} ({bridge}), so "
            f"two cables closed a loop. The router stopped forwarding on {port}; "
            "its devices stay reachable through the other end of the loop. "
            f"Unplug the extra cable - the port is retried in {hold // 60 or 1} min.",
        )

    def _next_hold(self, bridge: str, port: str, now: float) -> int:
        base = _int_setting("LOOP_GUARD_HOLD_SECONDS", 300, 30, 86400)
        ceiling = max(
            base, _int_setting("LOOP_GUARD_HOLD_MAX_SECONDS", 3600, 30, 86400)
        )
        last = self._released.get((bridge, port))
        if last and now - last[0] < ceiling:
            return min(last[1] * 2, ceiling)
        return base

    async def _release(
        self, which: Callable[[_Block], bool], now: float, reason: str
    ) -> None:
        for (bridge, port), block in list(self._blocked.items()):
            if block.release_reason is None:
                if not which(block):
                    continue
                block.release_reason = reason
            state = port_state(bridge, port, self._sysfs)
            if state is None and not _port_gone(bridge, port, self._sysfs):
                continue
            if state == BR_STATE_BLOCKING:
                rc, err = await _set_state(port, BR_STATE_FORWARDING)
                if rc != 0:
                    logger.warning("Could not unblock %s on %s: %s", port, bridge, err)
                await _audit(
                    "network_loop_released",
                    {
                        "bridge": bridge,
                        "port": port,
                        "reason": block.release_reason,
                        "ok": rc == 0,
                    },
                )
                if rc != 0:
                    continue
                logger.info(
                    "Port %s on %s forwards again (%s)",
                    port,
                    bridge,
                    block.release_reason,
                )
            del self._blocked[(bridge, port)]
            self._released[(bridge, port)] = (now, block.hold)

    async def start(self) -> bool:
        if IS_WINDOWS or IS_DEVELOPMENT:
            return False
        if self._task is not None:
            return True
        self._task = asyncio.create_task(self._run(), name="loop-guard")
        return True

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
            self._task = None
        with contextlib.suppress(Exception):
            await self._release(lambda _b: True, self._clock(), "guard stopped")

    async def _run(self) -> None:
        while True:
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.warning("Loop guard pass failed: %s", exc)
            await asyncio.sleep(_int_setting("LOOP_GUARD_INTERVAL_SECONDS", 2, 1, 60))


loop_guard = LoopGuard()
