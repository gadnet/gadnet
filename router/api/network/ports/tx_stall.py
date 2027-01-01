from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

SYSFS_NET = "/sys/class/net"
ALERT_ID = "lan_tx_stall"


@dataclass
class _Window:
    tx: int
    rx: int
    since: int
    alerted: bool = False


_windows: dict[str, _Window] = {}


def _setting(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(key, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def read_counters(name: str, root: str = SYSFS_NET) -> tuple[int, int] | None:
    values = []
    for counter in ("tx_packets", "rx_packets"):
        try:
            with open(
                os.path.join(root, name, "statistics", counter), encoding="ascii"
            ) as handle:
                values.append(int(handle.read().strip()))
        except (OSError, ValueError):
            return None
    return values[0], values[1]


BR_STATE_FORWARDING = 3


def _bridge_state(name: str, root: str) -> int | None:
    try:
        with open(os.path.join(root, name, "brport", "state"), encoding="ascii") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def bridge_blocked(name: str, root: str = SYSFS_NET) -> bool:
    names = [name]
    try:
        names += [
            entry[len("upper_") :]
            for entry in os.listdir(os.path.join(root, name))
            if entry.startswith("upper_")
        ]
    except OSError:
        pass
    for member in names:
        state = _bridge_state(member, root)
        if state is not None and state != BR_STATE_FORWARDING:
            return True
    return False


def observe(
    name: str,
    counters: tuple[int, int] | None,
    carrier: bool,
    now: int,
    stall_seconds: int,
    min_rx: int,
) -> str | None:
    if counters is None or not carrier:
        _windows.pop(name, None)
        return None
    tx, rx = counters
    window = _windows.get(name)
    if window is None or tx < window.tx or rx < window.rx:
        _windows[name] = _Window(tx, rx, now)
        return None
    if tx != window.tx:
        recovered = window.alerted
        _windows[name] = _Window(tx, rx, now)
        return "recovered" if recovered else None
    if window.alerted:
        return None
    if now - window.since >= stall_seconds and rx - window.rx >= min_rx:
        window.alerted = True
        return "stalled"
    return None


async def _report(name: str, event: str, now: int, stall_seconds: int) -> None:
    from ...infrastructure.logging.audit_logger import audit_logger
    from ...infrastructure.notifications.dispatch import notify_admin_alert

    minutes = max(1, stall_seconds // 60)
    if event == "stalled":
        title = f"Port {name} stopped sending"
        body = (
            f"Port {name} is still receiving, but has sent nothing for "
            f"{minutes} min, so devices behind it cannot reach the router. "
            "Unplug and replug the adapter, or restart the router."
        )
        severity = "high"
    else:
        title = f"Port {name} is sending again"
        body = f"Port {name} transmits again after a stall."
        severity = "medium"
    logger.warning("LAN port %s: transmit %s", name, event)
    try:
        await audit_logger.log_event(
            f"lan_tx_{event}", username="system", details={"port": name}
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("audit lan_tx_%s not recorded: %s", event, exc)
    await notify_admin_alert(
        ALERT_ID,
        event_key=f"{ALERT_ID}:{name}:{event}:{now}",
        title=title,
        body=body,
        severity=severity,
        url="/admin/ports",
    )


async def check(ports: Iterable[Any], wan: str | None, now: int) -> None:
    stall_seconds = _setting("LAN_TX_STALL_SECONDS", 120, 0, 3600)
    if stall_seconds == 0:
        _windows.clear()
        return
    min_rx = _setting("LAN_TX_STALL_MIN_RX", 20, 1, 100000)
    seen = set()
    for port in ports:
        name = getattr(port, "name", None)
        if not name or name == wan:
            continue
        seen.add(name)
        event = observe(
            name,
            read_counters(name),
            bool(getattr(port, "carrier", False)) and not bridge_blocked(name),
            now,
            stall_seconds,
            min_rx,
        )
        if event:
            try:
                await _report(name, event, now, stall_seconds)
            except Exception as exc:  # noqa: BLE001
                logger.warning("LAN port %s %s alert failed: %s", name, event, exc)
    for gone in set(_windows) - seen:
        _windows.pop(gone, None)
