from __future__ import annotations

import glob
import logging
import shutil
from dataclasses import asdict, dataclass, field
from typing import Any

from api.core.config import _get_system_value

logger = logging.getLogger(__name__)

_SYSFS_PATTERNS = (
    "/sys/devices/platform/soc/soc:firmware/get_throttled",
    "/sys/devices/platform/*/*firmware*/get_throttled",
    "/sys/devices/platform/*firmware*/get_throttled",
)
_sysfs_cache: list[str | None] = []

_NOW_BITS = {
    0: "under_voltage",
    1: "freq_capped",
    2: "throttled",
    3: "soft_temp_limit",
}
_SINCE_BOOT_OFFSET = 16


@dataclass
class ThrottleState:

    raw: int
    now: list[str] = field(default_factory=list)
    since_boot: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def decode_throttled(raw: int) -> ThrottleState:
    state = ThrottleState(raw=raw)
    for bit, name in _NOW_BITS.items():
        if raw & (1 << bit):
            state.now.append(name)
        if raw & (1 << (bit + _SINCE_BOOT_OFFSET)):
            state.since_boot.append(name)
    return state


def _parse_word(text: str) -> int | None:
    text = text.strip()
    if "=" in text:
        text = text.split("=", 1)[1].strip()
    try:
        return int(text, 0) if text.lower().startswith("0x") else int(text, 16)
    except ValueError:
        return None


def _sysfs_path() -> str | None:
    if _sysfs_cache:
        return _sysfs_cache[0]
    found: str | None = None
    for pattern in _SYSFS_PATTERNS:
        matches = sorted(glob.glob(pattern))
        if matches:
            found = matches[0]
            break
    _sysfs_cache.append(found)
    return found


_THROTTLE_TTL_SECONDS = 60.0
_throttle_cache: list[tuple[float, ThrottleState | None]] = []


async def read_throttled() -> ThrottleState | None:
    import time

    now = time.monotonic()
    if _throttle_cache and now - _throttle_cache[0][0] < _THROTTLE_TTL_SECONDS:
        return _throttle_cache[0][1]
    state = await _read_throttled_uncached()
    _throttle_cache[:] = [(now, state)]
    return state


async def _read_throttled_uncached() -> ThrottleState | None:
    path = _sysfs_path()
    if path:
        try:
            with open(path, encoding="ascii") as fh:
                word = _parse_word(fh.read())
            if word is not None:
                return decode_throttled(word)
        except OSError as exc:
            logger.debug("get_throttled sysfs unreadable: %s", exc)

    if shutil.which("vcgencmd"):
        from api.infrastructure.system.subprocess_manager import (
            run_command_with_timeout,
        )

        try:
            rc, out, _err = await run_command_with_timeout(
                ["vcgencmd", "get_throttled"], timeout=5.0
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("vcgencmd get_throttled failed: %s", exc)
            return None
        if rc == 0:
            word = _parse_word(out.decode("ascii", "replace"))
            if word is not None:
                return decode_throttled(word)
    return None


def read_cpu_temperature() -> float | None:
    for path in (
        "/sys/class/thermal/thermal_zone0/temp",
        "/sys/class/hwmon/hwmon0/temp1_input",
    ):
        try:
            with open(path, encoding="ascii") as fh:
                return float(fh.read().strip()) / 1000.0
        except (OSError, ValueError):
            continue
    return None


def temperature_thresholds() -> tuple[float, float]:
    warn = float(_get_system_value("HW_TEMP_WARN_C", 75, float))
    crit = float(_get_system_value("HW_TEMP_CRIT_C", 82, float))
    return warn, max(crit, warn)


def hardware_alerts(
    temperature: float | None, throttle: ThrottleState | None
) -> list[dict[str, str]]:
    alerts: list[dict[str, str]] = []
    if temperature is not None:
        warn, crit = temperature_thresholds()
        if temperature >= warn:
            alerts.append(
                {
                    "type": "high_temperature",
                    "severity": "critical" if temperature >= crit else "warning",
                    "message": f"CPU temperature {temperature:.0f} C",
                }
            )
    if throttle is not None:
        if "under_voltage" in throttle.now:
            alerts.append(
                {
                    "type": "under_voltage",
                    "severity": "critical",
                    "message": "Power supply voltage too low - use the official 27 W supply",
                }
            )
        slowed = [c for c in throttle.now if c != "under_voltage"]
        if slowed:
            alerts.append(
                {
                    "type": "throttled",
                    "severity": "warning",
                    "message": "Processor slowed down (" + ", ".join(slowed) + ")",
                }
            )
    return alerts


async def hardware_snapshot(temperature: float | None) -> dict[str, Any]:
    throttle = await read_throttled()
    warn, crit = temperature_thresholds()
    return {
        "temperature_c": temperature,
        "temperature_warn_c": warn,
        "temperature_crit_c": crit,
        "throttle": throttle.to_dict() if throttle else None,
    }
