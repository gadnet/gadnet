import asyncio
import stat
import time
from datetime import UTC, datetime
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from typing import Literal

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_SWCLOCK_REFERENCE = Path("/var/lib/misc/openrc-shutdowntime")
_LEAP_STATES = {
    "Normal": "normal",
    "Insert second": "insert_second",
    "Delete second": "delete_second",
    "Not synchronised": "unsynchronized",
}


def _finite_number(raw: str) -> float | None:
    try:
        value = float(raw)
    except ValueError:
        return None
    return value if isfinite(value) else None


def _tracking_details(stdout: bytes, now: float) -> dict:
    rows = stdout.decode("ascii").splitlines()
    if len(rows) != 1:
        return {}
    values = rows[0].split(",")
    if len(values) != 14:
        return {}
    reference, address, raw_stratum, reference_time, correction, *_, raw_leap = values
    leap = _LEAP_STATES.get(raw_leap)
    if leap is None:
        return {}
    details: dict = {"basis": "chrony_tracking", "leap_status": leap}
    if leap == "unsynchronized":
        return {**details, "state": "unsynchronized"}
    stratum = int(raw_stratum)
    if not 1 <= stratum <= 15:
        return {}
    details["stratum"] = stratum
    try:
        source = ip_address(address)
    except ValueError:
        source = None
    if reference.upper() == "7F7F0101" and (source is None or source.is_loopback):
        return {**details, "state": "local"}
    details["state"] = "synchronized"
    if source is not None and not source.is_unspecified and "%" not in address:
        details["source_ip"] = str(source)
    measured_at = _finite_number(reference_time)
    if measured_at is not None and 0 < measured_at <= now:
        details["reference_age_seconds"] = int(now - measured_at)
    offset = _finite_number(correction)
    if offset is not None and isfinite(offset * 1000):
        details["clock_difference_ms"] = abs(offset) * 1000
    return details


async def read_chrony_csv(
    report: Literal["tracking", "sources", "authdata"],
) -> bytes | None:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    arguments = {
        "tracking": ["tracking"],
        "sources": ["sources", "-a"],
        "authdata": ["authdata"],
    }
    code, stdout, _ = await run_command_with_timeout(
        ["/usr/bin/chronyc", "-n", "-c", *arguments[report]],
        timeout=1.0,
        quiet_timeout=True,
    )
    return stdout if code == 0 else None


async def _read_tracking_details() -> dict:
    stdout = await read_chrony_csv("tracking")
    return _tracking_details(stdout, time.time()) if stdout is not None else {}


async def clock_sync_status(language: str) -> ExecutionResult:
    en = language == "en"
    details = await optional_read(_read_tracking_details(), timeout=1.3) or {}
    labels = {
        "synchronized": (
            "Chrony zgłasza synchronizację zegara routera ze źródłem czasu.",
            "Chrony reports the router clock is synchronized to a time source.",
        ),
        "local": (
            "Chrony pracuje w trybie lokalnym i korzysta z zegara routera.",
            "Chrony is in local mode and relies on the router clock.",
        ),
        "unsynchronized": (
            "Chrony zgłasza brak synchronizacji zegara routera.",
            "Chrony reports that the router clock is unsynchronized.",
        ),
        None: (
            "Brak odczytu synchronizacji zegara z chrony.",
            "The clock synchronization reading from chrony is unavailable.",
        ),
    }
    lines = [labels[details.get("state")][en]]
    if (source := details.get("source_ip")) is not None:
        lines.append(f"Time source — {source}." if en else f"Źródło czasu — {source}.")
    if (stratum := details.get("stratum")) is not None:
        lines.append(f"NTP stratum — {stratum}." if en else f"Warstwa NTP — {stratum}.")
    if (age := details.get("reference_age_seconds")) is not None:
        lines.append(
            f"Last processed measurement — {age} s ago."
            if en
            else f"Ostatni przetworzony pomiar — {age} s temu."
        )
    if (difference := details.get("clock_difference_ms")) is not None:
        lines.append(
            f"Difference between the system and NTP clocks — {difference:.3f} ms."
            if en
            else f"Różnica między zegarem systemowym a zegarem NTP — {difference:.3f} ms."
        )
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_clock_sync_status",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def boot_clock_reference(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_boot_clock_reference"
    sample = await optional_read(
        asyncio.to_thread(_SWCLOCK_REFERENCE.stat, follow_symlinks=False), timeout=0.8
    )
    if (
        sample is None
        or not stat.S_ISREG(sample.st_mode)
        or sample.st_mtime < CLOCK_SANITY_FLOOR.timestamp()
    ):
        message = (
            "The saved boot clock reference is unavailable."
            if en
            else "Zapisany czas odniesienia zegara rozruchowego jest niedostępny."
        )
        return ExecutionResult(
            action=operation,
            success=False,
            message=message,
            speech_text=message,
        )
    recorded = datetime.fromtimestamp(sample.st_mtime, UTC)
    elapsed = time.time() - sample.st_mtime
    stamp = recorded.astimezone().isoformat(sep=" ", timespec="seconds")
    if elapsed < 0:
        age_seconds = None
        age_text = (
            "The system clock is behind the saved reference."
            if en
            else "Zegar systemowy wskazuje wcześniejszy czas niż zapisany."
        )
    else:
        age_seconds = int(elapsed)
        age_text = (
            f"The saved reference is {age_seconds // 60} min old."
            if en
            else f"Wiek zapisanego czasu odniesienia wynosi {age_seconds // 60} min."
        )
    message = (
        f"The saved boot clock reference in the running system is {stamp}. {age_text}"
        if en
        else f"Czas odniesienia zegara rozruchowego zapisany w działającym systemie to {stamp}. {age_text}"
    )
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            "basis": "openrc_default_swclock_file",
            "recorded_at": recorded.isoformat(timespec="seconds"),
            "age_seconds": age_seconds,
            "system_clock_behind_reference": elapsed < 0,
        },
    )
