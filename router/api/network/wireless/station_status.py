import asyncio
import re
from collections.abc import Callable
from typing import NamedTuple, TypeVar

from ...core.database_keys import DatabaseKeys
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from .radio_status import read_ap_radios

_STATION = re.compile(
    r"(?m)^Station ([\da-fA-F]{2}(?::[\da-fA-F]{2}){5}) \(on ([^\s)]+)\)[ \t]*$"
)
_SIGNAL = re.compile(r"(-?\d{1,3})(?: \[[^\]]+\])? dBm")
_RATE = re.compile(r"([0-9]{1,6}(?:\.[0-9]{1,3})?) MBit/s(?:\s|$)")
_CONNECTED = re.compile(r"(\d{1,10}) seconds")
_Number = TypeVar("_Number", int, float)


class StationObservation(NamedTuple):
    interface: str
    associated: bool | None
    signal_dbm: int | None
    tx_rate_mbps: float | None
    rx_rate_mbps: float | None
    connected_seconds: int | None


def _read_number(
    pattern: re.Pattern[str], value: str, convert: Callable[[str], _Number]
) -> _Number | None:
    match = pattern.match(value)
    return convert(match[1]) if match else None


def _parse_station_dump(
    text: str, interface: str, mac: str
) -> list[StationObservation]:
    headers = list(_STATION.finditer(text))
    if (text.strip() and not headers) or any(row[2] != interface for row in headers):
        raise ValueError("Unrecognised iw station dump")
    observations = []
    for index, header in enumerate(headers):
        if header[1].lower() != mac:
            continue
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        fields = {}
        for line in text[header.end() : end].splitlines():
            key, separator, value = line.partition(":")
            if separator:
                fields[key.strip()] = value.strip()
        observations.append(
            StationObservation(
                interface=interface,
                associated={"yes": True, "no": False}.get(fields.get("associated", "")),
                signal_dbm=_read_number(_SIGNAL, fields.get("signal", ""), int),
                tx_rate_mbps=_read_number(_RATE, fields.get("tx bitrate", ""), float),
                rx_rate_mbps=_read_number(_RATE, fields.get("rx bitrate", ""), float),
                connected_seconds=_read_number(
                    _CONNECTED, fields.get("connected time", ""), int
                ),
            )
        )
    return observations


async def _read_ap_station_table(
    interface: str, mac: str
) -> list[StationObservation] | None:
    try:
        code, stdout, stderr = await run_command_with_timeout(
            ["doas", "/usr/sbin/iw", "dev", interface, "station", "dump"],
            timeout=1.5,
            quiet_timeout=True,
        )
        if code == 0 and not stderr.strip():
            return _parse_station_dump(stdout.decode(errors="replace"), interface, mac)
    except (OSError, TimeoutError, ValueError):
        return None
    return None


async def observe_ap_station(
    mac: str,
) -> tuple[list[StationObservation], int, int] | None:
    identifier = DatabaseKeys.normalize_mac_for_key(mac)
    radios = await read_ap_radios()
    if not radios:
        return None
    interfaces = dict.fromkeys(radio.interface for radio in radios)
    snapshots = await asyncio.gather(
        *(_read_ap_station_table(interface, identifier) for interface in interfaces)
    )
    return (
        [
            station
            for snapshot in snapshots
            if snapshot is not None
            for station in snapshot
        ],
        len(interfaces),
        snapshots.count(None),
    )
