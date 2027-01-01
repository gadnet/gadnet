import asyncio
import re
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from .hostapd_control import read_hostapd

_BLOCK = re.compile(r"(?m)(?=^[ \t]*(?:Interface |Unnamed/non-netdev interface|phy#))")
_INTERFACE = re.compile(r"Interface ([A-Za-z0-9_.:-]{1,15})")
_CHANNEL = re.compile(
    r"channel ([1-9][0-9]{0,2}) \(([0-9]{3,5}(?:\.[0-9]{3})?) MHz\)(?P<rest>.*)"
)
_WIDTH = re.compile(
    r"^, width: ([0-9]{1,3}(?:\+[0-9]{1,3})?) MHz(?: \(no HT\))?(?:,|$)"
)
_REGULATORY_SECTION = re.compile(
    r"(?m)^(global|phy#[0-9]{1,10})( \(self-managed\))?[ \t]*$"
)
_REGULATORY_CODE = re.compile(r"(?m)^country ([A-Z]{2}|00|98|99):")
_TX_POWER = re.compile(r"txpower (-?[0-9]{1,3}(?:\.[0-9]{1,3})?) dBm")
_HOSTAPD_STATES = frozenset(
    {
        "UNINITIALIZED",
        "DISABLED",
        "COUNTRY_UPDATE",
        "ACS",
        "HT_SCAN",
        "DFS",
        "ENABLED",
        "NO_IR",
    }
)
_CAC_REMAINING = "cac_time_left_seconds"
_SYSFS_NET = Path("/sys/class/net")


class AccessPointRadio(NamedTuple):
    interface: str
    channel: int
    frequency_mhz: float
    width_mhz: str | None

    @property
    def band(self) -> str | None:
        frequency = self.frequency_mhz
        if 2400 <= frequency < 2500:
            return "2.4 GHz"
        if 4900 <= frequency < 5925:
            return "5 GHz"
        if 5925 <= frequency <= 7125:
            return "6 GHz"
        return None


class AccessPointHealth(NamedTuple):
    interface: str
    state: str | None
    cac_left_seconds: int | None


class RegulatoryDomain(NamedTuple):
    scope: str
    code: str
    self_managed: bool


class AccessPointTransmitPower(NamedTuple):
    interface: str
    driver_power_dbm: float | None


def parse_regulatory_domains(output: str) -> list[RegulatoryDomain]:
    domains: dict[str, RegulatoryDomain | None] = {}
    headers = list(_REGULATORY_SECTION.finditer(output))
    for index, header in enumerate(headers):
        scope, self_managed = header.groups()
        end = headers[index + 1].start() if index + 1 < len(headers) else len(output)
        codes = _REGULATORY_CODE.findall(output, header.end(), end)
        domains[scope] = (
            RegulatoryDomain(scope, codes[0], bool(self_managed))
            if scope not in domains and len(codes) == 1
            else None
        )
    return [domain for domain in domains.values() if domain is not None]


async def read_regulatory_domains() -> list[RegulatoryDomain] | None:
    code, stdout, _ = await run_command_with_timeout(
        ["/usr/sbin/iw", "reg", "get"], timeout=1.5, quiet_timeout=True
    )
    return (
        parse_regulatory_domains(stdout.decode(errors="replace")) if code == 0 else None
    )


def _ap_blocks(output: str) -> Iterator[tuple[str, list[str]]]:
    for block in _BLOCK.split(output):
        lines = block.strip().splitlines()
        if not lines or not (interface := _INTERFACE.fullmatch(lines[0].strip())):
            continue
        fields = [line.strip() for line in lines[1:]]
        if "type AP" in fields:
            yield interface[1], fields


def parse_ap_radios(output: str) -> list[AccessPointRadio]:
    radios = []
    for interface, fields in _ap_blocks(output):
        for field in fields:
            if channel := _CHANNEL.fullmatch(field):
                width = _WIDTH.match(channel["rest"])
                radios.append(
                    AccessPointRadio(
                        interface,
                        int(channel[1]),
                        float(channel[2]),
                        width[1] if width else None,
                    )
                )
                break
    return radios


async def _read_iw_devices() -> str | None:
    code, stdout, _ = await run_command_with_timeout(
        ["doas", "/usr/sbin/iw", "dev"], timeout=1.5, quiet_timeout=True
    )
    return stdout.decode(errors="replace") if code == 0 else None


async def read_ap_radios() -> list[AccessPointRadio] | None:
    output = await _read_iw_devices()
    return parse_ap_radios(output) if output is not None else None


async def read_ap_transmit_power() -> list[AccessPointTransmitPower] | None:
    output = await _read_iw_devices()
    if output is None:
        return None
    powers = []
    for interface, fields in _ap_blocks(output):
        readings = [field for field in fields if field.startswith("txpower ")]
        reading = _TX_POWER.fullmatch(readings[0]) if len(readings) == 1 else None
        powers.append(
            AccessPointTransmitPower(interface, float(reading[1]) if reading else None)
        )
    return powers


async def read_bridge_hairpin(interface: str) -> bool | None:
    if interface in {".", ".."} or not _INTERFACE.fullmatch(f"Interface {interface}"):
        return None
    attribute = _SYSFS_NET / interface / "brport" / "hairpin_mode"
    try:
        value = await asyncio.to_thread(attribute.read_text, encoding="ascii")
    except (OSError, UnicodeError):
        return None
    return {"0": False, "1": True}.get(value.strip())


def _parse_hostapd_status(interface: str, output: str) -> AccessPointHealth:
    fields = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {"state", _CAC_REMAINING}:
            if key in fields:
                return AccessPointHealth(interface, None, None)
            fields[key] = value
    state = fields.get("state")
    if state not in _HOSTAPD_STATES:
        return AccessPointHealth(interface, None, None)
    remaining = fields.get(_CAC_REMAINING, "")
    seconds = (
        int(remaining)
        if state == "DFS" and re.fullmatch(r"[0-9]{1,10}", remaining)
        else None
    )
    return AccessPointHealth(interface, state, seconds)


async def read_ap_health() -> list[AccessPointHealth] | None:
    output = await _read_iw_devices()
    if output is None:
        return None
    interfaces = dict.fromkeys(interface for interface, _ in _ap_blocks(output))
    readings = await asyncio.gather(
        *(read_hostapd(interface, "status") for interface in interfaces),
        return_exceptions=True,
    )
    return [
        (
            _parse_hostapd_status(interface, reading)
            if isinstance(reading, str)
            else AccessPointHealth(interface, None, None)
        )
        for interface, reading in zip(interfaces, readings, strict=True)
    ]
