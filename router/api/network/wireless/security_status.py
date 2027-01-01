import asyncio
import re
from typing import Literal, NamedTuple

from ...core.database_keys import DatabaseKeys
from .hostapd_control import read_hostapd
from .radio_status import read_ap_radios

SecurityMode = Literal["wpa2", "wpa3", "wpa2_wpa3"]
_PSK = frozenset({"WPA-PSK", "WPA-PSK-SHA256", "FT-PSK"})
_SAE = frozenset({"SAE", "FT-SAE", "SAE-EXT-KEY", "FT-SAE-EXT-KEY"})
_KEY_MANAGEMENT = (
    _PSK
    | _SAE
    | {
        "WPA-EAP",
        "WPA-EAP-SHA256",
        "WPA-EAP-SHA384",
        "FT-EAP",
        "FT-EAP-SHA384",
        "WPA-EAP-SUITE-B",
        "WPA-EAP-SUITE-B-192",
        "OWE",
        "DPP",
        "FILS-SHA256",
        "FILS-SHA384",
        "FT-FILS-SHA256",
        "FT-FILS-SHA384",
    }
)
_DATA_CIPHERS = frozenset({"CCMP", "CCMP-256", "GCMP", "GCMP-256", "TKIP", "NONE"})
_GROUP_CIPHERS = _DATA_CIPHERS | {"WEP-40", "WEP-104", "CCMP+TKIP", "GTK_NOT_USED"}
_AP_FIELDS = {
    "wpa",
    "key_mgmt",
    "group_cipher",
    "rsn_pairwise_cipher",
    "wpa_pairwise_cipher",
}
_STATION_HEADER = re.compile(r"(?m)^([a-fA-F0-9]{2}(?::[a-fA-F0-9]{2}){5})$")
_STA_COMMAND_ERROR = re.compile(
    r"(?m)^'STA-(?:FIRST|NEXT[^']*)' command (?:timed out|failed)\.$"
)
_FLAGS = re.compile(r"(?:\[[a-zA-Z0-9_]+\]|\[PENDING_POLL)*")
_STATION_RSN_AUTHENTICATION = {
    **dict.fromkeys(("2", "4", "6", "19", "20"), "wpa2_psk"),
    **dict.fromkeys(("8", "9", "24", "25"), "wpa3_sae"),
    **dict.fromkeys(("1", "3", "5", "13", "22", "23"), "rsn_8021x"),
    "11": "rsn_8021x_suite_b",
    "12": "rsn_8021x_suite_b_192",
    **dict.fromkeys(("14", "15", "16", "17"), "fils"),
    "18": "owe",
}
_STATION_WPA_AUTHENTICATION = {"1": "wpa_8021x", "2": "wpa_psk"}
_PAIRWISE_FIELD = "dot11RSNAStatsSelectedPairwiseCipher"
_CIPHERS = {
    "00-0f-ac-2": "TKIP",
    "00-50-f2-2": "TKIP",
    "00-0f-ac-4": "CCMP-128",
    "00-50-f2-4": "CCMP-128",
    "00-0f-ac-8": "GCMP-128",
    "00-0f-ac-9": "GCMP-256",
    "00-0f-ac-10": "CCMP-256",
}


class AccessPointSecurity(NamedTuple):
    interface: str
    mode: SecurityMode | None
    key_management: tuple[str, ...] | None = None
    group_cipher: str | None = None
    rsn_pairwise_ciphers: tuple[str, ...] | None = None
    wpa_pairwise_ciphers: tuple[str, ...] | None = None


class StationSecurity(NamedTuple):
    interface: str
    authorized: bool
    pmf: bool | None
    authentication: str | None
    pairwise_cipher: str | None


class StationPMFCounts(NamedTuple):
    protected: int
    unprotected: int
    interfaces_read: int
    interfaces_unavailable: int


_StationRow = tuple[str, StationSecurity]


def _read_ap_fields(output: str) -> dict[str, str | None]:
    fields: dict[str, str | None] = {}
    for line in output.split("\n"):
        key, separator, value = line.partition("=")
        if separator and key in _AP_FIELDS:
            fields[key] = None if key in fields else value.strip()
    return fields


def _allowed_tokens(
    value: str | None, allowed: frozenset[str]
) -> tuple[str, ...] | None:
    tokens = tuple(dict.fromkeys((value or "").split()))
    return tokens if tokens and allowed.issuperset(tokens) else None


def _read_security_mode(
    protocol: str | None, key_management: tuple[str, ...] | None
) -> SecurityMode | None:
    if protocol != "2" or key_management is None:
        return None
    methods = set(key_management)
    if methods - (_PSK | _SAE):
        return None
    if methods <= _PSK:
        return "wpa2"
    if methods <= _SAE:
        return "wpa3"
    return "wpa2_wpa3"


async def _read_access_point_security(interface: str) -> AccessPointSecurity:
    output = await read_hostapd(interface, "get_config")
    fields = _read_ap_fields(output) if output is not None else {}
    key_management = _allowed_tokens(fields.get("key_mgmt"), _KEY_MANAGEMENT)
    group_cipher = fields.get("group_cipher")
    return AccessPointSecurity(
        interface,
        _read_security_mode(fields.get("wpa"), key_management),
        key_management,
        group_cipher if group_cipher in _GROUP_CIPHERS else None,
        _allowed_tokens(fields.get("rsn_pairwise_cipher"), _DATA_CIPHERS),
        _allowed_tokens(fields.get("wpa_pairwise_cipher"), _DATA_CIPHERS),
    )


async def read_ap_security() -> list[AccessPointSecurity]:
    radios = await read_ap_radios()
    if not radios:
        return []
    interfaces = dict.fromkeys(radio.interface for radio in radios)
    results = await asyncio.gather(
        *(_read_access_point_security(interface) for interface in interfaces),
        return_exceptions=True,
    )
    return [
        (
            row
            if isinstance(row, AccessPointSecurity)
            else AccessPointSecurity(interface, None)
        )
        for interface, row in zip(interfaces, results, strict=True)
    ]


async def _read_station_security(
    interface: str, mac: str | None
) -> list[_StationRow] | None:
    output = await read_hostapd(interface, "all_sta")
    if output is None or _STA_COMMAND_ERROR.search(output):
        return None
    blocks = list(_STATION_HEADER.finditer(output))
    if output.strip() and not blocks:
        return None
    observations = []
    for index, block in enumerate(blocks):
        station_mac = block[1].lower()
        if mac is not None and station_mac != mac:
            continue
        end = blocks[index + 1].start() if index + 1 < len(blocks) else len(output)
        fields = {}
        for line in output[block.end() : end].splitlines():
            key, separator, value = line.partition("=")
            if separator and key in {
                "flags",
                "wpa",
                "AKMSuiteSelector",
                _PAIRWISE_FIELD,
            }:
                if key in fields:
                    return None
                fields[key] = value.strip()
        flags = fields.get("flags")
        if flags is None or not _FLAGS.fullmatch(flags):
            return None
        authorized = "[ASSOC]" in flags and "[AUTHORIZED]" in flags
        observations.append(
            (
                station_mac,
                StationSecurity(
                    interface,
                    authorized,
                    "[MFP]" in flags if authorized else None,
                    _station_authentication(fields) if authorized else None,
                    (
                        _CIPHERS.get(fields.get(_PAIRWISE_FIELD, "").lower())
                        if authorized
                        else None
                    ),
                ),
            )
        )
    return observations


def _station_authentication(fields: dict[str, str]) -> str | None:
    protocol = fields.get("wpa")
    selector = fields.get("AKMSuiteSelector", "").lower()
    oui, _, suite = selector.rpartition("-")
    if protocol == "2":
        if oui == "00-0f-ac":
            return _STATION_RSN_AUTHENTICATION.get(suite)
        if selector == "50-6f-9a-2":
            return "dpp"
    if protocol == "1" and oui in {"00-0f-ac", "00-50-f2"}:
        return _STATION_WPA_AUTHENTICATION.get(suite)
    return None


async def _station_tables(
    mac: str | None,
) -> tuple[list[list[_StationRow]], int]:
    radios = await read_ap_radios()
    if not radios:
        return [], 0
    interfaces = dict.fromkeys(radio.interface for radio in radios)
    results = await asyncio.gather(
        *(_read_station_security(interface, mac) for interface in interfaces),
        return_exceptions=True,
    )
    snapshots = [result for result in results if isinstance(result, list)]
    return snapshots, len(interfaces) - len(snapshots)


async def read_device_security(
    mac: str,
) -> tuple[list[StationSecurity], int, int] | None:
    identifier = DatabaseKeys.normalize_mac_for_key(mac)
    snapshots, unavailable = await _station_tables(identifier)
    if not snapshots and not unavailable:
        return None
    return (
        [observation for snapshot in snapshots for _, observation in snapshot],
        len(snapshots),
        unavailable,
    )


async def read_ap_pmf_counts() -> StationPMFCounts | None:
    snapshots, unavailable = await _station_tables(None)
    if not snapshots:
        return None
    counts = {True: 0, False: 0}
    for snapshot in snapshots:
        for _, station in snapshot:
            if station.pmf is not None:
                counts[station.pmf] += 1
    return StationPMFCounts(counts[True], counts[False], len(snapshots), unavailable)


async def read_ap_client_ids() -> tuple[set[str], int, int] | None:
    snapshots, unavailable = await _station_tables(None)
    if not snapshots:
        return None
    clients = {
        mac for snapshot in snapshots for mac, station in snapshot if station.authorized
    }
    return clients, len(snapshots), unavailable
