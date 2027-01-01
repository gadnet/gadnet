import asyncio
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address

from ...core.config import get_config
from ...core.database import get_db
from ...core.database_keys import DatabaseKeys
from ...devices.identity import build_identity
from ...infrastructure.validation.validators.unified import validate_mac_address
from ...network.isolation_observation import observe_forward_isolation
from .device_network_state import forward_isolation_message
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_command_json_rows

_INTERFACE = re.compile(r"[a-zA-Z0-9_.-]{1,15}")
_LINK_LABELS = {"wifi": "Wi-Fi", "ethernet": "Ethernet"}
_ISOLATION_BASIS = "redis_isolation_policy"
_RECENT_PRESENCE_MAX_MINUTES = 5
_RECENT_PRESENCE_MAX_RECORDS = 2048
_PRESENCE_BATCH_SIZE = 128


async def _isolation_macs() -> set[str] | None:
    from ...network.zones.manager import zone_manager

    service = zone_manager.firewall_service
    if service is None:
        return None
    return {
        DatabaseKeys.normalize_mac_for_key(mac)
        for mac in await service.collect_isolation_macs()
    }


async def isolation_snapshot(language: str) -> ExecutionResult:
    macs = await optional_read(_isolation_macs())
    en = language == "en"
    if macs is None:
        message = (
            "The router's isolation policy is unavailable."
            if en
            else "Brak odczytu polityki izolacji routera."
        )
        details = {}
    else:
        message = (
            f"Device MAC addresses covered by the router's isolation policy — {len(macs)}."
            if en
            else f"Adresy MAC urządzeń objęte polityką izolacji routera — {len(macs)}."
        )
        details = {"basis": _ISOLATION_BASIS, "mac_count": len(macs)}
    return ExecutionResult(
        action="get_isolation_status",
        success=macs is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def describe_device_isolation(name: str, mac: str, language: str) -> dict:
    en = language == "en"
    identifier = validate_mac_address(mac)
    macs, observed = (
        await asyncio.gather(
            optional_read(_isolation_macs(), timeout=1.5),
            optional_read(observe_forward_isolation(identifier), timeout=1.5),
        )
        if identifier
        else (None, None)
    )
    details = {"firewall_isolation": observed} if observed is not None else {}
    kernel_message = forward_isolation_message(observed, en)
    if macs is None:
        message = (
            "The router's isolation policy is unavailable."
            if en
            else "Brak odczytu polityki izolacji routera."
        )
        return {
            "success": bool(details),
            "message": f"{name}. {message} {kernel_message}",
            "data": details,
        }

    isolated = identifier in macs
    message = {
        True: (
            "objęte polityką izolacji routera",
            "covered by the router's isolation policy",
        ),
        False: (
            "brak wpisu w polityce izolacji routera",
            "no entry in the router's isolation policy",
        ),
    }[isolated][en]
    return {
        "success": True,
        "message": f"{name} — {message}. {kernel_message}",
        "data": {**details, "basis": _ISOLATION_BASIS, "isolated_by_policy": isolated},
    }


async def pending_device_snapshot(language: str) -> ExecutionResult:
    from ...devices.manager import device_manager

    count = await optional_read(
        device_manager.count_pending_certificate_authorizations()
    )
    en = language == "en"
    if count is None:
        message = (
            "The certificate approval queue is unavailable."
            if en
            else "Nie udało się odczytać kolejki zatwierdzania certyfikatów."
        )
        data = {}
    else:
        message = (
            f"Pending device certificate requests — {count}."
            if en
            else f"Oczekujące wnioski o zatwierdzenie certyfikatu urządzenia — {count}."
        )
        data = {"pending_certificate_requests": count}
    return ExecutionResult(
        action="get_pending_devices",
        success=count is not None,
        message=message,
        speech_text=message,
        details=data,
    )


async def _read_discovery(mac: str) -> dict | None:
    record = await get_db().get(DatabaseKeys.device_info_key(mac))
    return record if isinstance(record, dict) else None


def _observation_timestamp(value: object) -> datetime | None:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            stamp = (
                parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
            )
            if stamp <= datetime.now(UTC):
                return stamp
        except (ValueError, OverflowError):
            pass
    return None


@dataclass(frozen=True)
class RecentDeviceObservation:
    zone: str | None
    name: str


async def recent_device_observations() -> (
    tuple[datetime, int, list[RecentDeviceObservation]] | None
):
    database = get_db()
    members = await database.smembers_confirmed("index:device_info", primary_only=True)
    if not members or len(members) > _RECENT_PRESENCE_MAX_RECORDS:
        return None

    keys: set[str] = set()
    for member in members:
        key = member.decode() if isinstance(member, bytes) else member
        if not isinstance(key, str) or not key.startswith(
            DatabaseKeys.DEVICE_INFO_PREFIX
        ):
            return None
        mac = validate_mac_address(key.removeprefix(DatabaseKeys.DEVICE_INFO_PREFIX))
        if not mac or key != DatabaseKeys.device_info_key(mac):
            return None
        keys.add(key)

    window = min(
        get_config().network.DEVICE_ONLINE_FRESHNESS_MINUTES,
        _RECENT_PRESENCE_MAX_MINUTES,
    )
    checked_at = datetime.now(UTC)
    cutoff = checked_at - timedelta(minutes=window)
    observations: list[RecentDeviceObservation] = []
    ordered = sorted(keys)
    for start in range(0, len(ordered), _PRESENCE_BATCH_SIZE):
        batch = ordered[start : start + _PRESENCE_BATCH_SIZE]
        for key, record in zip(batch, await database.mget_primary(batch), strict=True):
            if record is None and await database.absence_confirmed_primary(key):
                continue
            if not isinstance(record, dict):
                return None
            if record.get("is_online") is not True:
                continue
            stamp = _observation_timestamp(record.get("last_seen"))
            if stamp is not None and cutoff <= stamp <= checked_at:
                zone = record.get("zone")
                observations.append(
                    RecentDeviceObservation(
                        zone if isinstance(zone, str) and zone else None,
                        build_identity(None, record, None).name[:64],
                    )
                )
    return (checked_at, window, observations) if observations else None


async def recent_device_observations_by_zone() -> (
    tuple[datetime, int, Counter[str | None]] | None
):
    recent = await recent_device_observations()
    if recent is None:
        return None
    checked_at, window, observations = recent
    return checked_at, window, Counter(item.zone for item in observations)


async def device_address_observation(mac: str) -> tuple[str, datetime] | None:
    async def read() -> tuple[str, datetime] | None:
        key = DatabaseKeys.device_info_key(mac)
        (record,) = await get_db().mget_primary([key])
        if not isinstance(record, dict):
            return None
        if (
            "mac_address" in record
            and DatabaseKeys.device_info_key(record["mac_address"]) != key
        ):
            return None
        value = record.get("ip_address") or record.get("ip")
        stamp = _observation_timestamp(record.get("last_seen"))
        if not isinstance(value, str) or stamp is None:
            return None
        address = ip_address(value)
        if address.is_unspecified or address.is_multicast:
            return None
        return str(address), stamp

    return await optional_read(read(), timeout=0.6)


async def describe_device_summary_address(
    name: str, data: dict, request_ip: str | None, language: str
) -> tuple[str, dict]:
    row = dict(data)
    if request_ip:
        row.update(ip=request_ip, ip_basis="request_peer")
        return f"{name}: {request_ip}", row
    mac = row.get("mac")
    if not mac:
        return (f"{name}: {row['ip']}" if row.get("ip") else name), row
    if observation := await device_address_observation(mac):
        address, seen_at = observation
        stamp = seen_at.isoformat()
        row.update(ip=address, ip_basis="device_discovery", ip_observed_at=stamp)
        detail = (
            f"Ostatnio zaobserwowany adres IP — {address} ({stamp})"
            if language == "pl"
            else f"Last observed IP address — {address} ({stamp})"
        )
    elif last_ip := row.get("ip"):
        row["ip_basis"] = "cached_inventory"
        detail = (
            f"Ostatni znany adres IP z listy urządzeń — {last_ip}"
            if language == "pl"
            else f"Last known IP address from the device list — {last_ip}"
        )
    else:
        detail = (
            "Brak wiarygodnego zapisu adresu IP"
            if language == "pl"
            else "No reliable IP address record is available"
        )
    return f"{name}. {detail}", row


async def describe_presence(name: str, mac: str, language: str) -> dict:
    observation = await optional_read(_read_discovery(mac)) if mac else None
    en = language == "en"
    stamp = (
        _observation_timestamp(observation.get("last_seen")) if observation else None
    )
    now = datetime.now(UTC)
    if observation is None or stamp is None:
        message = (
            f"{name}. No reliable network observation is available."
            if en
            else f"{name}. Brak wiarygodnej obserwacji w sieci."
        )
        return {"success": False, "message": message, "data": {"name": name}}
    cutoff = now - timedelta(
        minutes=get_config().network.DEVICE_ONLINE_FRESHNESS_MINUTES
    )
    observed = observation.get("is_online") is True and stamp >= cutoff
    stamp_text = stamp.isoformat()
    if observed:
        message = (
            f"{name}. Recently observed on the network ({stamp_text})."
            if en
            else f"{name}. Ostatnio widziano w sieci ({stamp_text})."
        )
    else:
        message = (
            f"{name}. No current presence confirmed. Last observation: {stamp_text}."
            if en
            else f"{name}. Brak potwierdzonej obecności teraz. Ostatnia obserwacja: {stamp_text}."
        )
    return {
        "success": True,
        "message": message,
        "data": {"name": name, "last_seen": stamp_text, "recently_observed": observed},
    }


async def describe_device_link(name: str, mac: str, language: str) -> dict:
    from ...devices.manager import normalize_connection_type

    observation = await optional_read(_read_discovery(mac)) if mac else None
    details = {"name": name}
    en = language == "en"
    if not observation:
        message = (
            "No stored link information."
            if en
            else "Brak zapisanych danych o połączeniu."
        )
        return {"success": False, "message": f"{name}. {message}", "data": details}

    iface = observation.get("connection_interface")
    if not isinstance(iface, str) or not _INTERFACE.fullmatch(iface):
        iface = None
    kind = normalize_connection_type(observation.get("connection_type"), iface)
    if kind in _LINK_LABELS:
        details["connection_type"] = kind
        message = (
            f"Recorded connection type: {_LINK_LABELS[kind]}."
            if en
            else f"Zapisany typ połączenia: {_LINK_LABELS[kind]}."
        )
    else:
        message = (
            "Recorded connection type is unknown."
            if en
            else "Zapisany typ połączenia jest nieznany."
        )
    if iface:
        details["interface"] = iface
        message += (
            f" Recorded interface: {iface}." if en else f" Zapisany interfejs: {iface}."
        )
    if stamp := _observation_timestamp(observation.get("last_seen")):
        details["device_last_seen"] = stamp.isoformat()
        message += (
            f" Last device observation: {details['device_last_seen']}."
            if en
            else f" Ostatnia obserwacja urządzenia: {details['device_last_seen']}."
        )
    return {
        "success": kind in _LINK_LABELS or bool(iface),
        "message": f"{name}. {message}",
        "data": details,
    }


async def _current_client_neighbor(
    address: IPv4Address | IPv6Address,
) -> tuple[str, str] | None:
    command = ["ip", "-j", f"-{address.version}"]
    routes = await read_command_json_rows([*command, "route", "get", str(address)])
    if len(routes) != 1:
        return None
    route = routes[0]
    interface = route.get("dev")
    if (
        not isinstance(interface, str)
        or interface == "lo"
        or not _INTERFACE.fullmatch(interface)
        or any(key in route for key in ("gateway", "via", "multipath", "nexthops"))
        or route.get("type", "unicast") != "unicast"
    ):
        return None
    neighbors = await read_command_json_rows(
        [*command, "neigh", "show", "to", str(address), "dev", interface]
    )
    matching = [row for row in neighbors if row.get("dst") == str(address)]
    if len(matching) != 1:
        return None
    row = matching[0]
    raw_mac = row.get("lladdr")
    mac = validate_mac_address(raw_mac) if isinstance(raw_mac, str) else None
    state = row.get("state")
    if (
        mac is None
        or not isinstance(state, list)
        or not ("REACHABLE" in state or "PERMANENT" in state)
    ):
        return None
    return interface, mac


async def _requester_wifi_observation(address: IPv4Address | IPv6Address) -> dict:
    from ...network.wireless.station_status import observe_ap_station

    observation = await _current_client_neighbor(address)
    if observation is None:
        return {}
    result = await observe_ap_station(observation[1])
    if result is None or await _current_client_neighbor(address) != observation:
        return {}
    stations, queried, failed = result
    associated = [row for row in stations if row.associated is True]
    if associated:
        state = "associated"
    elif queried and not failed and all(row.associated is False for row in stations):
        state = "not_observed"
    else:
        return {}
    return {
        "state": state,
        "basis": "kernel_neighbor_and_ap_station_tables",
        "access_points_read": queried - failed,
        "access_points_unavailable": failed,
        "access_points_with_association": [
            {"interface": row.interface, "signal_dbm": row.signal_dbm}
            for row in associated
        ],
    }


async def requester_wifi_snapshot(request, language: str) -> ExecutionResult:
    from ...network.utilities import get_client_ip

    en = language == "en"
    details = {}
    try:
        address = ip_address(get_client_ip(request)) if request is not None else None
    except ValueError:
        address = None
    if isinstance(address, IPv6Address):
        address = address.ipv4_mapped or address
    if address is not None and not (
        address.is_unspecified or address.is_loopback or address.is_multicast
    ):
        details = (
            await optional_read(_requester_wifi_observation(address), timeout=3.5) or {}
        )
    messages = {
        "associated": (
            "Router potwierdził połączenie tego urządzenia ze swoim punktem Wi-Fi.",
            "The router confirms that this device is associated with its Wi-Fi access point.",
        ),
        "not_observed": (
            "W odczytanych tabelach Wi-Fi routera brak aktywnego połączenia tego urządzenia.",
            "The Wi-Fi station tables read from this router show no active association for this device.",
        ),
    }
    message = messages.get(
        details.get("state", ""),
        (
            "Nie udało się potwierdzić, czy to urządzenie jest połączone z Wi-Fi routera.",
            "The router could not confirm whether this device is connected to its Wi-Fi.",
        ),
    )[en]
    return ExecutionResult(
        action="get_requester_wifi_link",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def describe_device_wifi(name: str, mac: str, language: str) -> dict:
    from ...network.wireless.station_status import observe_ap_station

    en = language == "en"
    result = await optional_read(observe_ap_station(mac), timeout=3.5) if mac else None
    if result is None or result[1] == result[2]:
        message = (
            "The router's Wi-Fi station data is unavailable."
            if en
            else "Brak odczytu tabeli stacji Wi-Fi routera."
        )
        return {"success": False, "message": f"{name}. {message}"}

    observations, queried, failed = result
    messages = [f"{name}."]
    if not observations:
        messages.append(
            "No entry in the access point tables that were read."
            if en
            else "Brak wpisu w odczytanych tabelach punktów dostępowych."
        )
    rows = []
    for radio in observations:
        link = {
            True: ("zgłoszone połączenie", "association reported"),
            False: ("brak asocjacji", "no association"),
            None: (
                "wpis stacji bez stanu asocjacji",
                "station entry without association state",
            ),
        }[radio.associated][en]
        parts = [f"{radio.interface} — {link}"]
        row = dict(radio._asdict())
        for field, labels, unit in (
            ("signal_dbm", ("sygnał", "signal"), "dBm"),
            ("tx_rate_mbps", ("wysyłanie AP", "AP transmit"), "Mb/s"),
            ("rx_rate_mbps", ("odbiór AP", "AP receive"), "Mb/s"),
            ("connected_seconds", ("czas połączenia", "connected time"), "s"),
        ):
            if (value := row[field]) is not None:
                parts.append(f"{labels[en]} {value:g} {unit}")
        messages.append(", ".join(parts) + ".")
        rows.append(row)
    if failed:
        messages.append(
            f"Missing access point readings {failed}/{queried}."
            if en
            else f"Brak odczytów punktów dostępowych {failed}/{queried}."
        )
    return {
        "success": True,
        "message": " ".join(messages),
        "data": {
            "basis": "kernel_station_table",
            "stations": rows,
            "access_points_read": queried - failed,
            "access_points_unavailable": failed,
        },
    }


async def describe_device_wifi_security(name: str, mac: str, language: str) -> dict:
    from ...network.wireless.security_status import read_device_security

    en = language == "en"
    result = (
        await optional_read(read_device_security(mac), timeout=3.5) if mac else None
    )
    if result is None or not result[1]:
        message = (
            "The router could not read Wi-Fi station security."
            if en
            else "Brak odczytu zabezpieczeń stacji Wi-Fi routera."
        )
        return {"success": False, "message": f"{name}. {message}"}

    stations, read, failed = result
    messages = [f"{name}."]
    if not stations:
        messages.append(
            "No entry in the access point tables that were read."
            if en
            else "Brak wpisu w odczytanych tabelach punktów dostępowych."
        )
    for station in stations:
        if not station.authorized:
            label = (
                "no confirmed authorization" if en else "brak potwierdzonej autoryzacji"
            )
            messages.append(f"{station.interface} — {label}.")
            continue
        authentication = {
            "wpa2_psk": "WPA2-Personal (PSK)",
            "wpa3_sae": "WPA3-Personal (SAE)",
            "wpa_psk": "WPA-Personal (PSK)",
            "wpa_8021x": "WPA 802.1X/EAP",
            "rsn_8021x": "802.1X/EAP",
            "rsn_8021x_suite_b": "802.1X Suite B",
            "rsn_8021x_suite_b_192": "802.1X Suite B 192",
            "fils": "FILS",
            "owe": "OWE (Enhanced Open)",
            "dpp": "DPP",
        }.get(station.authentication or "", "")
        if not authentication:
            authentication = (
                "authentication method unknown"
                if en
                else "metoda uwierzytelniania nieustalona"
            )
        pmf = {
            True: ("PMF aktywne", "PMF active"),
            False: ("PMF nieaktywne", "PMF inactive"),
            None: ("stan PMF nieustalony", "PMF state unknown"),
        }[station.pmf][en]
        parts = [f"{station.interface} — {authentication}", pmf]
        cipher_label = "pairwise cipher" if en else "szyfr parowy"
        if station.pairwise_cipher:
            parts.append(f"{cipher_label} {station.pairwise_cipher}")
        else:
            parts.append(
                "pairwise cipher unknown" if en else "szyfr parowy nieustalony"
            )
        messages.append(", ".join(parts) + ".")
    if failed:
        messages.append(
            f"Missing access point readings {failed}/{read + failed}."
            if en
            else f"Brak odczytów punktów dostępowych {failed}/{read + failed}."
        )
    return {
        "success": True,
        "message": " ".join(messages),
        "data": {
            "basis": "hostapd_station",
            "stations": [station._asdict() for station in stations],
            "access_points_read": read,
            "access_points_unavailable": failed,
        },
    }
