import asyncio
import re
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import NamedTuple

from ...core.database_keys import DatabaseKeys
from ...network.isolation_observation import observe_forward_isolation
from .status_sources import optional_read

_ZONE_STAGES = {
    "idle": ("brak zapisanej zmiany", "no recorded change"),
    "queued": ("w kolejce", "queued"),
    "applying_firewall": ("stosowanie reguł zapory", "applying firewall rules"),
    "regenerating_dhcp": ("aktualizacja DHCP", "updating DHCP"),
    "reconnecting_device": ("ponowne podłączanie urządzenia", "reconnecting device"),
    "configuration_complete": ("konfiguracja zakończona", "configuration complete"),
    "pending": ("w toku", "pending"),
    "done": ("zakończona", "completed"),
    "failed": ("nie powiodła się", "failed"),
}
_ZONE_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_FORWARD_ISOLATION_LABEL = {
    "loaded": ("reguła izolacji załadowana", "isolation rule loaded"),
    "not_listed": (
        "brak urządzenia w regułach izolacji",
        "device absent from isolation rules",
    ),
    "incomplete": (
        "niekompletna ścieżka reguł izolacji",
        "isolation rule path incomplete",
    ),
    "unavailable": ("odczyt reguł niedostępny", "rule inspection unavailable"),
}


class DnsLeaseEvidence(NamedTuple):
    ip: str
    observed_at: float
    revision: str


async def _block_details(mac: str) -> dict | None:
    from ...core.database import get_db

    identifier = DatabaseKeys.normalize_mac_for_key(mac)
    prefix = DatabaseKeys.DEVICE_BLOCK_PREFIX
    keys = list(
        dict.fromkeys([f"{prefix}{identifier}", f"{prefix}{identifier.upper()}"])
    )
    values = await get_db().mget_primary(keys)
    if len(values) != len(keys):
        return None
    rows = [value for value in values if value is not None]
    details = {"basis": "redis_device_block_record", "block_record_status": "absent"}
    if not rows:
        return details

    row = rows[0]
    if not isinstance(row, dict) or any(candidate != row for candidate in rows[1:]):
        return None
    if DatabaseKeys.normalize_mac_for_key(row.get("mac_address", "")) != identifier:
        return None
    if row.get("duration") == "permanent":
        if "expires_at" in row and row["expires_at"] is None:
            return {**details, "block_record_status": "recorded", "expires_at": None}
        return None
    expiry = row.get("expires_at")
    if not isinstance(expiry, str):
        return None
    deadline = datetime.fromisoformat(expiry)
    if deadline.tzinfo is None:
        return None
    status = "recorded" if deadline > datetime.now(UTC) else "expired"
    return {
        **details,
        "block_record_status": status,
        "expires_at": deadline.astimezone(UTC).isoformat(),
    }


def forward_isolation_message(observation: dict[str, str] | None, en: bool) -> str:
    if observation is None:
        return (
            "Current forwarding isolation is unverified."
            if en
            else "Brak weryfikacji reguł izolacji przekazywanego ruchu."
        )
    ipv4 = observation["ipv4"]
    ipv6 = observation["ipv6"]
    label = "Forwarding isolation" if en else "Izolacja przekazywanego ruchu"
    if ipv4 == ipv6:
        return f"{label} IPv4/IPv6 — {_FORWARD_ISOLATION_LABEL[ipv4][en]}."
    return (
        f"{label} — IPv4: {_FORWARD_ISOLATION_LABEL[ipv4][en]}. "
        f"IPv6: {_FORWARD_ISOLATION_LABEL[ipv6][en]}."
    )


async def describe_device_block(name: str, mac: str, language: str) -> dict:
    details, observed = (
        await asyncio.gather(
            optional_read(_block_details(mac), timeout=1.5),
            optional_read(observe_forward_isolation(mac), timeout=1.5),
        )
        if mac
        else (None, None)
    )
    en = language == "en"
    if details is None:
        message = (
            "The manual block record is unavailable."
            if en
            else "Brak odczytu wpisu ręcznej blokady."
        )
        if observed is None:
            return _device_reply(name, message, None)
        return _device_reply(
            name,
            f"{message} {forward_isolation_message(observed, en)}",
            {"firewall_isolation": observed},
        )

    status = details["block_record_status"]
    expiry = details.get("expires_at")
    if status == "absent":
        message = "No manual block record." if en else "Brak wpisu ręcznej blokady."
    elif status == "expired":
        message = (
            f"The manual block record expired at {expiry}."
            if en
            else f"Wpis ręcznej blokady wygasł {expiry}."
        )
    elif expiry:
        message = (
            f"A manual block is recorded until {expiry}."
            if en
            else f"Ręczna blokada jest zapisana do {expiry}."
        )
    else:
        message = (
            "A manual block is recorded without an expiry date."
            if en
            else "Ręczna blokada jest zapisana bez terminu wygaśnięcia."
        )
    if observed is not None:
        details["firewall_isolation"] = observed
    return _device_reply(
        name, f"{message} {forward_isolation_message(observed, en)}", details
    )


async def _ips_isolation_details(mac: str) -> dict:
    from ...core.database import get_db
    from ...detection.enforcement_gate import IPS_ENFORCER_ACTOR, IPS_ISOLATION_PREFIX

    identifier = DatabaseKeys.normalize_mac_for_key(mac)
    compact = identifier.replace(":", "")
    keys = [f"{IPS_ISOLATION_PREFIX}{identifier}"] + [
        f"zone_assignment:{spelling}_isolation"
        for spelling in dict.fromkeys((compact, compact.upper()))
    ]
    rows = await get_db().mget_primary(keys)
    if len(rows) != len(keys):
        raise ValueError("Incomplete isolation records")
    record, *assignments = rows
    owners: set[str | None] = set()
    for row in assignments:
        if row is None:
            continue
        if (
            not isinstance(row, dict)
            or row.get("zone_id") != "isolation"
            or DatabaseKeys.normalize_mac_for_key(row.get("device_mac", ""))
            != identifier
            or type(row.get("is_active", True)) is not bool
        ):
            raise ValueError("Invalid isolation assignment")
        if row.get("is_active", True):
            actor = row.get("assigned_by")
            if actor is not None and not isinstance(actor, str):
                raise ValueError("Invalid isolation assignment owner")
            owners.add(actor or None)
    if len(owners) > 1:
        raise ValueError("Conflicting isolation assignment owners")
    owner = next(iter(owners), None)
    assignment = "unknown" if owners else "absent"
    if owner:
        assignment = "ips" if owner == IPS_ENFORCER_ACTOR else "other"
    details = {
        "ips_isolation_record": "absent",
        "isolation_assignment": assignment,
        "expires_at": None,
    }
    if record is None:
        return details
    if (
        not isinstance(record, dict)
        or DatabaseKeys.normalize_mac_for_key(record.get("mac", "")) != identifier
        or not isinstance(record.get("expires_at"), str)
    ):
        raise ValueError("Invalid IPS isolation record")
    deadline = datetime.fromisoformat(record["expires_at"])
    if deadline.tzinfo is None:
        raise ValueError("IPS isolation expiry requires a timezone")
    return {
        **details,
        "ips_isolation_record": "active" if deadline > datetime.now(UTC) else "expired",
        "expires_at": deadline.astimezone(UTC).isoformat(),
    }


async def describe_ips_isolation(name: str, mac: str, language: str) -> dict:
    en = language == "en"
    details, observed = (
        await asyncio.gather(
            optional_read(_ips_isolation_details(mac), timeout=1.5),
            optional_read(observe_forward_isolation(mac), timeout=1.5),
        )
        if mac
        else (None, None)
    )
    scope = forward_isolation_message(observed, en)
    if details is None:
        message = (
            "IPS isolation records are unavailable."
            if en
            else "Zapisy izolacji IPS są niedostępne."
        )
        kernel = {"firewall_isolation": observed} if observed is not None else None
        return _device_reply(name, f"{message} {scope}", kernel)

    expiry = details["expires_at"]
    record = {
        "active": (
            f"Zapisany termin izolacji IPS — {expiry}.",
            f"Recorded IPS isolation deadline — {expiry}.",
        ),
        "expired": (
            f"Termin zapisany przez IPS minął {expiry}.",
            f"The recorded IPS deadline passed at {expiry}.",
        ),
        "absent": (
            "Brak wpisu z terminem izolacji IPS.",
            "No IPS isolation deadline is recorded.",
        ),
    }[details["ips_isolation_record"]][en]
    assignment = {
        "ips": (
            "Bieżące przypisanie do strefy izolacji pochodzi od IPS.",
            "The current isolation zone assignment belongs to IPS.",
        ),
        "other": (
            "Bieżące przypisanie do strefy izolacji ma innego właściciela.",
            "The current isolation zone assignment has a different owner.",
        ),
        "unknown": (
            "Wpis przypisania do izolacji ma nieustalonego właściciela.",
            "The isolation zone assignment has an unknown owner.",
        ),
        "absent": (
            "Brak bieżącego wpisu przypisania do strefy izolacji.",
            "No current isolation zone assignment record was found.",
        ),
    }[details["isolation_assignment"]][en]
    if observed is not None:
        details["firewall_isolation"] = observed
    return _device_reply(name, f"{record} {assignment} {scope}", details)


async def dns_lease_evidence(mac: str) -> DnsLeaseEvidence | None:
    from ...core.database import get_db
    from ...devices.identity import DHCP_LEASE_BY_IP_PREFIX
    from ...network.dhcp_verification import read_current_lease
    from ...network.infrastructure.lease_lookup import (
        LEASE_EVENT_STAMP,
        lease_indexes_match,
    )
    from ...network.zones.services.dhcp_service import DHCPService

    if not mac:
        return None
    key = DatabaseKeys.normalize_mac_for_key(mac)
    lease = await read_current_lease(DHCPService().DHCP_LEASE_FILE, key)
    if lease is None:
        return None
    forward, reverse = await get_db().mget_primary(
        [
            DatabaseKeys.dhcp_lease_key(key),
            f"{DHCP_LEASE_BY_IP_PREFIX}{lease.ip}",
        ]
    )
    if not lease_indexes_match(forward, reverse, key, lease.ip):
        return None
    stamp = forward.get("event_stamp")
    if (
        not isinstance(stamp, str)
        or not LEASE_EVENT_STAMP.fullmatch(stamp)
        or stamp != reverse.get("event_stamp")
    ):
        return None
    observed_at = forward.get("last_seen")
    if not isinstance(observed_at, str):
        return None
    observed = datetime.fromisoformat(observed_at)
    if observed.utcoffset() is None or observed > datetime.now(UTC):
        return None
    return DnsLeaseEvidence(lease.ip, observed.timestamp(), stamp)


async def _lease_details(mac: str) -> dict:
    from ...network.dhcp_verification import read_current_lease
    from ...network.zones.services.dhcp_service import DHCPService

    key = DatabaseKeys.normalize_mac_for_key(mac)
    lease = await read_current_lease(DHCPService().DHCP_LEASE_FILE, key)
    if lease is None:
        return {"lease_status": "absent"}
    details: dict = {"lease_status": "present", "lease_ip": lease.ip}
    if lease.expiry == 0:
        details["unlimited"] = True
    elif lease.expiry is not None:
        details["expires_at"] = datetime.fromtimestamp(lease.expiry, UTC).isoformat()
    return details


def _lease_message(details: dict | None, language: str) -> str:
    en = language == "en"
    if details is None:
        message = (
            "DHCP lease state is unavailable."
            if en
            else "Brak odczytu stanu dzierżawy DHCP."
        )
    elif details["lease_status"] == "absent":
        message = (
            "The router's lease file has no current IPv4 lease for this device."
            if en
            else "W pliku dzierżaw routera nie ma aktualnej dzierżawy IPv4 tego urządzenia."
        )
    else:
        ip = details["lease_ip"]
        message = f"DHCP IPv4 lease: {ip}." if en else f"Dzierżawa DHCP IPv4: {ip}."
        if stamp := details.get("expires_at"):
            message += f" Expires at {stamp}." if en else f" Wygasa {stamp}."
        elif details.get("unlimited"):
            message += (
                " The lease has no expiry."
                if en
                else " Dzierżawa bez terminu wygaśnięcia."
            )
        else:
            message += (
                " Expiry is unavailable."
                if en
                else " Brak wiarygodnego terminu wygaśnięcia."
            )
    return message


async def describe_lease(name: str, mac: str, language: str) -> dict:
    details = await optional_read(_lease_details(mac)) if mac else None
    return _device_reply(name, _lease_message(details, language), details)


_DHCP_GATEWAY_LOG_BYTES = 512 * 1024
_DHCP_GATEWAY_MAX_AGE = timedelta(minutes=5)
_DHCP_LOG_PREFIX = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+"
    r"(?:[^\s:]+\s+)?dnsmasq-dhcp\[(?P<pid>\d{1,10})\]:\s+"
    r"(?:(?P<xid>\d{1,10}) )?(?P<message>.*)$"
)
_DHCP_LOG_PACKET = re.compile(r"^(?P<kind>DHCP[A-Z]+)\([^)]*\)\s+(?P<body>.*)")
_DHCP_LOG_OPTION = re.compile(r"sent size:\s*(\d{1,3}) option:\s*(\d{1,3})\s+(.*)")
_DHCP_LOG_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


class DhcpGatewayObservation(NamedTuple):
    observed_at: datetime
    addresses: tuple[str, ...]
    classless_routes: bool


def _dhcp_log_time(stamp: str, now: datetime) -> datetime | None:
    month, day, clock = stamp.split()
    local_now = now.astimezone().replace(tzinfo=None)
    try:
        timestamp = datetime.fromisoformat(
            f"{local_now.year:04d}-{_DHCP_LOG_MONTHS.index(month) + 1:02d}-{int(day):02d}T{clock}"
        )
        if timestamp - local_now > timedelta(days=1):
            timestamp = timestamp.replace(year=timestamp.year - 1)
    except ValueError:
        return None
    first = timestamp.astimezone(UTC)
    if first != timestamp.replace(fold=1).astimezone(UTC):
        return None
    if timedelta(0) <= now - first <= _DHCP_GATEWAY_MAX_AGE:
        return first
    return None


def _logged_router_addresses(value: str, size: int) -> tuple[str, ...]:
    label, _, payload = value.partition(" ")
    if label != "router" or size == 0:
        return ()
    try:
        addresses = tuple(str(IPv4Address(item.strip())) for item in payload.split(","))
    except ValueError:
        return ()
    return (
        addresses if len(addresses) * 4 == size and "0.0.0.0" not in addresses else ()
    )


def _logged_dhcp_gateway(
    lines: list[str], mac: str, ip: str, now: datetime
) -> DhcpGatewayObservation | None:
    observed_at = None
    latest = None
    latest_stamp = None
    addresses: tuple[str, ...] = ()
    saw_lease_time = classless_routes = False
    informing: set[tuple[str, str]] = set()
    for line in lines:
        match = _DHCP_LOG_PREFIX.fullmatch(line)
        if match is None:
            continue
        key = (match["pid"], match["xid"])
        message = match["message"]
        if packet := _DHCP_LOG_PACKET.match(message):
            kind = packet["kind"]
            if kind == "DHCPINFORM":
                informing.add(key)
            elif kind in {"DHCPREQUEST", "DHCPDISCOVER"}:
                informing.discard(key)
            if latest is not None and latest[0] == key[0]:
                latest = None
            parts = packet["body"].split(maxsplit=2)
            if kind not in {"DHCPACK", "DHCPRELEASE", "DHCPDECLINE"} or len(parts) < 2:
                continue
            address, owner = parts[0], parts[1].lower()
            if owner != mac and address != ip:
                continue
            observed_at, addresses = None, ()
            saw_lease_time = classless_routes = False
            if (
                kind == "DHCPACK"
                and owner == mac
                and address == ip
                and key[1]
                and key not in informing
            ):
                observed_at = _dhcp_log_time(match["stamp"], now)
                latest = key if observed_at else None
                latest_stamp = match["stamp"]
            informing.discard(key)
        elif (
            latest is not None
            and key == latest
            and match["stamp"] == latest_stamp
            and (option := _DHCP_LOG_OPTION.fullmatch(message))
        ):
            size, code, value = option.groups()
            if code == "3":
                addresses = _logged_router_addresses(value, int(size))
            elif code == "51":
                saw_lease_time = size == "4"
            elif code == "121":
                classless_routes = True
    if observed_at and addresses and saw_lease_time:
        return DhcpGatewayObservation(observed_at, addresses, classless_routes)
    return None


def _read_logged_dhcp_gateway(
    path: Path, mac: str, ip: str
) -> DhcpGatewayObservation | None:
    with path.open("rb") as stream:
        size = stream.seek(0, 2)
        offset = max(0, size - _DHCP_GATEWAY_LOG_BYTES)
        stream.seek(offset)
        raw = stream.read(_DHCP_GATEWAY_LOG_BYTES)
    if offset:
        raw = raw.partition(b"\n")[2]
    if not raw.endswith(b"\n"):
        raw = raw.rpartition(b"\n")[0]
    lines = raw.decode("utf-8", errors="replace").split("\n")
    return _logged_dhcp_gateway(lines, mac, ip, datetime.now(UTC))


async def describe_device_dhcp_gateway(
    name: str, mac: str, language: str, *, requester_ip: str | None = None
) -> dict:
    from ...core.config import get_config

    en = language == "en"
    lease = await optional_read(_lease_details(mac)) if mac else None
    observation = None
    if (
        lease
        and lease.get("lease_status") == "present"
        and (requester_ip is None or lease["lease_ip"] == requester_ip)
    ):
        path = Path(get_config().dns.DHCP_LOG_PATH)
        observation = await optional_read(
            asyncio.to_thread(
                _read_logged_dhcp_gateway, path, mac.lower(), lease["lease_ip"]
            ),
        )
        if observation and await optional_read(_lease_details(mac)) != lease:
            observation = None
            lease = None
    if requester_ip is not None and (lease or {}).get("lease_ip") != requester_ip:
        return {
            "success": False,
            "needs_clarification": True,
            "message": (
                "The current connection did not match a live IPv4 lease. Specify the device name."
                if en
                else "Nie udało się powiązać bieżącego połączenia z aktualną dzierżawą IPv4. Podaj nazwę urządzenia."
            ),
            "data": {"gateway_status": "unverified"},
        }
    if observation is None or lease is None:
        message = (
            "The router has no recent DHCPv4 gateway option for this lease in the available log."
            if en
            else "W dostępnym dzienniku routera brakuje świeżego wpisu o bramie DHCPv4 dla tej dzierżawy."
        )
        reply = _device_reply(
            name,
            f"{_lease_message(lease, language)} {message}",
            {
                **(lease or {"lease_status": "unavailable"}),
                "gateway_status": "unverified",
            },
        )
        return {**reply, "success": False}
    addresses = ", ".join(observation.addresses)
    message = (
        f"The server log shows DHCPv4 router option 3 with {addresses}. To verify the active route, check the device's network settings."
        if en
        else f"Dziennik serwera pokazuje opcję bramy DHCPv4 3 z adresami {addresses}. Aktywną trasę sprawdzisz w ustawieniach sieci urządzenia."
    )
    if observation.classless_routes:
        message += (
            " The reply also included classless routes (option 121)."
            if en
            else " Odpowiedź zawierała też trasy bezklasowe (opcja 121)."
        )
    return _device_reply(
        name,
        message,
        {
            "lease_ip": lease["lease_ip"],
            "gateway_status": "logged",
            "source": "dnsmasq_dhcp_log",
            "observed_at": observation.observed_at.isoformat(),
            "gateway_options": list(observation.addresses),
            "classless_routes_logged": observation.classless_routes,
        },
    )


async def _static_ip_evidence(mac: str) -> tuple[str | None, str] | None:
    from ...network.dhcp_verification import host_entry_status
    from ...network.zones.mac_assignment import find_active_device_by_mac
    from ...network.zones.services.dhcp_service import DHCPService

    zone, assignment = await find_active_device_by_mac(mac)
    if assignment is None:
        return None
    if not assignment.static_ip:
        return None, "not_checked"
    saved_ip = str(IPv4Address(assignment.static_ip))
    if not zone or not _ZONE_ID.fullmatch(zone):
        return saved_ip, "not_checked"
    host_status = await optional_read(
        asyncio.to_thread(
            host_entry_status,
            Path(DHCPService().DHCP_HOSTS_DIR) / f"{zone}.conf",
            mac,
            zone,
            expected_ipv4=saved_ip,
        ),
        timeout=0.5,
    )
    return saved_ip, host_status or "unknown"


async def describe_static_ip(name: str, mac: str, language: str) -> dict:
    from ...infrastructure.validation.validators.unified import validate_mac_address

    en = language == "en"
    key = validate_mac_address(mac)
    saved, lease = (
        await asyncio.gather(
            optional_read(_static_ip_evidence(key)), optional_read(_lease_details(key))
        )
        if key
        else (None, None)
    )
    saved_ip, host_status = saved or (None, "not_checked")
    saved_status = "recorded" if saved_ip else "absent" if saved else "unavailable"
    saved_labels = {
        "recorded": (
            f"Zapisana rezerwacja IPv4 — {saved_ip}.",
            f"Saved IPv4 reservation — {saved_ip}.",
        ),
        "absent": (
            "Brak ręcznej rezerwacji IPv4 w przypisaniu.",
            "No manual IPv4 reservation in the assignment.",
        ),
        "unavailable": (
            "Brak wiarygodnego odczytu rezerwacji urządzenia.",
            "The device's saved reservation is unavailable.",
        ),
    }
    host_labels = {
        "present": (
            "Adres widnieje w wygenerowanym pliku DHCP.",
            "The address appears in the generated DHCP file.",
        ),
        "missing": (
            "Brak tego wpisu w wygenerowanym pliku DHCP.",
            "The matching entry is missing from the generated DHCP file.",
        ),
        "unknown": (
            "Brak odczytu wygenerowanego pliku DHCP.",
            "The generated DHCP file could not be verified.",
        ),
        "not_checked": ("", ""),
    }
    messages = [saved_labels[saved_status][en], host_labels[host_status][en]]
    messages.append(_lease_message(lease, language))
    return _device_reply(
        name,
        " ".join(filter(None, messages)),
        (
            {
                "saved_reservation_status": saved_status,
                "saved_ipv4": saved_ip,
                "generated_host_entry": host_status,
                "lease_status": (lease or {}).get("lease_status", "unavailable"),
                "lease_ipv4": (lease or {}).get("lease_ip"),
            }
            if saved_status != "unavailable" or lease is not None
            else None
        ),
    )


_STATIC_IP_OPTION_REASONS = {
    "no_zone_assignment": (
        "Urządzenie nie ma przypisania do strefy.",
        "The device has no zone assignment.",
    ),
    "vlan_mode": (
        "Ręczna rezerwacja IPv4 jest dostępna w trybie sieci płaskiej.",
        "Manual IPv4 reservation is available in flat network mode.",
    ),
    "zone_admin": (
        "W strefie administratora adresy są rezerwowane przez certyfikat.",
        "In the admin zone, addresses are reserved through certificates.",
    ),
    "zone_isolation": (
        "Najpierw przypisz urządzenie do strefy poza izolacją.",
        "Assign the device to a zone outside isolation first.",
    ),
    "zone_without_range": (
        "Strefa nie ma zakresu IPv4.",
        "The zone has no IPv4 range.",
    ),
}


async def describe_static_ip_options(name: str, mac: str, language: str) -> dict:
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.zones.services.static_ip import describe

    en = language == "en"
    key = validate_mac_address(mac)
    state = await optional_read(describe(key)) if key else None
    if state is None:
        unavailable = (
            "Brak odczytu dostępnych stałych adresów IPv4.",
            "Fixed IPv4 options could not be read.",
        )
        return _device_reply(name, unavailable[en], None)
    if not state.supported:
        fallback = (
            "Ustawienie stałego adresu jest niedostępne dla tego urządzenia.",
            "Setting a fixed address is unavailable for this device.",
        )
        reason = _STATIC_IP_OPTION_REASONS.get(state.reason or "", fallback)
        return _device_reply(
            name, reason[en], {"supported": False, "reason": state.reason}
        )

    candidates = state.free_addresses[:5]
    examples = ", ".join(candidates)
    if examples:
        message = (
            f"Przykładowe adresy IPv4 dostępne do wyboru w panelu to {examples}."
            if not en
            else f"Example IPv4 addresses currently offered by the panel are {examples}."
        )
    else:
        message = (
            "Panel nie zgłasza stałych adresów IPv4 do wyboru."
            if not en
            else "The panel reports no fixed IPv4 address options."
        )
    if state.current_ip_pinnable:
        message += (
            f" Można też zachować obecny adres {state.current_ip}."
            if not en
            else f" You can keep the current address {state.current_ip}."
        )
    return _device_reply(
        name,
        message,
        {
            "supported": True,
            "range_start": state.range_start,
            "range_end": state.range_end,
            "candidate_ipv4": candidates,
            "current_ipv4": state.current_ip,
            "current_ip_pinnable": state.current_ip_pinnable,
        },
    )


async def describe_zone_change(name: str, mac: str, language: str) -> dict:
    status = await optional_read(_zone_status(mac)) if mac else None
    en = language == "en"
    stage = status.get("stage") if status else None
    if status is None or not isinstance(stage, str) or stage not in _ZONE_STAGES:
        message = (
            "Zone change status is unavailable."
            if en
            else "Brak odczytu stanu zmiany strefy."
        )
        return _device_reply(name, message, None)

    return _format_zone_change(name, status, stage, en)


async def _recorded_device_zone(mac: str) -> str | None:
    from ...core.database import get_db

    (record,) = await get_db().mget_primary([DatabaseKeys.device_info_key(mac)])
    zone = record.get("zone") if isinstance(record, dict) else None
    return zone if isinstance(zone, str) and _ZONE_ID.fullmatch(zone) else None


_DHCP_ZONE_LEASE = {
    "matches_zone": (
        "Aktualna dzierżawa IPv4 pasuje do zapisanej strefy.",
        "The current IPv4 lease matches the recorded zone.",
    ),
    "outside_zone": (
        "Aktualna dzierżawa IPv4 jest spoza zapisanej strefy.",
        "The current IPv4 lease belongs to a different zone.",
    ),
    "absent": (
        "W pliku DHCP brak aktualnej dzierżawy IPv4 urządzenia.",
        "The DHCP file has no current IPv4 lease for the device.",
    ),
    "unknown": (
        "Nie udało się potwierdzić zgodności dzierżawy IPv4 ze strefą.",
        "The router could not confirm whether the IPv4 lease matches the zone.",
    ),
}
_DHCP_ZONE_HOST = {
    "present": (
        "W pliku DHCP jest wpis urządzenia dla tej strefy.",
        "The DHCP file contains a host entry for the device in this zone.",
    ),
    "missing": (
        "W pliku DHCP brakuje wpisu urządzenia dla tej strefy.",
        "The DHCP file lacks a host entry for the device in this zone.",
    ),
}
_ROUTER_LOCAL_DNS = {
    "responds": (
        "DNS odpowiedział na lokalne zapytanie routera.",
        "DNS answered the router's loopback query.",
    ),
    "unavailable": (
        "Brak odpowiedzi DNS na lokalne zapytanie routera.",
        "The router's loopback DNS query got no usable reply.",
    ),
}
_DHCP_EVENT_ORDER = {
    True: (
        "Pasujące zdarzenie DHCP zapisano po zakończeniu konfiguracji strefy.",
        "The matching DHCP event was recorded after the zone configuration completed.",
    ),
    False: (
        "Pasujące zdarzenie DHCP zapisano przed zakończeniem konfiguracji strefy.",
        "The matching DHCP event was recorded before the zone configuration completed.",
    ),
    None: (
        "Kolejność zdarzenia DHCP i konfiguracji strefy jest niepotwierdzona.",
        "The order of the DHCP event and the zone configuration could not be confirmed.",
    ),
}


async def describe_device_dhcp_dns(name: str, mac: str, language: str) -> dict:
    from ...core.admin_state import is_admin_configured
    from ...network.dhcp_verification import check_device_dhcp_dns
    from ...network.ui.network_map import _normalize_mac

    en = language == "en"
    subject = _normalize_mac(mac)
    if subject is None:
        return _device_reply(name, _DHCP_ZONE_LEASE["unknown"][en], None)
    enforced, zone = await asyncio.gather(
        optional_read(is_admin_configured(), timeout=0.5),
        optional_read(_recorded_device_zone(subject), timeout=0.5),
    )
    if enforced is False or zone == "infrastructure":
        message = (
            "The household zone check applies to member devices after setup."
            if en
            else "Sprawdzenie strefy dotyczy urządzeń domowników po zakończeniu konfiguracji routera."
        )
        return _device_reply(name, message, {"status": "not_applicable"})
    sample = (
        await optional_read(
            check_device_dhcp_dns(subject, zone, enforced=True), timeout=3.2
        )
        if enforced and zone
        else None
    )
    if sample is None or zone != await optional_read(
        _recorded_device_zone(subject), timeout=0.5
    ):
        return _device_reply(name, _DHCP_ZONE_LEASE["unknown"][en], None)

    lines = [f"{zone} — {_DHCP_ZONE_LEASE[sample.lease][en]}"]
    event_order = None
    if sample.lease == "matches_zone":
        event_order = sample.lease_after_configuration
        lines.append(_DHCP_EVENT_ORDER[event_order][en])
    if sample.host_entry in _DHCP_ZONE_HOST:
        lines.append(_DHCP_ZONE_HOST[sample.host_entry][en])
    if sample.local_dns in _ROUTER_LOCAL_DNS:
        lines.append(_ROUTER_LOCAL_DNS[sample.local_dns][en])
    details = (
        {
            "recorded_zone": zone,
            **sample.model_dump(),
            "lease_after_configuration": event_order,
        }
        if (
            sample.lease != "unknown"
            or sample.host_entry in _DHCP_ZONE_HOST
            or sample.local_dns in _ROUTER_LOCAL_DNS
        )
        else None
    )
    return _device_reply(name, "\n".join(lines), details)


async def _zone_status(mac: str) -> dict:
    from ..routes.devices import read_zone_change_status

    key = DatabaseKeys.normalize_mac_for_key(mac)
    return await read_zone_change_status(key, key)


def _format_zone_change(name: str, status: dict, stage: str, en: bool) -> dict:
    stage_text = _ZONE_STAGES[stage][en]
    details: dict = {"stage": stage}
    message = f"Zone change: {stage_text}." if en else f"Zmiana strefy: {stage_text}."
    if isinstance(zone := status.get("zone_id"), str) and _ZONE_ID.fullmatch(zone):
        details["target_zone"] = zone
        message += f" Target zone: {zone}." if en else f" Strefa docelowa: {zone}."
    if stamp := _status_timestamp(status.get("updated_at")):
        details["updated_at"] = stamp
    if stage in {"configuration_complete", "done"}:
        message += (
            "This is the router's configuration outcome."
            if en
            else "To wynik konfiguracji po stronie routera."
        )
    return _device_reply(name, message, details)


def _status_timestamp(value: object) -> str | None:
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is not None and stamp <= datetime.now(UTC):
                return stamp.astimezone(UTC).isoformat()
        except (ValueError, OverflowError):
            pass
    return None


def _device_reply(name: str, message: str, details: dict | None) -> dict:
    return {
        "success": details is not None,
        "message": f"{name}. {message}",
        "data": {"name": name, **(details or {})},
    }
