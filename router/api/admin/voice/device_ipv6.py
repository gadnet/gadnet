import asyncio
from collections import defaultdict
from datetime import UTC, datetime
from ipaddress import IPv6Address, IPv6Network
from typing import NamedTuple

from pydantic import ValidationError

from ...core.database import get_db
from ...infrastructure.validation.validators.unified import validate_mac_address
from ...network.connection_rule_scope import (
    IPv6Neighbor,
    canonical_mac,
    read_ipv6_neighbor_entries,
)
from ...network.ipv6_policy import zone_prefixes
from .status_sources import optional_read

_ULA = IPv6Network("fc00::/7")


class IPv6Identity(NamedTuple):
    zone: str
    bridge: str
    assignment_id: str
    assigned_at: datetime


async def _ipv6_zone_identity(
    mac: str,
) -> tuple[IPv6Identity, tuple[IPv6Network, ...]] | None:
    from ...network.zones.manager import zone_manager

    service = zone_manager.device_service
    if not mac or service is None:
        return None
    zone_id, assignment = await service.find_active_device_by_mac(mac)
    if zone_id is None or assignment is None:
        return None
    zone = zone_manager.zones.get(zone_id)
    if zone is None or not zone.bridge_name:
        return None
    now = datetime.now(UTC)
    if (
        assignment.assigned_at.tzinfo is None
        or assignment.assigned_at > now
        or (
            assignment.expires_at is not None
            and (assignment.expires_at.tzinfo is None or assignment.expires_at <= now)
        )
    ):
        return None
    keys = [f"zone_assignment:{assignment.assignment_id}"]
    if assignment.certificate_serial:
        keys.append(f"zone_assignment:cert:{assignment.certificate_serial}")
    if not assignment.is_active or canonical_mac(assignment.device_mac) != mac:
        return None
    for row in await get_db().mget_primary(keys):
        try:
            current = type(assignment).model_validate(row)
        except ValidationError:
            continue
        if current == assignment:
            return (
                IPv6Identity(
                    zone_id,
                    zone.bridge_name,
                    assignment.assignment_id,
                    assignment.assigned_at,
                ),
                tuple(IPv6Network(prefix) for prefix in zone_prefixes(zone)),
            )
    return None


async def read_ipv6_pair_identities(
    source: str, destination: str
) -> tuple[dict[bytes, IPv6Identity], dict[bytes, IPv6Identity]] | None:
    macs = tuple(
        canonical_mac(validate_mac_address(mac)) for mac in (source, destination)
    )
    if not all(macs) or macs[0] == macs[1]:
        return None
    entries, first, second = await asyncio.gather(
        read_ipv6_neighbor_entries(),
        _ipv6_zone_identity(macs[0]),
        _ipv6_zone_identity(macs[1]),
    )
    if entries is None or first is None or second is None:
        return None
    addresses: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for entry in entries:
        addresses[entry.address].add((entry.mac, entry.interface))
    accepted: dict[str, dict[bytes, IPv6Identity]] = {mac: {} for mac in macs}
    assigned = dict(zip(macs, (first, second), strict=True))
    for entry in entries:
        if entry.mac not in assigned or entry.state != "REACHABLE":
            continue
        identity, prefixes = assigned[entry.mac]
        if entry.interface != identity.bridge or addresses[entry.address] != {
            (entry.mac, entry.interface)
        }:
            continue
        address = IPv6Address(entry.address)
        if not address.is_link_local and any(address in prefix for prefix in prefixes):
            accepted[entry.mac][entry.address.encode("ascii")] = identity
    return accepted[macs[0]], accepted[macs[1]]


def _lan_bridges() -> set[str]:
    from ...network.zones.manager import zone_manager

    if not zone_manager.is_initialized:
        return set()
    return {
        zone.bridge_name for zone in zone_manager.zones.values() if zone.bridge_name
    }


async def _read_lan_cache() -> list[IPv6Neighbor] | None:
    bridges = _lan_bridges()
    if not bridges:
        return None
    entries = await read_ipv6_neighbor_entries()
    return (
        [entry for entry in entries if entry.interface in bridges]
        if entries is not None
        else None
    )


def _client_address(request_ip: str | None) -> str | None:
    if not request_ip:
        return None
    try:
        address = IPv6Address(request_ip)
    except ValueError:
        return None
    if (
        address.ipv4_mapped is not None
        or address.is_unspecified
        or address.is_loopback
        or address.is_multicast
    ):
        return None
    return str(address)


def _address_scope(address: IPv6Address) -> str:
    if address.is_link_local:
        return "link_local"
    if address in _ULA:
        return "unique_local"
    return "global" if address.is_global and not address.is_site_local else "other"


def _global_observation(observed: bool, en: bool) -> str:
    if observed:
        return (
            "A global IPv6 address was observed. Inbound reachability depends on routing, filtering and the service."
            if en
            else "Zaobserwowano globalny IPv6. Dostęp z internetu zależy od trasy, zapory i nasłuchującej usługi."
        )
    return (
        "No global IPv6 address was observed in this read."
        if en
        else "W tym odczycie nie zaobserwowano globalnego IPv6."
    )


def _connection_reply(name: str, source: str, en: bool) -> dict:
    scope = _address_scope(IPv6Address(source))
    global_observed = scope == "global"
    message = (
        f"IPv6 address of this connection: {source}."
        if en
        else f"Adres IPv6 tego połączenia: {source}."
    )
    return _reply(
        name,
        f"{message} {_global_observation(global_observed, en)}",
        {
            "basis": "request_source",
            "ipv6": source,
            "scope": scope,
            "global_address_observed": global_observed,
        },
    )


async def describe_device_ipv6(
    name: str, mac: str, language: str, *, request_ip: str | None = None
) -> dict:
    en = language == "en"
    source = _client_address(request_ip)
    if not mac:
        return _connection_reply(name, source, en) if source else _unavailable(name, en)

    identifier = canonical_mac(validate_mac_address(mac))
    entries = (
        await optional_read(_read_lan_cache(), timeout=0.8) if identifier else None
    )
    if entries is None:
        return _connection_reply(name, source, en) if source else _unavailable(name, en)
    owners: dict[tuple[str, str], set[str]] = defaultdict(set)
    selected = {}
    for record in entries:
        key = (record.interface, record.address)
        owners[key].add(record.mac)
        if record.mac == identifier:
            selected[key] = record

    ambiguous = any(len(owners[key]) > 1 for key in selected)
    rows = []
    for key, record in selected.items():
        if len(owners[key]) != 1:
            continue
        address = IPv6Address(record.address)
        rows.append((address, record.interface, record.state, _address_scope(address)))
    rows.sort(key=lambda row: (row[0].is_link_local, row[0], row[1]))
    addresses = [
        {
            "address": str(address),
            "interface": interface,
            "state": state,
            "scope": scope,
        }
        for address, interface, state, scope in rows[:16]
    ]
    if rows:
        shown = ", ".join(
            (
                f"{address}%{interface} ({state})"
                if scope == "link_local"
                else f"{address} ({state})"
            )
            for address, interface, state, scope in rows[:5]
        )
        label = (
            "IPv6 in the LAN neighbour cache" if en else "IPv6 w pamięci sąsiadów LAN"
        )
        message = f"{label} — {shown}."
        if len(rows) > 5:
            message += f" {'Total' if en else 'Łącznie'} {len(rows)}."
    else:
        message = (
            "The LAN neighbour cache has no verified IPv6 entry for this device."
            if en
            else "W pamięci sąsiadów LAN brak potwierdzonego wpisu IPv6 dla tego urządzenia."
        )
    if ambiguous:
        message += (
            " Conflicting entries were omitted."
            if en
            else " Pominięto wpisy ze sprzecznym przypisaniem adresu."
        )
    details = {
        "basis": "lan_neighbor_cache",
        "addresses": addresses,
        "address_count": len(rows),
        "ambiguous": ambiguous,
    }
    global_observed = any(row[3] == "global" for row in rows)
    if source is not None:
        scope = _address_scope(IPv6Address(source))
        details["request_source"] = {"ipv6": source, "scope": scope}
        message += (
            f" IPv6 address of this connection: {source}."
            if en
            else f" Adres IPv6 tego połączenia: {source}."
        )
        global_observed = global_observed or scope == "global"
    details["global_address_observed"] = global_observed
    return _reply(
        name, f"{message} {_global_observation(global_observed, en)}", details
    )


def _unavailable(name: str, en: bool) -> dict:
    message = (
        "LAN IPv6 observations are unavailable for this device."
        if en
        else "Brak odczytu adresów IPv6 tego urządzenia w LAN."
    )
    return _reply(name, message, None)


def _reply(name: str, message: str, details: dict | None) -> dict:
    return {
        "success": details is not None,
        "message": f"{name}. {message}",
        "data": {"name": name, **(details or {})},
    }
