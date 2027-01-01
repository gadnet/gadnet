from ipaddress import ip_address
from typing import TYPE_CHECKING

from .assistant_context import Clarification, Inventory, _zone_rows
from .dispatcher import ExecutionResult
from .status_sources import optional_read
from .tts import MAX_TTS_LENGTH

if TYPE_CHECKING:
    from ...network.zones.models import NetworkZone

_PREVIEW_SIZE = 8


def _reply(
    operation: str, message: str, details: dict, *, speech: str | None = None
) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message if speech is None else speech,
        details=details,
    )


async def list_configured_zones(
    language: str, *, addressing: str | None = None
) -> dict:
    from ...network.zones.manager import zone_manager

    zones = await optional_read(
        zone_manager.list_primary_zone_definitions(), timeout=1.5
    )
    if zones is None:
        message = (
            "Zapisana lista stref jest niedostępna."
            if language == "pl"
            else "The stored zone list is unavailable."
        )
        return {"success": False, "message": message}
    if addressing in {"subnets", "gateways"}:
        return _zone_addressing_reply(zones, language, addressing)
    if addressing == "assigned":
        return await _zone_bridge_addressing_reply(zones, language)
    rows = _zone_rows(zones)
    message = f"Strefy: {len(rows)}." if language == "pl" else f"Zones: {len(rows)}."
    speech = message
    if rows:
        names = ", ".join(row["name"] for row in rows[:_PREVIEW_SIZE])
        speech = f"{message} {names}."
        if len(rows) > _PREVIEW_SIZE:
            speech += (
                " Pełna lista jest w panelu."
                if language == "pl"
                else " The panel shows the full list."
            )
    return {"success": True, "message": message, "data": rows, "_speech_text": speech}


def _zone_addressing_reply(zones, language: str, kind: str) -> dict:
    en = language == "en"
    if kind == "subnets":
        heading = (
            "Configured subnets by zone" if en else "Zapisane podsieci według stref"
        )
        fields = ("subnet", "subnet_v6")
    else:
        heading = "Configured gateways by zone" if en else "Zapisane bramy według stref"
        fields = ("default_gateway", "gateway_v6")
    rows = [
        {
            "id": zone.zone_id,
            "name": zone.zone_name,
            "ipv4": getattr(zone, fields[0]),
            "ipv6": getattr(zone, fields[1]),
        }
        for zone in zones
    ]
    no_value = "no saved value" if en else "brak zapisanej wartości"
    lines = [
        f"{row['name']} — IPv4 {row['ipv4'] or no_value}, IPv6 {row['ipv6'] or no_value}."
        for row in rows
    ]
    if not lines:
        lines.append("No configured zones." if en else "Brak skonfigurowanych stref.")
    message = "\n".join([f"{heading}.", *lines])
    return {"success": True, "message": message, "data": rows}


async def _zone_bridge_addressing_reply(
    zones: list["NetworkZone"], language: str
) -> dict:
    from .lan_address_status import read_zone_bridge_addresses

    en = language == "en"
    groups: dict[str, list[NetworkZone]] = {}
    for zone in zones:
        groups.setdefault(zone.bridge_name, []).append(zone)
    observed = await optional_read(read_zone_bridge_addresses(set(groups)), timeout=1.5)
    if observed is None:
        return {
            "success": False,
            "message": (
                "The router addresses on zone bridges could not be read."
                if en
                else "Odczyt adresów routera na mostach stref jest niedostępny."
            ),
        }

    rows = []
    lines = [
        (
            "Router addresses on zone bridges."
            if en
            else "Adresy routera na mostach stref."
        )
    ]
    statuses = (
        {True: "assigned", False: "not assigned", None: "unverified"}
        if en
        else {True: "przypisany", False: "nieprzypisany", None: "niepotwierdzony"}
    )
    label = "Saved gateway" if en else "Zapisana brama"
    for bridge, members in sorted(groups.items()):
        addresses = observed.get(bridge)
        names = ", ".join(zone.zone_name for zone in members)
        if addresses is None:
            shown = "bridge not observed" if en else "most niepotwierdzony"
        elif not addresses:
            shown = "no addresses observed" if en else "brak zaobserwowanych adresów"
        else:
            shown = ", ".join(
                f"{row['address']}/{row['prefix_length']}" for row in addresses
            )
        lines.append(f"{bridge or '—'} ({names}) — {shown}.")
        observed_ips = {row["address"] for row in addresses or []}
        zone_rows = []
        for zone in members:
            gateways = []
            for family, value in (
                ("IPv4", zone.default_gateway),
                ("IPv6", zone.gateway_v6),
            ):
                if value is None:
                    continue
                assigned = (
                    _gateway_is_assigned(value, observed_ips)
                    if addresses is not None
                    else None
                )
                lines.append(
                    f"{zone.zone_name} — {label} {family} {value}: {statuses[assigned]}."
                )
                gateways.append(
                    {"family": family, "address": value, "assigned": assigned}
                )
            zone_rows.append(
                {"id": zone.zone_id, "name": zone.zone_name, "gateways": gateways}
            )
        rows.append({"bridge": bridge, "zones": zone_rows, "addresses": addresses})
    if not groups:
        lines.append("No configured zones." if en else "Brak skonfigurowanych stref.")
    elif not any(zone.default_gateway or zone.gateway_v6 for zone in zones):
        lines.append(
            "The saved zone definitions contain no gateway addresses."
            if en
            else "Zapisane definicje stref nie zawierają adresów bram."
        )
    if any(
        row.get("scope") == "link_local"
        for addresses in observed.values()
        for row in addresses
    ):
        lines.append(
            "Link-local addresses apply only on the listed bridge."
            if en
            else "Adresy link-local działają tylko na podanym moście."
        )
    return {"success": True, "message": "\n".join(lines), "data": rows}


def _gateway_is_assigned(value: str, observed: set[str]) -> bool | None:
    try:
        return str(ip_address(value)) in observed
    except ValueError:
        return None


async def zone_configuration_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    from ...network.zones.manager import zone_manager

    operation = "get_zone_configuration"
    en = language == "en"
    if not target:
        return _reply(operation, "Specify a zone." if en else "Wskaż strefę.", {})
    zones = await optional_read(
        zone_manager.list_primary_zone_definitions(), timeout=1.5
    )
    if zones is None:
        message = (
            "Stored zone configuration is unavailable."
            if en
            else "Zapisana konfiguracja stref jest niedostępna."
        )
        return _reply(operation, message, {})
    try:
        selected = Inventory(zones=_zone_rows(zones)).resolve("zone", target, {})["id"]
    except Clarification:
        message = (
            "Specify an exact zone ID or name."
            if en
            else "Podaj dokładny identyfikator lub nazwę strefy."
        )
        return _reply(operation, message, {})
    zone = next(zone for zone in zones if zone.zone_id == selected)
    details = {
        "zone_id": zone.zone_id,
        "zone_name": zone.zone_name,
        "zone_type": zone.zone_type.value,
        "subnet_ipv4": zone.subnet,
        "subnet_ipv6": zone.subnet_v6,
        "configured_vlan_id": zone.vlan_id,
        "dhcp_enabled": zone.dhcp_enabled,
        "ipv6_enabled": zone.ipv6_enabled,
        "internet_access_configured": zone.internet_access,
        "last_modified": zone.last_modified.isoformat(),
    }
    enabled, disabled = ("on", "off") if en else ("włączone", "wyłączone")
    dhcp = enabled if zone.dhcp_enabled else disabled
    ipv6 = enabled if zone.ipv6_enabled else disabled
    internet = enabled if zone.internet_access else disabled
    heading = "Stored configuration" if en else "Zapisana konfiguracja"
    return _reply(
        operation,
        f"{heading} — {zone.zone_name} ({zone.zone_id}). IPv4: {zone.subnet}. "
        f"VLAN: {zone.vlan_id}. DHCP — {dhcp}. IPv6 — {ipv6}. Internet — {internet}.",
        details,
    )


async def zone_labels_snapshot(language: str) -> ExecutionResult:
    from ...network.zones.manager import zone_manager

    en = language == "en"
    operation = "get_zone_labels"
    zones = await optional_read(
        zone_manager.list_primary_zone_definitions(), timeout=1.5
    )
    if zones is None:
        message = (
            "Zone labels are unavailable." if en else "Etykiety stref są niedostępne."
        )
        return _reply(operation, message, {})
    labels = sorted((zone.zone_id, zone.zone_name) for zone in zones)
    preview = dict(labels[:_PREVIEW_SIZE])
    message = (
        f"Configured zone labels — {len(labels)}."
        if en
        else f"Skonfigurowane etykiety stref — {len(labels)}."
    )
    if preview:
        message += (
            " " + ", ".join(f"{key} — {label}" for key, label in preview.items()) + "."
        )
    return _reply(
        operation, message, {"zone_count": len(labels), "labels_preview": preview}
    )


async def zone_statistics_snapshot(language: str) -> ExecutionResult:
    from ...network.zones.manager import zone_manager

    en = language == "en"
    operation = "get_zone_statistics"
    stats = await optional_read(
        zone_manager.get_zone_statistics(primary_only=True), timeout=1.5
    )
    if not stats:
        message = (
            "Zone statistics are unavailable."
            if en
            else "Statystyki stref są niedostępne."
        )
        return _reply(operation, message, {})
    total, active = stats["total_zones"], stats["active_zones"]
    zone_details = stats["zone_details"]
    missing = sum(row["device_count"] is None for row in zone_details.values())
    counts = stats["total_devices"]
    lines = [
        (
            f"Configured zones — {total}, saved as active — {active}."
            if en
            else f"Skonfigurowane strefy — {total}, zapisane jako aktywne — {active}."
        )
    ]
    if counts is None:
        lines.append(
            f"The total assignment count is unavailable. Unconfirmed zone counters — {missing}."
            if en
            else f"Łączna liczba przypisań jest niedostępna. Niepotwierdzone liczniki stref — {missing}."
        )
    else:
        lines.append(
            f"Recorded device assignments — {counts}."
            if en
            else f"Zapisane przypisania urządzeń — {counts}."
        )
    rows = [
        {"id": zone_id, "name": row["name"], "device_count": row["device_count"]}
        for zone_id, row in sorted(zone_details.items())
    ]
    preview = {
        row["id"]: {"name": row["name"], "device_count": row["device_count"]}
        for row in rows[:_PREVIEW_SIZE]
    }
    message = " ".join(lines)
    return _reply(
        operation,
        message,
        {
            "total_zones": total,
            "active_zones": active,
            "total_devices": counts,
            "unconfirmed_zone_counters": missing,
            "zones_by_type": stats["zones_by_type"],
            "zone_counts_preview": preview,
            "zone_assignment_counts": rows,
        },
        speech=zone_count_speech(message, rows, en, field="device_count"),
    )


def zone_count_speech(message: str, rows: list[dict], en: bool, *, field: str) -> str:
    more = (
        " More zone counts are shown in the panel."
        if en
        else " Pozostałe liczniki stref są w panelu."
    )
    unavailable = "unavailable" if en else "brak odczytu"
    for row in rows:
        count = row[field]
        line = f" {row['name']} — {count if count is not None else unavailable}."
        if len(message) + len(line) + len(more) > MAX_TTS_LENGTH:
            return message + more
        message += line
    return message
