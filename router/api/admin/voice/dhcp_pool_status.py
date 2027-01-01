import asyncio
import re
from ipaddress import IPv4Address, IPv6Address, ip_address
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict

from ...network.dhcp_verification import read_leased_ipv4_addresses
from .assistant_context import Clarification, Inventory, load_zone_inventory
from .dhcp_reservations import SavedDHCPConfig, read_saved_dhcp_config
from .dispatcher import ExecutionResult
from .status_sources import optional_read

if TYPE_CHECKING:
    from ...network.zones.models import NetworkZone
    from ...network.zones.services.dhcp_service import DHCPService

_ZONE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_LEASE_DURATION = re.compile(r"(?:[0-9]{1,8}[smhdw]?|infinite)")


async def admin_static_pool_snapshot(language: str) -> ExecutionResult:
    from ...certificates.network.ip_binding import cert_ip_binding_manager

    en = language == "en"
    pool = await optional_read(
        cert_ip_binding_manager.get_pool_utilization(strict=True), timeout=1.5
    )
    details: dict = {}
    if pool and "error" not in pool:
        details = {
            "basis": "recorded_admin_static_reservations",
            "range_start": pool["range_start"],
            "range_end": pool["range_end"],
            "pool_size": pool["pool_size"],
            "reserved": pool["used"],
            "without_recorded_reservation": pool["available"],
            "utilization_percent": pool["utilization_percent"],
            "warning": pool["warning"],
            "critical": pool["critical"],
        }
        size = details["pool_size"]
        used = details["reserved"]
        remaining = details["without_recorded_reservation"]
        message = (
            f"Administrator static IPv4 pool. Addresses — {size}. With recorded reservations — {used}, without — {remaining}."
            if en
            else f"Statyczna pula IPv4 administratora. Adresów — {size}. Z zapisaną rezerwacją — {used}, bez rezerwacji — {remaining}."
        )
    else:
        message = (
            "The administrator static IPv4 pool could not be verified."
            if en
            else "Brak potwierdzonego odczytu statycznej puli IPv4 administratora."
        )
    return ExecutionResult(
        action="get_admin_static_pool",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _saved_ipv4_ranges(contents: str, zone: str) -> list[tuple[int, int, list[str]]]:
    wanted = {f"set:zone_{zone}", f"tag:zone_{zone}"}
    ranges = []
    for line in contents.splitlines():
        name, _, value = line.partition("#")[0].strip().partition("=")
        if name.strip() != "dhcp-range":
            continue
        fields = [field.strip() for field in value.split(",")]
        first = next(
            (
                i
                for i, field in enumerate(fields)
                if not field.startswith(("set:", "tag:"))
            ),
            len(fields),
        )
        if not wanted.intersection(fields[:first]):
            continue
        if first >= len(fields):
            raise ValueError("Missing address in tagged DHCP range")
        start = ip_address(fields[first])
        if isinstance(start, IPv6Address) or fields[first + 1 : first + 2] == [
            "static"
        ]:
            continue
        if first + 1 >= len(fields):
            raise ValueError("Missing end of tagged DHCP range")
        end = IPv4Address(fields[first + 1])
        if start > end:
            raise ValueError("Reversed DHCP range")
        ranges.append((int(start), int(end), fields[first + 2 :]))
    return ranges


async def _read_base_config() -> str:
    from ...core.config import _get_system_value

    path = Path(_get_system_value("DNSMASQ_CONFIG", "/etc/dnsmasq.conf"))
    return await asyncio.to_thread(path.read_text, encoding="utf-8")


async def _read_saved_config(
    service: "DHCPService", *, include_reservations: bool = False
) -> SavedDHCPConfig | None:
    base = await optional_read(_read_base_config(), timeout=0.8)
    if base is None:
        return None
    return await optional_read(
        asyncio.to_thread(
            read_saved_dhcp_config,
            base,
            Path(service.DHCP_CONFIG_DIR),
            Path(service.DHCP_HOSTS_DIR) if include_reservations else None,
        ),
        timeout=0.8,
    )


def _saved_lease_limit(contents: str) -> int | None:
    entries = []
    for line in contents.splitlines():
        name, _, value = line.partition("#")[0].partition("=")
        if name.strip() == "dhcp-lease-max":
            entries.append(value.strip())
    if len(entries) == 1 and re.fullmatch(r"[0-9]{1,10}", entries[0]):
        limit = int(entries[0])
        if limit <= 2**31 - 1:
            return limit
    return None


async def dhcp_lease_limit(language: str) -> ExecutionResult:
    from ...network.zones.services.dhcp_service import DHCPService

    contents, leases = await asyncio.gather(
        optional_read(_read_base_config(), timeout=0.8),
        optional_read(
            read_leased_ipv4_addresses(DHCPService().DHCP_LEASE_FILE), timeout=1.2
        ),
    )
    limit = _saved_lease_limit(contents or "")
    en = language == "en"
    details: dict = {}
    if limit is not None:
        details.update(max_leases=limit, basis="saved_dnsmasq_config")
        message = (
            f"Saved global DHCP lease limit in the main dnsmasq configuration — {limit}."
            if en
            else f"Zapisany w głównej konfiguracji dnsmasq globalny limit dzierżaw DHCP — {limit}."
        )
    else:
        message = (
            "The main dnsmasq configuration did not provide one verifiable DHCP lease limit."
            if en
            else "Brak jednoznacznego odczytu limitu dzierżaw DHCP w głównej konfiguracji dnsmasq."
        )
    if leases is None:
        message += (
            " The main lease file is unavailable."
            if en
            else " Główny plik dzierżaw jest niedostępny."
        )
    else:
        count = len(leases)
        details.update(
            active_ipv4_lease_addresses=count, lease_basis="main_dnsmasq_lease_file"
        )
        message += (
            f" IPv4 addresses with active leases in the main file — {count}."
            if en
            else f" Adresy IPv4 z aktywną dzierżawą w głównym pliku — {count}."
        )
    if limit is not None and leases is not None:
        message += (
            " These readings leave the number of available addresses unconfirmed."
            if en
            else " Liczba dostępnych adresów pozostaje niepotwierdzona."
        )
    return ExecutionResult(
        action="get_dhcp_lease_limit",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _zone_lease_duration(zone: "NetworkZone", contents: str) -> dict:
    row: dict = {"zone_id": zone.zone_id, "zone_name": zone.zone_name}
    if not _ZONE_ID.fullmatch(zone.zone_id):
        return row
    try:
        ranges = _saved_ipv4_ranges(contents, zone.zone_id)
    except ValueError:
        return row
    durations = set()
    for _, _, options in ranges:
        if not options or not _LEASE_DURATION.fullmatch(value := options[-1]):
            return row
        durations.add(value)
    if durations:
        row["lease_durations"] = sorted(durations)
    return row


def _duration_label(duration: str, en: bool) -> str:
    if duration == "infinite":
        return "no expiry" if en else "bezterminowo"
    if duration.isdecimal():
        return f"{duration} s"
    units = {"m": "min", "w": ("wk" if en else "tyg.")}
    return f"{duration[:-1]} {units.get(duration[-1], duration[-1])}"


async def dhcp_lease_duration(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.zones.services.dhcp_service import DHCPService

    en = language == "en"
    inventory, saved = await asyncio.gather(
        optional_read(load_zone_inventory(primary_only=True), timeout=0.8),
        _read_saved_config(DHCPService()),
    )
    rows = []
    error = (
        "Saved DHCP lease durations are unavailable."
        if en
        else "Brak odczytu zapisanych okresów dzierżawy DHCP."
    )
    if inventory and inventory.zone_records and saved and saved.range_sources_read:
        try:
            zones = _choose_zones(inventory, target)
        except Clarification as exc:
            error = str(exc)
        else:
            rows = [_zone_lease_duration(zone, saved.contents) for zone in zones]
    available = bool(rows and any("lease_durations" in row for row in rows))
    lines = []
    for row in rows:
        name = row["zone_name"]
        if durations := row.get("lease_durations"):
            values = ", ".join(_duration_label(value, en) for value in durations)
            lines.append(
                f"{name}. Saved IPv4 lease durations — {values}."
                if en
                else f"{name}. Zapisane okresy dzierżawy IPv4 — {values}."
            )
        else:
            lines.append(
                f"{name}. No explicit lease duration available."
                if en
                else f"{name}. Brak odczytu jawnego okresu dzierżawy."
            )
    message = "\n".join(lines) or error
    return ExecutionResult(
        action="get_dhcp_lease_duration",
        success=available,
        message=message,
        speech_text=message,
        details=(
            {"basis": "saved_dnsmasq_ipv4_ranges", "zones": rows} if available else {}
        ),
    )


def _zone_pool(
    zone: "NetworkZone",
    saved: SavedDHCPConfig,
    leases: set[int] | None,
) -> dict:
    row: dict = {"zone_id": zone.zone_id, "zone_name": zone.zone_name}
    if not _ZONE_ID.fullmatch(zone.zone_id):
        return row
    try:
        ranges = sorted(
            (start, end)
            for start, end, _ in _saved_ipv4_ranges(saved.contents, zone.zone_id)
        )
    except ValueError:
        return row
    if not ranges or any(
        end >= next_start for (_, end), (next_start, _) in pairwise(ranges)
    ):
        return row
    total = sum(end - start + 1 for start, end in ranges)
    row.update(
        range_size=total,
        ranges=[
            {"first": str(IPv4Address(start)), "last": str(IPv4Address(end))}
            for start, end in ranges
        ],
    )
    active = None
    if leases is not None:
        active = {
            ip for ip in leases if any(start <= ip <= end for start, end in ranges)
        }
        row.update(
            addresses_leased=len(active),
            addresses_without_recorded_lease=total - len(active),
        )
    reserved = {
        ip for ip in saved.addresses if any(start <= ip <= end for start, end in ranges)
    }
    row["addresses_reserved"] = len(reserved)
    if active is not None and saved.reservation_sources_read:
        row["addresses_without_lease_or_reservation"] = total - len(active | reserved)
    return row


def _pool_line(row: dict, en: bool) -> str:
    name = row["zone_name"]
    if (total := row.get("range_size")) is None:
        return (
            f"{name}. Saved IPv4 range unavailable."
            if en
            else f"{name}. Brak odczytu zapisanej puli IPv4."
        )
    ranges = ", ".join(f"{item['first']}–{item['last']}" for item in row["ranges"])
    line = (
        f"{name}. Saved IPv4 range {ranges} ({total})."
        if en
        else f"{name}. Zapisana pula IPv4 {ranges} ({total})."
    )
    parts = [line]
    if (used := row.get("addresses_leased")) is not None:
        remaining = row["addresses_without_recorded_lease"]
        parts.append(
            f"{used} with active leases, {remaining} without a recorded active lease."
            if en
            else f"Aktywne dzierżawy {used}, bez zapisanej aktywnej dzierżawy {remaining}."
        )
    else:
        parts.append("Lease readings unavailable." if en else "Brak odczytu dzierżaw.")
    if (reserved := row.get("addresses_reserved")) is not None:
        parts.append(
            f"{reserved} with saved reservations."
            if en
            else f"Zapisane rezerwacje {reserved}."
        )
    if (remaining := row.get("addresses_without_lease_or_reservation")) is not None:
        parts.append(
            f"{remaining} without an active lease or saved reservation."
            if en
            else f"Bez aktywnej dzierżawy ani zapisanej rezerwacji {remaining}."
        )
    return " ".join(parts)


def _reply(lines: list[str], details: dict) -> ExecutionResult:
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_dhcp_pool_status",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _choose_zones(inventory: Inventory, target: str | None) -> list["NetworkZone"]:
    zones = inventory.zone_records
    if target is None:
        return zones
    selected = inventory.resolve("zone", target, {})["id"]
    return [zone for zone in zones if zone.zone_id == selected]


class _RouterOption(TypedDict):
    tags: list[str]
    addresses: list[str] | None
    directive: str


def _saved_router_options(contents: str) -> list[_RouterOption] | None:
    rules: list[_RouterOption] = []
    for line in contents.splitlines():
        name, _, value = line.partition("#")[0].partition("=")
        name = name.strip()
        if name in {"dhcp-optsfile", "dhcp-optsdir"}:
            return None
        if name not in {"dhcp-option", "dhcp-option-force", "dhcp-option-pxe"}:
            continue
        fields = [field.strip() for field in value.split(",")]
        tags = []
        index = 0
        while index < len(fields) and fields[index].startswith("tag:"):
            tags.append(fields[index][4:])
            index += 1
        if index == len(fields) or fields[index] not in {"3", "option:router"}:
            continue
        values = fields[index + 1 :]
        try:
            addresses = (
                []
                if values in ([], [""])
                else [str(IPv4Address(item)) for item in values]
            )
        except ValueError:
            addresses = None
        rules.append({"tags": tags, "addresses": addresses, "directive": name})
    return rules


def _router_option_text(rule: _RouterOption, en: bool) -> str:
    addresses = rule["addresses"]
    if addresses is None:
        description = "unreadable option value" if en else "nieczytelna wartość opcji"
    elif not addresses:
        description = "omit router option" if en else "pomiń opcję bramy"
    else:
        local = "address selected by dnsmasq" if en else "adres wybrany przez dnsmasq"
        description = ", ".join(
            local if address == "0.0.0.0" else address for address in addresses
        )
    if rule["tags"]:
        description += " [" + ", ".join(rule["tags"]) + "]"
    if rule["directive"] != "dhcp-option":
        description += f" ({rule['directive']})"
    return description


async def dhcp_gateway_options(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.zones.services.dhcp_service import DHCPService

    en = language == "en"
    inventory, saved = await asyncio.gather(
        optional_read(load_zone_inventory(primary_only=True), timeout=0.8),
        _read_saved_config(DHCPService()),
    )
    rules = (
        _saved_router_options(saved.contents)
        if saved and saved.range_sources_read
        else None
    )
    details: dict = {}
    if inventory is None or not inventory.zone_records or rules is None:
        message = (
            "The saved DHCPv4 gateway options or zone definitions are unavailable."
            if en
            else "Odczyt zapisanych opcji bramy DHCPv4 lub definicji stref jest niedostępny."
        )
    else:
        try:
            zones = _choose_zones(inventory, target)
        except Clarification:
            message = (
                "Specify the zone name or ID."
                if en
                else "Podaj nazwę lub identyfikator strefy."
            )
        else:
            lines, details = _gateway_option_report(zones, rules, en)
            message = "\n".join(lines)
    return ExecutionResult(
        action="get_dhcp_gateway_options",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _gateway_option_report(
    zones: list["NetworkZone"], rules: list[_RouterOption], en: bool
) -> tuple[list[str], dict]:
    global_rules = [rule for rule in rules if not rule["tags"]]
    lines = ["Saved DHCPv4 router options." if en else "Zapisane opcje bramy DHCPv4."]
    if global_rules:
        options = "; ".join(_router_option_text(rule, en) for rule in global_rules)
        label = "Untagged rules" if en else "Reguły bez tagu"
        lines.append(f"{label} — {options}.")
    rows = []
    for zone in zones:
        tags = {f"zone_{zone.zone_id}", zone.bridge_name}
        scoped = [rule for rule in rules if tags.intersection(rule["tags"])]
        rows.append({"id": zone.zone_id, "name": zone.zone_name, "options": scoped})
        options = "; ".join(_router_option_text(rule, en) for rule in scoped)
        if not options:
            options = (
                "no explicit zone or bridge rule"
                if en
                else "brak jawnej reguły strefy lub mostu"
            )
        lines.append(f"{zone.zone_name} — {options}.")
    lines.append(
        "Client tags and DHCP requests determine what is sent. This check reads saved files and does not verify a specific lease."
        if en
        else "Wysłana opcja zależy od tagów klienta i jego żądania DHCP. Odczyt obejmuje zapisane pliki. Weryfikacja konkretnej dzierżawy wymaga osobnego sprawdzenia."
    )
    return lines, {
        "basis": "saved_dnsmasq_router_options",
        "option_code": 3,
        "untagged_options": global_rules,
        "zones": rows,
    }


async def dhcp_pool_status(language: str, target: str | None = None) -> ExecutionResult:
    from ...network.zones.services.dhcp_service import DHCPService

    en = language == "en"
    inventory = await optional_read(load_zone_inventory(primary_only=True), timeout=0.8)
    if inventory is None or not inventory.zone_records:
        return _reply(
            [
                (
                    "Zone information is unavailable."
                    if en
                    else "Brak aktualnych danych stref."
                )
            ],
            {},
        )
    try:
        zones = _choose_zones(inventory, target)
    except Clarification as error:
        return _reply([str(error)], {})
    service = DHCPService()
    saved, leases = await asyncio.gather(
        _read_saved_config(service, include_reservations=True),
        optional_read(read_leased_ipv4_addresses(service.DHCP_LEASE_FILE), timeout=1.2),
    )
    if saved is None or not saved.range_sources_read:
        return _reply(
            [
                (
                    "Saved DHCP ranges are unavailable because the configuration could not be read completely."
                    if en
                    else "Brak potwierdzonego odczytu pul DHCP. Odczyt konfiguracji jest niepełny."
                )
            ],
            {},
        )
    rows = [_zone_pool(zone, saved, leases) for zone in zones]
    lines = [_pool_line(row, en) for row in rows]
    if not any("range_size" in row for row in rows):
        return _reply(lines, {})
    if not saved.reservation_sources_read:
        lines.append(
            "The saved reservation readings are incomplete."
            if en
            else "Odczyt zapisanych rezerwacji jest niepełny."
        )
    if any("addresses_leased" in row for row in rows):
        lines.append(
            "Address conflicts and daemon limits can further reduce availability."
            if en
            else "Konflikty adresów i limity serwera mogą dodatkowo ograniczyć dostępność."
        )
    return _reply(
        lines,
        {
            "basis": "saved_dnsmasq_ranges_and_lease_file",
            "base_config_read": True,
            "reservation_sources_read": saved.reservation_sources_read,
            "zones": rows,
        },
    )
