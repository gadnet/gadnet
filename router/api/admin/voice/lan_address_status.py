import asyncio
from ipaddress import IPv4Address, IPv6Address
from typing import Literal, NotRequired, TypedDict

from ...core.config import _get_system_value, resolve_wan_interface_optional
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_command_json_rows

_DISPLAY_LIMIT = 5


class _LanAddress(TypedDict):
    interface: str
    address: str
    prefix_length: int
    scope: NotRequired[Literal["link_local", "non_link_local"]]


def _configured_bridges() -> tuple[str, str | None]:
    return (
        str(_get_system_value("BRIDGE_LAN", "br-lan")),
        resolve_wan_interface_optional(),
    )


def _bridge_addresses(
    links: list[dict], bridges: set[str], version: Literal[4, 6]
) -> list[_LanAddress]:
    addresses: set[tuple[str, IPv4Address | IPv6Address, int]] = set()
    family, address_type, max_prefix, scopes = (
        ("inet", IPv4Address, 32, {"global"})
        if version == 4
        else ("inet6", IPv6Address, 128, {"global", "link"})
    )
    for link in links:
        interface = link.get("ifname")
        if not isinstance(interface, str) or interface not in bridges:
            continue
        for record in link.get("addr_info", []):
            if (
                record.get("family") != family
                or record.get("scope") not in scopes
                or record.get("valid_life_time") == 0
                or (
                    version == 6
                    and (record.get("tentative") or record.get("dadfailed"))
                )
            ):
                continue
            raw, prefix = record.get("local"), record.get("prefixlen")
            if (
                not isinstance(raw, str)
                or type(prefix) is not int
                or not 0 <= prefix <= max_prefix
            ):
                continue
            try:
                address = address_type(raw)
            except ValueError:
                continue
            if not (
                address.is_loopback
                or address.is_multicast
                or address.is_unspecified
                or (version == 4 and address.is_link_local)
            ):
                addresses.add((interface, address, prefix))
    results: list[_LanAddress] = []
    for interface, address, prefix in sorted(addresses):
        row: _LanAddress = {
            "interface": interface,
            "address": str(address),
            "prefix_length": prefix,
        }
        if version == 6:
            row["scope"] = "link_local" if address.is_link_local else "non_link_local"
        results.append(row)
    return results


async def read_zone_bridge_addresses(
    configured: set[str],
) -> dict[str, list[_LanAddress]] | None:
    scope, links = await asyncio.gather(
        optional_read(asyncio.to_thread(_configured_bridges), timeout=0.25),
        optional_read(
            read_command_json_rows(["ip", "-j", "-d", "address", "show"]),
            timeout=0.8,
        ),
    )
    after = await optional_read(asyncio.to_thread(_configured_bridges), timeout=0.25)
    if scope is None or scope != after or links is None:
        return None

    _, wan = scope
    bridges = {
        interface
        for link in links
        if isinstance(interface := link.get("ifname"), str)
        and interface in configured
        and interface != wan
        and isinstance(info := link.get("linkinfo"), dict)
        and info.get("info_kind") == "bridge"
    }
    addresses: dict[str, list[_LanAddress]] = {bridge: [] for bridge in sorted(bridges)}
    for row in _bridge_addresses(links, bridges, 4) + _bridge_addresses(
        links, bridges, 6
    ):
        addresses[row["interface"]].append(row)
    return addresses


async def router_lan_ipv4_snapshot(language: str) -> ExecutionResult:
    return await _router_lan_snapshot(language, 4)


async def router_lan_ipv6_snapshot(language: str) -> ExecutionResult:
    return await _router_lan_snapshot(language, 6)


async def _router_lan_snapshot(
    language: str, version: Literal[4, 6]
) -> ExecutionResult:
    from ...network.zones.manager import zone_manager

    en = language == "en"
    operation = f"get_router_lan_ipv{version}"
    label = f"IPv{version}"
    scope, links, zones = await asyncio.gather(
        optional_read(asyncio.to_thread(_configured_bridges), timeout=0.25),
        optional_read(
            read_command_json_rows(["ip", "-j", f"-{version}", "address", "show"]),
            timeout=0.8,
        ),
        optional_read(zone_manager.list_primary_zone_definitions(), timeout=0.8),
    )
    after = await optional_read(asyncio.to_thread(_configured_bridges), timeout=0.25)
    if scope is None or scope != after or links is None:
        message = (
            f"The router's LAN {label} addresses are unavailable."
            if en
            else f"Odczyt adresów {label} routera w LAN jest niedostępny."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    main_bridge, wan = scope
    bridges = {main_bridge} | {
        zone.bridge_name for zone in zones or [] if zone.bridge_name
    }
    addresses = _bridge_addresses(
        links, {bridge for bridge in bridges if bridge and bridge != wan}, version
    )
    if addresses:
        heading = (
            f"Router {label} addresses on LAN"
            if en
            else f"Adresy {label} routera w LAN"
        )
        shown = ", ".join(
            f"{row['interface']} {row['address']}/{row['prefix_length']}"
            for row in addresses[:_DISPLAY_LIMIT]
        )
        message = f"{heading} — {shown}."
        if any(row.get("scope") == "link_local" for row in addresses[:_DISPLAY_LIMIT]):
            message += (
                " Link-local addresses apply only on the listed interface."
                if en
                else " Adresy link-local działają tylko na podanym interfejsie."
            )
        if len(addresses) > _DISPLAY_LIMIT:
            message += (
                " The remaining addresses are in the details."
                if en
                else " Pozostałe adresy są w szczegółach."
            )
    else:
        message = (
            f"No {label} address was observed on the checked LAN bridges."
            if en
            else f"Na sprawdzonych mostach LAN nie zaobserwowano adresu {label}."
        )
    if zones is None:
        message += (
            " Zone definitions are unavailable."
            if en
            else " Odczyt definicji stref jest niedostępny."
        )
    speech_text = message
    if len(addresses) > 1:
        speech_text = (
            f"The router has {len(addresses)} {label} addresses on LAN. See the list in the panel."
            if en
            else f"Router ma {len(addresses)} adresów {label} w LAN. Lista jest widoczna w panelu."
        )
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=speech_text,
        details={
            f"lan_ipv{version}_addresses": addresses,
            "zone_definitions_available": zones is not None,
        },
    )
