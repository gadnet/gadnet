#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from typing import TYPE_CHECKING, Any, Literal, TypedDict

from pydantic import BaseModel, Field

from api.infrastructure.logging.audit_logger import audit_logger
from api.infrastructure.logging.logger_factory import get_module_logger

from .grammar import ParsedVoiceCommand, VoiceAction
from .status_sources import optional_read, read_command_json_rows

if TYPE_CHECKING:
    from ...network.ports.inventory import Port

logger = get_module_logger(__name__)
_SHARED_IPV4 = IPv4Network("100.64.0.0/10")


class ExecutionResult(BaseModel):

    success: bool
    action: str
    message: str
    speech_text: str
    target: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


def _usable_wan_ipv4(value: str | None) -> IPv4Address | None:
    try:
        address = IPv4Address(value or "")
    except ValueError:
        return None
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
    ):
        return None
    return address


def _read_local_wan_ipv4s() -> tuple[str | None, tuple[IPv4Address, ...] | None]:
    from ...core.config import resolve_wan_interface_optional

    interface = resolve_wan_interface_optional()
    if not interface:
        return None, ()
    addresses = _interface_ipv4s(interface)
    if resolve_wan_interface_optional() != interface:
        return None, None
    return interface, addresses


def _interface_ipv4s(interface: str) -> tuple[IPv4Address, ...] | None:
    from ...network import netifaces_compat

    try:
        addresses = netifaces_compat.ifaddresses(interface).get(
            netifaces_compat.AF_INET
        )
    except (OSError, ValueError):
        return None
    return tuple(
        dict.fromkeys(
            address
            for record in addresses or ()
            if (address := _usable_wan_ipv4(record.get("addr"))) is not None
        )
    )


async def _cached_wan_ipv4(interface: str) -> tuple[str, str, str] | None:
    from ...core.config import resolve_wan_interface_optional
    from ...network.gateway_detector import _CACHE_TTL, gateway_detector

    info = await optional_read(
        gateway_detector.get_cached_gateway(detect_on_miss=False), timeout=0.5
    )
    if info is None or info.wan_interface != interface:
        return None
    stamp = info.detected_at
    address = _usable_wan_ipv4(info.gadnet_wan_ip)
    if stamp.tzinfo is None or address is None:
        return None
    if not 0 <= (datetime.now(UTC) - stamp).total_seconds() < _CACHE_TTL:
        return None
    active = await optional_read(
        asyncio.to_thread(resolve_wan_interface_optional), timeout=0.25
    )
    if active != interface:
        return None
    return info.wan_interface, str(address), stamp.astimezone(UTC).isoformat()


async def wan_address_snapshot(language: str) -> ExecutionResult:
    sampled = await optional_read(asyncio.to_thread(_read_local_wan_ipv4s), timeout=0.8)
    interface, addresses = sampled if sampled is not None else (None, None)
    addresses_text = [str(address) for address in addresses or ()]
    observed_at = None
    if (
        interface
        and addresses is None
        and (cached := await _cached_wan_ipv4(interface))
    ):
        interface, address, observed_at = cached
        addresses_text = [address]
    details: dict[str, Any] = {}
    if addresses_text:
        details["wan_interface"] = interface
        listed = ", ".join(addresses_text)
        if len(addresses_text) == 1:
            details["wan_ip"] = listed
            message = (
                f"Adres IPv4 WAN routera ({interface}): {listed}."
                if language == "pl"
                else f"Router WAN IPv4 address ({interface}): {listed}."
            )
        else:
            details["wan_ipv4_addresses"] = addresses_text
            message = (
                f"Adresy IPv4 na WAN ({interface}): {listed}."
                if language == "pl"
                else f"IPv4 addresses on WAN ({interface}): {listed}."
            )
        if observed_at:
            details["observed_at"] = observed_at
            message += (
                f" Ostatni zapisany odczyt z {observed_at}."
                if language == "pl"
                else f" Last recorded reading at {observed_at}."
            )
    else:
        message = (
            "Adres IPv4 WAN routera jest teraz niedostępny."
            if language == "pl"
            else "The router’s WAN IPv4 address is currently unavailable."
        )
    return ExecutionResult(
        success=bool(addresses_text),
        action="get_wan_address",
        message=message,
        speech_text=message,
        details=details,
    )


class _WanIPv4Assignment(TypedDict):
    local: str
    subnet: str | None
    netmask: str | None
    peer: str | None


def _wan_ipv4_assignments(link: dict[str, Any]) -> list[_WanIPv4Assignment]:
    assignments: list[_WanIPv4Assignment] = []
    for row in link["addr_info"]:
        if (
            row.get("family") != "inet"
            or row.get("scope") != "global"
            or row.get("tentative")
            or row.get("dadfailed")
            or row.get("valid_life_time") == 0
        ):
            continue
        local = _usable_wan_ipv4(row.get("local"))
        if local is None:
            continue
        prefix = row["prefixlen"]
        if type(prefix) is not int or not 0 <= prefix <= 32:
            raise ValueError("Invalid WAN IPv4 prefix length")
        peer = _usable_wan_ipv4(row.get("address"))
        network = (
            None
            if "POINTOPOINT" in link["flags"] or "address" in row
            else IPv4Network((local, prefix), strict=False)
        )
        assignments.append(
            {
                "local": str(local),
                "subnet": str(network) if network is not None else None,
                "netmask": str(network.netmask) if network is not None else None,
                "peer": f"{peer}/{prefix}" if peer is not None else None,
            }
        )
    return assignments


async def _read_wan_ipv4_subnet() -> tuple[str | None, list[_WanIPv4Assignment]]:
    from ...core.config import _WAN_INTERFACE_NAME_RE, read_interface_roles

    roles = await asyncio.to_thread(read_interface_roles)
    if roles.get("IFACE_DETECT_STATUS") != "ok":
        raise ValueError("WAN roles could not be verified")
    interface = roles.get("WAN_L3_IFACE") or roles.get("WAN_IFACE")
    if not interface:
        return None, []
    if not _WAN_INTERFACE_NAME_RE.fullmatch(interface):
        raise ValueError("Invalid WAN interface")
    links = await read_command_json_rows(
        ["ip", "-j", "-4", "address", "show", "dev", interface]
    )
    if (
        len(links) != 1
        or links[0].get("ifname") != interface
        or roles != await asyncio.to_thread(read_interface_roles)
    ):
        raise ValueError("WAN interface could not be confirmed")
    return interface, _wan_ipv4_assignments(links[0])


async def wan_ipv4_subnet_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    sample = await optional_read(_read_wan_ipv4_subnet(), timeout=0.9)
    details: dict[str, Any] = {}
    if sample is None:
        message = (
            "The live WAN IPv4 subnet could not be read."
            if en
            else "Odczyt bieżącej podsieci IPv4 na WAN jest niedostępny."
        )
    else:
        interface, assignments = sample
        details = {"wan_interface": interface, "assignments": assignments}
        if interface is None:
            message = (
                "The router has no WAN interface."
                if en
                else "Router nie ma interfejsu WAN."
            )
        elif not assignments:
            message = (
                f"WAN ({interface}) has no usable IPv4 assignment."
                if en
                else f"WAN ({interface}) nie ma użytecznego adresu IPv4."
            )
        else:
            lines = [f"WAN IPv4 ({interface})"]
            for assignment in assignments:
                local, subnet, netmask, peer = (
                    assignment["local"],
                    assignment["subnet"],
                    assignment["netmask"],
                    assignment["peer"],
                )
                if subnet:
                    description = (
                        f"subnet {subnet}, mask {netmask}"
                        if en
                        else f"podsieć {subnet}, maska {netmask}"
                    )
                else:
                    description = (
                        f"point-to-point peer {peer or 'unavailable'}"
                        if en
                        else f"drugi koniec łącza punkt–punkt {peer or 'niedostępny'}"
                    )
                lines.append(f"{local} — {description}.")
            message = "\n".join(lines)
    return ExecutionResult(
        action="get_wan_ipv4_subnet",
        success=sample is not None,
        message=message,
        speech_text=message,
        details=details,
    )


class _UplinkReading(TypedDict):
    interface: str | None
    state: Literal["assigned", "unassigned", "no_role", "unavailable"]
    ipv4: list[str] | None


def _read_wan_uplink_ipv4s() -> dict[str, _UplinkReading] | None:
    from ...core.config import _WAN_INTERFACE_NAME_RE, read_interface_roles

    roles = read_interface_roles()
    status = roles.get("IFACE_DETECT_STATUS")
    active = roles.get("WAN_L3_IFACE") or roles.get("WAN_IFACE", "")
    standby = roles.get("STANDBY_WAN_L3_IFACE") or roles.get("STANDBY_WAN_IFACE", "")
    if not status or (active and active == standby):
        return None
    observed: dict[str, _UplinkReading] = {}
    for role, name in (("active", active), ("standby", standby)):
        if _WAN_INTERFACE_NAME_RE.fullmatch(name):
            addresses = _interface_ipv4s(name)
            observed[role] = {
                "interface": name,
                "state": (
                    "unavailable"
                    if addresses is None
                    else "assigned" if addresses else "unassigned"
                ),
                "ipv4": (
                    [str(address) for address in addresses]
                    if addresses is not None
                    else None
                ),
            }
        else:
            observed[role] = {
                "interface": None,
                "state": "no_role" if not name and status == "ok" else "unavailable",
                "ipv4": None,
            }
    return observed if roles == read_interface_roles() else None


async def wan_uplink_addresses_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    readings = await optional_read(
        asyncio.to_thread(_read_wan_uplink_ipv4s), timeout=0.8
    )
    if readings is None:
        message = (
            "The current WAN uplink roles are unavailable."
            if en
            else "Bieżące role łączy WAN są niedostępne."
        )
    else:
        lines = []
        labels = {
            "active": ("Łącze aktywne", "Active uplink"),
            "standby": ("Łącze w rezerwie", "Standby uplink"),
        }
        state_labels = {
            "no_role": ("brak przypisanego interfejsu", "no interface assigned"),
            "unassigned": ("bez adresu IPv4", "no IPv4 address"),
            "unavailable": ("odczyt niedostępny", "reading unavailable"),
        }
        for role, info in readings.items():
            label = labels[role][en]
            interface = f" ({info['interface']})" if info["interface"] else ""
            if addresses := info["ipv4"]:
                description = f"IPv4 {', '.join(addresses[:3])}"
                if len(addresses) > 3:
                    description += (
                        f" ({len(addresses)} total)"
                        if en
                        else f" (łącznie {len(addresses)})"
                    )
            else:
                description = state_labels[info["state"]][en]
            lines.append(f"{label}{interface} — {description}.")
        message = "\n".join(lines)
    return ExecutionResult(
        success=bool(
            readings
            and any(info["state"] != "unavailable" for info in readings.values())
        ),
        action="get_wan_uplink_addresses",
        message=message,
        speech_text=message,
        details=readings or {},
    )


def _wan_port_link(
    port: Port | None, en: bool
) -> tuple[dict[str, int | str | None], str]:
    speed = port.speed_mbps if port and port.carrier is True else None
    duplex = port.duplex if port and port.carrier is True else None
    mtu = port.mtu if port else None
    speed = speed if speed is not None and speed > 0 else None
    duplex = duplex if duplex in {"full", "half"} else None
    mtu = mtu if mtu is not None and mtu > 0 else None
    details = {"speed_mbps": speed, "duplex": duplex, "mtu": mtu}
    unknown = "unavailable" if en else "brak odczytu"
    speed_label = f"{speed} Mb/s" if speed is not None else unknown
    duplex_label = {"full": ("pełny", "full"), "half": ("półdupleks", "half")}
    duplex_text = duplex_label[duplex][en] if duplex is not None else unknown
    mtu_label = f"{mtu} B" if mtu is not None else unknown
    line = (
        f"Physical port link speed — {speed_label}. Duplex — {duplex_text}. "
        f"Physical port MTU — {mtu_label}."
        if en
        else f"Prędkość łącza na porcie — {speed_label}. Dupleks — {duplex_text}. "
        f"MTU portu fizycznego — {mtu_label}."
    )
    return details, line


async def wan_connection_snapshot(language: str) -> ExecutionResult:
    from ...network.ports import service, wan_config

    config, wired, ipv4 = await asyncio.gather(
        optional_read(asyncio.to_thread(wan_config.read_config), timeout=0.8),
        optional_read(service.snapshot(), timeout=0.8),
        optional_read(asyncio.to_thread(_read_local_wan_ipv4s), timeout=0.8),
    )
    ports, roles, pins = wired if wired is not None else ([], {}, {})
    physical = roles.get("WAN_IFACE") or None
    port = next((candidate for candidate in ports if candidate.name == physical), None)
    carrier = port.carrier if port is not None else None
    configured_interface = roles.get("WAN_L3_IFACE") or physical
    observed_interface, addresses = ipv4 if ipv4 is not None else (None, None)
    wan = configured_interface or observed_interface
    has_ipv4 = (
        bool(addresses)
        if wan and observed_interface == wan and addresses is not None
        else None
    )
    en = language == "en"
    lines = []
    if config is not None:
        mode = {
            "pppoe": ("PPPoE", "PPPoE"),
            "dhcp": ("DHCP", "DHCP"),
            "static": ("statyczny IPv4", "static IPv4"),
        }[config.mode][en]
        lines.append(
            f"Saved WAN mode — {mode}." if en else f"Zapisany tryb WAN — {mode}."
        )
        if config.vlan_id is not None:
            lines.append(
                f"Configured WAN VLAN — {config.vlan_id}."
                if en
                else f"Zapisany VLAN WAN — {config.vlan_id}."
            )
    else:
        lines.append(
            "WAN settings are unavailable." if en else "Ustawienia WAN są niedostępne."
        )
    if physical:
        label = {
            True: ("sygnał na łączu", "link detected"),
            False: ("brak sygnału na łączu", "no link detected"),
            None: ("stan łącza nieznany", "link state unknown"),
        }[carrier][en]
        lines.append(
            f"WAN port {physical} — {label}."
            if en
            else f"Port WAN {physical} — {label}."
        )
    port_link, port_line = _wan_port_link(port, en)
    lines.append(port_line)
    if wan:
        address_label = {
            True: ("ma przypisany adres IPv4", "has an IPv4 address"),
            False: ("nie ma przypisanego adresu IPv4", "has no IPv4 address"),
            None: ("bez aktualnego odczytu IPv4", "has no current IPv4 reading"),
        }[has_ipv4][en]
        lines.append(
            f"WAN interface {wan} — {address_label}."
            if en
            else f"Interfejs WAN {wan} — {address_label}."
        )
    unapproved = service.wan_unapproved(roles, pins) if physical else None
    if unapproved:
        unapproved = await optional_read(
            asyncio.to_thread(service.household_active), timeout=0.2
        )
    if unapproved:
        lines.append(
            "The WAN port is awaiting approval in the admin panel."
            if en
            else "Port WAN czeka na zatwierdzenie w panelu administratora."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_wan_connection_status",
        success=(
            config is not None
            or carrier is not None
            or has_ipv4 is not None
            or port_link["mtu"] is not None
        ),
        message=message,
        speech_text=message,
        details={
            "configured_mode": config.mode if config else None,
            "configured_vlan_id": config.vlan_id if config else None,
            "physical_interface": physical,
            "carrier": carrier,
            "physical_link": port_link,
            "wan_interface": wan,
            "ipv4_assigned": has_ipv4,
            "wan_port_requires_approval": unapproved,
        },
    )


async def egress_ipv4_snapshot(language: str) -> ExecutionResult:
    return await _egress_address_snapshot(language, 4)


async def egress_ipv6_snapshot(language: str) -> ExecutionResult:
    return await _egress_address_snapshot(language, 6)


async def _egress_address_snapshot(
    language: str, version: Literal[4, 6]
) -> ExecutionResult:
    from ...monitoring.internet_connectivity import (
        observe_external_ipv4,
        observe_external_ipv6,
    )

    operation = "get_egress_ipv6" if version == 6 else "get_egress_ipv4"
    probe = observe_external_ipv6 if version == 6 else observe_external_ipv4
    address = await optional_read(probe(), timeout=1.6)
    if address is None:
        message = (
            f"The router's public IPv{version} could not be confirmed by the external check."
            if language == "en"
            else f"Pomiar zewnętrzny nie potwierdził publicznego adresu IPv{version} routera."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )

    en = language == "en"
    message = (
        f"Public IPv{version} observed by ipify for the router's HTTPS connection — {address}."
        if en
        else f"Publiczny IPv{version} widziany przez ipify dla połączenia HTTPS routera — {address}."
    )
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            f"egress_ipv{version}": str(address),
            "observed_at": datetime.now(UTC).isoformat(),
            "observer": "ipify",
        },
    )


async def public_ipv4_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    sampled = await optional_read(asyncio.to_thread(_read_local_wan_ipv4s), timeout=0.8)
    interface, addresses = sampled if sampled is not None else (None, None)
    if not interface or not addresses:
        message = (
            "WAN IPv4 readings are unavailable."
            if en
            else "Brak dostępnego odczytu IPv4 interfejsu WAN."
        )
        return ExecutionResult(
            action="get_public_ipv4",
            success=False,
            message=message,
            speech_text=message,
        )

    public = [
        str(address)
        for address in addresses
        if address.is_global and not address.is_reserved
    ]
    shared = [str(address) for address in addresses if address in _SHARED_IPV4]
    if public:
        listed = ", ".join(public[:3])
        message = (
            f"Public IPv4 on WAN ({interface}) — {listed}."
            if en
            else f"Publiczne IPv4 na WAN ({interface}) — {listed}."
        )
        if len(public) > 3:
            message += (
                f" Total public assignments: {len(public)}."
                if en
                else f" Łącznie przydzielono publicznych adresów: {len(public)}."
            )
    else:
        example = shared[0] if shared else str(addresses[0])
        message = (
            f"WAN ({interface}) has non-public IPv4, including {example}."
            if en
            else f"Interfejs WAN ({interface}) ma adres IPv4 z puli niepublicznej, np. {example}."
        )
        if shared:
            message += (
                " The example belongs to shared address space used for CGNAT."
                if en
                else " Podany adres należy do puli współdzielonej używanej przy CGNAT."
            )
    message += (
        " IPv4 seen by external services remains unverified."
        if en
        else " Adres IPv4 widziany przez usługi w internecie pozostaje niezweryfikowany."
    )
    return ExecutionResult(
        action="get_public_ipv4",
        success=True,
        message=message,
        speech_text=message,
        details={
            "wan_interface": interface,
            "public_wan_ipv4": public,
            "shared_wan_ipv4": shared,
            "egress_ipv4_confirmed": False,
        },
    )


async def _read_local_wan_ipv6s() -> tuple[str | None, list[IPv6Address]]:
    from ...core.config import resolve_wan_interface_optional

    interface = await asyncio.to_thread(resolve_wan_interface_optional)
    if not interface:
        return None, []
    links = await read_command_json_rows(
        ["ip", "-j", "-6", "address", "show", "dev", interface]
    )
    if (
        len(links) != 1
        or links[0]["ifname"] != interface
        or await asyncio.to_thread(resolve_wan_interface_optional) != interface
    ):
        raise ValueError("WAN IPv6 read returned an unexpected interface")
    addresses = set()
    for row in links[0].get("addr_info", []):
        if (
            row.get("family") != "inet6"
            or row.get("scope") not in {"global", "link"}
            or row.get("tentative")
            or row.get("dadfailed")
            or row.get("valid_life_time") == 0
        ):
            continue
        address = IPv6Address(row["local"])
        if not (address.is_unspecified or address.is_loopback or address.is_multicast):
            addresses.add(address)
    return interface, sorted(addresses)


async def wan_ipv6_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    sample = await optional_read(_read_local_wan_ipv6s(), timeout=0.9)
    details: dict[str, Any] = {}
    if sample is None:
        message = (
            "WAN IPv6 readings are unavailable."
            if en
            else "Odczyt IPv6 z WAN jest niedostępny."
        )
    elif not sample[0]:
        message = (
            "The router has no WAN interface."
            if en
            else "Router nie ma interfejsu WAN."
        )
    else:
        interface, addresses = sample
        non_link_local = [
            str(address) for address in addresses if not address.is_link_local
        ]
        local = [str(address) for address in addresses if address.is_link_local]
        details = {
            "wan_interface": interface,
            "wan_ipv6": non_link_local,
            "wan_link_local_ipv6": local,
        }
        if non_link_local:
            listed = ", ".join(non_link_local)
            message = (
                f"IPv6 on WAN ({interface}) — {listed}."
                if en
                else f"IPv6 na WAN ({interface}) — {listed}."
            )
        elif local:
            listed = ", ".join(local)
            message = (
                f"WAN ({interface}) has only link-local IPv6 addresses — {listed}."
                if en
                else f"WAN ({interface}) ma tylko adresy IPv6 lokalne dla łącza — {listed}."
            )
        else:
            message = (
                f"No usable IPv6 addresses on WAN ({interface})."
                if en
                else f"Interfejs WAN ({interface}) nie ma dostępnych adresów IPv6."
            )
    return ExecutionResult(
        action="get_wan_ipv6_address",
        success=sample is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def ipv6_delegation_snapshot(language: str) -> ExecutionResult:
    from ...core.config import get_config, resolve_wan_interface_optional
    from ...network.ipv6_ce import delegation_status
    from .routing_status import read_wan_gateway_for_interface

    config = get_config().network
    interface = await optional_read(
        asyncio.to_thread(resolve_wan_interface_optional), timeout=0.3
    )
    gateway = (
        await optional_read(read_wan_gateway_for_interface(interface, 6), timeout=1.6)
        if interface
        else None
    )
    requested = config.IPV6_ENABLED and config.IPV6_MODE == "routed-pd"
    if interface and interface != await optional_read(
        asyncio.to_thread(resolve_wan_interface_optional), timeout=0.3
    ):
        interface, gateway = None, None
    route = gateway["route_present"] if gateway is not None else None
    prefixes = delegation_status(interface) if requested and interface else None
    en = language == "en"
    if not requested:
        delegation = (
            "The router is configured to run without IPv6 prefix delegation."
            if en
            else "Delegowanie prefiksów IPv6 jest wyłączone w ustawieniach routera."
        )
    elif prefixes is None:
        delegation = (
            "A current delegation observation for the LAN zones is unavailable."
            if en
            else "Brak aktualnego odczytu delegowanych prefiksów dla stref LAN."
        )
    else:
        count = prefixes["valid_lan_prefixes"]
        delegation = (
            f"Valid /64 prefixes in LAN zones, as observed by the delegation service — {count}."
            if en
            else f"Ważne prefiksy /64 w strefach LAN według usługi delegowania — {count}."
        )
    route_text = {
        True: (
            "W głównej tablicy jest ogólna trasa domyślna IPv6 przez WAN.",
            "The main table has a general IPv6 default route via WAN.",
        ),
        False: (
            "W głównej tablicy brak ogólnej trasy domyślnej IPv6 przez WAN.",
            "The main table has no general IPv6 default route via WAN.",
        ),
        None: (
            "Odczyt trasy domyślnej IPv6 jest niedostępny.",
            "The IPv6 default route reading is unavailable.",
        ),
    }[route][en]
    message = f"{delegation} {route_text}"
    return ExecutionResult(
        action="get_ipv6_delegation_status",
        success=True,
        message=message,
        speech_text=message,
        details={
            "ipv6_enabled": config.IPV6_ENABLED,
            "ipv6_mode": config.IPV6_MODE,
            "wan_interface": interface,
            "wan_default_ipv6_route": route,
            "delegation": prefixes,
        },
    )


_STATUS_MESSAGES = {
    "online": (
        "Ostatni pomiar potwierdza dostęp do internetu.",
        "The latest check confirmed internet access.",
    ),
    "offline": (
        "Ostatni pomiar nie potwierdził dostępu do internetu.",
        "The latest check could not reach the internet.",
    ),
    "degraded": (
        "Ostatni pomiar wykazał ograniczony dostęp do internetu.",
        "The latest check found limited internet connectivity.",
    ),
    "unknown": (
        "Aktualny stan internetu jest niedostępny.",
        "The current internet status is unavailable.",
    ),
}


def _internet_verdict(panel: dict) -> str:
    verdict = panel.get("status")
    if (
        panel.get("_stale", True)
        or panel.get("unavailable")
        or not isinstance(verdict, str)
        or verdict not in _STATUS_MESSAGES
    ):
        return "unknown"
    return verdict


async def network_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _get_system_value
    from ..pwa import get_device_stats_panel, get_panel_or_placeholder

    timeout = _get_system_value("DASHBOARD_PANEL_INLINE_TIMEOUT_SEC", 5.0, float)
    internet, gateway, devices = await asyncio.gather(
        asyncio.wait_for(get_panel_or_placeholder("internet_connectivity"), timeout),
        asyncio.wait_for(get_panel_or_placeholder("router_status"), timeout),
        asyncio.wait_for(get_device_stats_panel(), timeout),
        return_exceptions=True,
    )
    panel = internet if isinstance(internet, dict) else {}
    en = language == "en"
    verdict = _internet_verdict(panel)
    speech = _STATUS_MESSAGES[verdict][en]
    details: dict[str, Any] = {"status": verdict}
    lines = [speech]
    if verdict != "unknown":
        checks = []
        for key, label in (("dns_ok", "DNS"), ("https_ok", "HTTPS")):
            value = panel.get(key)
            if isinstance(value, bool):
                details[key] = value
                result = ("failed" if en else "błąd") if not value else "OK"
                checks.append(f"{label}: {result}")
        if checks:
            lines.append(" · ".join(checks))
    age = panel.get("_age_seconds")
    if isinstance(age, int):
        details["measurement_age_seconds"] = age
        lines.append(
            f"Last measurement: {age} s ago" if en else f"Ostatni pomiar: {age} s temu"
        )
    if gateway in ("online", "offline"):
        details["gateway_status"] = gateway
        lines.append(
            (
                "Upstream gateway: reachable"
                if gateway == "online"
                else "Upstream gateway: no ping reply"
            )
            if en
            else (
                "Brama WAN: odpowiada"
                if gateway == "online"
                else "Brama WAN: brak odpowiedzi na ping"
            )
        )
    if isinstance(devices, dict):
        online, total = devices.get("online_devices"), devices.get("total_devices")
        if isinstance(online, int) and isinstance(total, int):
            details.update(online_devices=online, total_devices=total)
            lines.append(
                f"LAN devices online: {online} of {total}"
                if en
                else f"Urządzenia w sieci online: {online} z {total}"
            )
    return ExecutionResult(
        success=verdict != "unknown"
        or "gateway_status" in details
        or "online_devices" in details,
        action=VoiceAction.GET_STATUS.value,
        message="\n".join(lines),
        speech_text=speech,
        details=details,
    )


class VoiceDispatcher:

    async def dispatch(
        self, cmd: ParsedVoiceCommand, admin_username: str, *, language: str = "pl"
    ) -> ExecutionResult:
        if cmd.action is not VoiceAction.GET_STATUS:
            await self._safe_log_audit(
                "action_unavailable",
                admin_username,
                {"requested_action": cmd.action.value},
            )
            message = (
                "Zmiany ustawień wykonaj w odpowiedniej sekcji panelu administracyjnego."
                if language == "pl"
                else "Use the relevant section of the admin panel to change these settings."
            )
            if cmd.action is VoiceAction.MOVE_DEVICE_ZONE and cmd.target and cmd.zone:
                message = (
                    f"Rozpoznano zmianę strefy urządzenia „{cmd.target}” na „{cmd.zone}”. "
                    "Wykonywanie tej operacji przez asystenta nie jest jeszcze włączone. Użyj sekcji Urządzenia w panelu."
                    if language == "pl"
                    else f"Recognized: move device “{cmd.target}” to “{cmd.zone}”. "
                    "This action is not enabled in the assistant yet. Use Devices in the admin panel."
                )
            return ExecutionResult(
                success=False,
                action=cmd.action.value,
                message=message,
                speech_text=message,
                target=cmd.target,
                details={"recognized": True, "supported": False, "zone": cmd.zone},
            )

        from ..pwa import get_panel_or_placeholder

        panel = await get_panel_or_placeholder("internet_connectivity")
        verdict = _internet_verdict(panel)
        message = _STATUS_MESSAGES[verdict][language == "en"]
        return ExecutionResult(
            success=verdict != "unknown",
            action=cmd.action.value,
            message=message,
            speech_text=message,
            details={"status": verdict},
        )

    async def _safe_log_audit(
        self, action: str, admin: str, details: dict[str, Any]
    ) -> None:
        try:
            await audit_logger.log_event(
                event_type=f"voice_{action}",
                username=admin,
                details=details,
                severity="INFO",
            )
        except Exception as exc:
            logger.warning("Voice audit write failed: %s", type(exc).__name__)
