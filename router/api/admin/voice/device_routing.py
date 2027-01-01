import asyncio
from collections import defaultdict
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address
from typing import NamedTuple

from ...network.connection_rule_scope import canonical_mac, read_ipv6_neighbor_entries
from ...network.ipv6_policy import zone_prefixes
from .assistant_models import RouteLookupSelectors
from .device_network_state import dns_lease_evidence
from .routing_status import describe_kernel_route_fields, read_kernel_route
from .status_sources import optional_read


class _IngressRead(NamedTuple):
    ingress: tuple[IPv4Address | IPv6Address, str] | None
    message: str = ""
    choices: tuple[str, ...] = ()


async def _device_ingress(mac: str) -> tuple[IPv4Address, str] | None:
    from ...network.zones.bridge_zone import lease_interface
    from ...network.zones.manager import zone_manager

    service = zone_manager.device_service
    if not mac or service is None:
        return None
    lease, recorded_bridge, (zone_id, assignment) = await asyncio.gather(
        dns_lease_evidence(mac),
        lease_interface(mac),
        service.find_active_device_by_mac(mac),
    )
    if lease is None or not recorded_bridge or zone_id is None or assignment is None:
        return None
    zone = zone_manager.zones.get(zone_id)
    if (
        zone is None
        or zone.bridge_name != recorded_bridge
        or await zone_manager.get_zone_for_ip(lease.ip) != zone_id
    ):
        return None
    return IPv4Address(lease.ip), recorded_bridge


async def _device_ipv6_ingresses(mac: str) -> dict[IPv6Address, str]:
    from ...network.zones.manager import zone_manager

    service = zone_manager.device_service
    if not mac or service is None:
        return {}
    entries, (zone_id, assignment) = await asyncio.gather(
        read_ipv6_neighbor_entries(), service.find_active_device_by_mac(mac)
    )
    if entries is None or zone_id is None or assignment is None:
        return {}
    zone = zone_manager.zones.get(zone_id)
    if zone is None or not zone.bridge_name:
        return {}
    prefixes = tuple(IPv6Network(prefix) for prefix in zone_prefixes(zone))
    owners: dict[IPv6Address, set[str]] = defaultdict(set)
    for record in entries:
        if record.interface != zone.bridge_name:
            continue
        address = IPv6Address(record.address)
        if not address.is_link_local and any(address in prefix for prefix in prefixes):
            owners[address].add(record.mac)
    identifier = canonical_mac(mac)
    return {
        address: zone.bridge_name
        for address, address_owners in owners.items()
        if address_owners == {identifier}
    }


async def _select_device_ingress(
    mac: str,
    destination: IPv4Address | IPv6Address,
    requested: IPv4Address | IPv6Address | None,
    language: str,
) -> _IngressRead:
    en = language == "en"
    if destination.version == 4:
        ingress = await optional_read(_device_ingress(mac), timeout=1.5)
        if ingress is not None and (requested is None or ingress[0] == requested):
            return _IngressRead(ingress)
        if requested is not None:
            return _IngressRead(
                None,
                (
                    "The requested IPv4 source does not match a confirmed lease and input bridge."
                    if en
                    else "Podany adres źródłowy IPv4 nie pasuje do potwierdzonej dzierżawy i mostu wejściowego."
                ),
            )
        return _IngressRead(
            None,
            (
                "The current IPv4 lease and input bridge could not be confirmed."
                if en
                else "Nie udało się potwierdzić bieżącej dzierżawy IPv4 i mostu wejściowego."
            ),
        )
    candidates = await optional_read(_device_ipv6_ingresses(mac), timeout=1.5) or {}
    if isinstance(requested, IPv6Address) and requested in candidates:
        return _IngressRead((requested, candidates[requested]))
    if requested is None and len(candidates) == 1:
        return _IngressRead(next(iter(candidates.items())))
    if requested is None and candidates:
        choices = tuple(str(address) for address in sorted(candidates)[:4])
        options = ", ".join(choices)
        return _IngressRead(
            None,
            (
                f"Several IPv6 source addresses are visible. Reply with one address, such as {options}."
                if en
                else f"Widać kilka adresów źródłowych IPv6. Odpowiedz jednym adresem, np. {options}."
            ),
            choices,
        )
    return _IngressRead(
        None,
        (
            "No matching IPv6 source and input bridge were confirmed in the LAN neighbour cache."
            if en
            else "W pamięci sąsiadów LAN nie udało się potwierdzić pasującego adresu IPv6 i mostu wejściowego."
        ),
    )


async def device_route_preview(
    name: str,
    mac: str,
    target: str | None,
    language: str,
    *,
    source_ip: str | None = None,
    selectors: RouteLookupSelectors | None = None,
) -> dict:
    en = language == "en"
    try:
        destination = ip_address(target or "")
        if isinstance(destination, IPv6Address) and (
            destination.scope_id
            or destination.is_link_local
            or destination.is_multicast
            or destination.is_unspecified
            or destination.is_loopback
            or destination.ipv4_mapped is not None
        ):
            raise ValueError
    except ValueError:
        message = (
            "Specify one destination IPv4 address or one routable unicast IPv6 address."
            if en
            else "Podaj jeden docelowy adres IPv4 lub jeden routowalny adres IPv6 unicast."
        )
        return {"success": False, "message": f"{name}. {message}", "data": {}}
    try:
        requested = ip_address(source_ip) if source_ip is not None else None
        if requested is not None and (
            requested.version != destination.version
            or (isinstance(requested, IPv6Address) and requested.scope_id)
        ):
            raise ValueError
    except ValueError:
        message = (
            "Specify a source IP address in the same family as the destination."
            if en
            else "Podaj adres źródłowy w tej samej wersji IP co adres docelowy."
        )
        return {"success": False, "message": f"{name}. {message}", "data": {}}
    evidence = await _select_device_ingress(mac, destination, requested, language)
    if evidence.ingress is None:
        return {
            "success": False,
            "message": f"{name}. {evidence.message}",
            "data": (
                {"source_choices": list(evidence.choices)} if evidence.choices else {}
            ),
        }

    route = await read_kernel_route(
        destination, ingress=evidence.ingress, selectors=selectors
    )
    if route is None:
        message = (
            f"The kernel did not provide a usable route from the device to {destination}."
            if en
            else f"Jądro nie zwróciło czytelnej trasy od urządzenia do {destination}."
        )
        return {"success": False, "message": f"{name}. {message}", "data": {}}
    route_type = route["route_type"]
    statement = (
        f"Kernel route preview to {destination}, type {route_type}."
        if en
        else f"Podgląd trasy w jądrze do {destination}, typ {route_type}."
    )
    if destination.version == 6:
        statement += (
            " IPv6 source from the LAN neighbour cache."
            if en
            else "Adres źródłowy IPv6 pochodzi z pamięci sąsiadów LAN."
        )
    data: dict = route
    if selectors is not None:
        fields = []
        if selectors.mark is not None:
            fields.append(
                f"mark {selectors.mark:#x}" if en else f"oznaczenie {selectors.mark:#x}"
            )
        if selectors.protocol:
            fields.append(selectors.protocol.upper())
        if selectors.source_port is not None:
            fields.append(
                f"source port {selectors.source_port}"
                if en
                else f"port źródłowy {selectors.source_port}"
            )
        if selectors.destination_port is not None:
            fields.append(
                f"destination port {selectors.destination_port}"
                if en
                else f"port docelowy {selectors.destination_port}"
            )
        label = "Lookup inputs" if en else "Podane parametry"
        statement += f" {label} — {', '.join(fields)}."
        data = {**route, "lookup_selectors": selectors.model_dump(exclude_none=True)}
    scope = (
        "Firewall rules and connectivity require a separate check."
        if en
        else "Zapora i łączność wymagają osobnego sprawdzenia."
    )
    message = (
        f"{name}. {statement} {describe_kernel_route_fields(route, language)} {scope}"
    )
    return {"success": True, "message": message, "data": data}
