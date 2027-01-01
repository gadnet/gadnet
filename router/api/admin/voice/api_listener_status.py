import asyncio
from ipaddress import IPv4Address, IPv6Address, ip_address

from ...browser.listener import browser_api_port, running_browser_api_port
from ...core.config import MAIN_HTTPS_PORT, get_config, resolve_wan_interface_optional
from ...network.tcp_observation import process_tcp_listeners
from .dispatcher import ExecutionResult, _read_local_wan_ipv4s, _read_local_wan_ipv6s
from .status_sources import optional_read


def _request_port(request) -> int:
    if request is not None:
        server = request.scope.get("server")
        if isinstance(server, (tuple, list)) and len(server) == 2:
            port = server[1]
            if type(port) is int and 1 <= port <= 65535:
                return port
    return MAIN_HTTPS_PORT


def _listener_details(
    ports: dict[int, set[str]], configured_port: int | None, port: int | None
) -> dict:
    addresses = sorted(ports.get(port, ())) if port is not None else []
    return {
        "configured_port": configured_port,
        "listening_port": port if addresses else None,
        "addresses": addresses,
        "wildcard_families": sorted(
            {
                address.version
                for value in addresses
                if (address := ip_address(value)).is_unspecified
            }
        ),
    }


def _listener_line(name: str, details: dict, en: bool) -> str:
    port = details["listening_port"]
    configured = details["configured_port"]
    configured_label = (
        f"{'configured port' if en else 'port w konfiguracji'} {configured}"
        if configured is not None
        else (
            "configured port unavailable" if en else "brak odczytu portu z konfiguracji"
        )
    )
    if port is None:
        state = "no running listener observed" if en else "brak potwierdzonego nasłuchu"
        return f"{name} — {state} ({configured_label})."
    shown = []
    for value in details["addresses"]:
        address = ip_address(value)
        if address.is_unspecified:
            scope = "all" if en else "wszystkie adresy"
            shown.append(f"{scope} IPv{address.version} ({value})")
        else:
            shown.append(value)
    scope_note = f" ({configured_label})" if port != configured else ""
    return f"{name} — port {port}, {', '.join(shown)}{scope_note}."


async def _observe_listeners() -> dict[int, set[str]] | None:
    return await optional_read(asyncio.to_thread(process_tcp_listeners), timeout=0.8)


def _household_details(listeners: dict[int, set[str]]) -> dict:
    try:
        household_port = browser_api_port()
    except (TypeError, ValueError):
        household_port = None
    return _listener_details(listeners, household_port, running_browser_api_port())


async def observe_household_listener() -> dict | None:
    listeners = await _observe_listeners()
    return _household_details(listeners) if listeners is not None else None


async def api_listener_snapshot(language: str, request=None) -> ExecutionResult:
    en = language == "en"
    operation = "get_api_listener_status"
    listeners = await _observe_listeners()
    if listeners is None:
        message = (
            "The API listeners are unavailable for inspection."
            if en
            else "Odczyt nasłuchów API jest niedostępny."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    admin = _listener_details(listeners, MAIN_HTTPS_PORT, _request_port(request))
    household = _household_details(listeners)
    configured_host = str(get_config().network.API_HOST)
    lines = [
        (
            f"Configured API bind address — {configured_host}."
            if en
            else f"Adres nasłuchu API w konfiguracji — {configured_host}."
        ),
        _listener_line("Admin panel" if en else "Panel administratora", admin, en),
        _listener_line("Household API" if en else "API domowników", household, en),
        (
            "Reachability from a client requires a separate check."
            if en
            else "Osiągalność z urządzenia wymaga osobnego sprawdzenia."
        ),
    ]
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            "configured_host": configured_host,
            "admin": admin,
            "household": household,
        },
    )


_WAN_BINDING_LABELS = {
    "binding_observed": (
        "zaobserwowano pasujący adres nasłuchu",
        "a matching listener address was observed",
    ),
    "no_binding": (
        "nie zaobserwowano nasłuchu na adresach WAN",
        "no binding observed on WAN addresses",
    ),
    "no_wan_address": ("nie zaobserwowano adresu WAN", "no WAN address observed"),
    "dual_stack_unconfirmed": (
        "wpływ nasłuchu IPv6 na IPv4 jest nieustalony",
        "IPv4 coverage from the IPv6 listener is unknown",
    ),
    "unavailable": ("odczyt adresu WAN niedostępny", "WAN address read unavailable"),
}


def _wan_binding(
    addresses: set[IPv4Address | IPv6Address] | None,
    bindings: set[IPv4Address | IPv6Address],
    family: int,
) -> dict:
    matches: set[IPv4Address | IPv6Address] = set()
    if addresses is None:
        state = "unavailable"
    elif not addresses:
        state = "no_wan_address"
    else:
        for binding in bindings:
            mapped = binding.ipv4_mapped if isinstance(binding, IPv6Address) else None
            if (
                binding.version == family
                and (binding.is_unspecified or binding in addresses)
            ) or (family == 4 and mapped is not None and mapped in addresses):
                matches.add(binding)
        if matches:
            state = "binding_observed"
        elif family == 4 and IPv6Address("::") in bindings:
            state = "dual_stack_unconfirmed"
        else:
            state = "no_binding"
    return {
        "state": state,
        "wan_address_count": len(addresses) if addresses is not None else None,
        "matched_bindings": sorted(map(str, matches)),
    }


async def admin_wan_listener_snapshot(
    language: str, request=None, *, include_scope_note: bool = True
) -> ExecutionResult:
    operation = "get_admin_wan_listener_status"
    en = language == "en"
    interface = await optional_read(
        asyncio.to_thread(resolve_wan_interface_optional), timeout=0.25
    )
    if not interface:
        message = (
            "The active WAN interface could not be established."
            if en
            else "Nie udało się ustalić aktywnego interfejsu WAN."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    listeners, ipv4, ipv6 = await asyncio.gather(
        _observe_listeners(),
        optional_read(asyncio.to_thread(_read_local_wan_ipv4s), timeout=0.8),
        optional_read(_read_local_wan_ipv6s(), timeout=0.8),
    )
    after = await optional_read(
        asyncio.to_thread(resolve_wan_interface_optional), timeout=0.25
    )
    if (
        listeners is None
        or after != interface
        or any(
            reading is not None and reading[0] != interface for reading in (ipv4, ipv6)
        )
    ):
        message = (
            "A consistent WAN listener read is unavailable."
            if en
            else "Brak spójnego odczytu nasłuchu i interfejsu WAN."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )

    port = _request_port(request)
    bindings = {ip_address(address) for address in listeners.get(port, ())}
    families = {
        f"ipv{family}": _wan_binding(
            set(reading[1]) if reading is not None and reading[1] is not None else None,
            bindings,
            family,
        )
        for family, reading in ((4, ipv4), (6, ipv6))
    }
    heading = (
        f"Admin panel listener check for TCP port {port} and active WAN interface {interface}."
        if en
        else f"Sprawdzenie nasłuchu panelu administratora, port TCP {port} i aktywny interfejs WAN {interface}."
    )
    lines = [heading]
    for family, evidence in families.items():
        lines.append(
            f"{family.replace('ipv', 'IPv')} — {_WAN_BINDING_LABELS[evidence['state']][en]}."
        )
    if include_scope_note:
        lines.append(
            "Reachability from outside depends on the firewall and the upstream connection."
            if en
            else "Osiągalność z zewnątrz zależy od zapory i połączenia z operatorem."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action=operation,
        success=any(
            evidence["state"] != "unavailable" for evidence in families.values()
        ),
        message=message,
        speech_text=message,
        details={
            "wan_interface": interface,
            "admin_tcp_port": port,
            "families": families,
            "external_reachability_verified": False,
        },
    )
