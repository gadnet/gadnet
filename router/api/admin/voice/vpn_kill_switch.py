import asyncio

from ...core.database import get_db
from ...monitoring.admin_readiness import read_startup_snapshot
from ...network.packet_router import get_packet_router
from ...network.routing.vpn_policy import (
    has_prohibit_default,
    has_vpn_default,
    plain_vpn_route,
    route_type,
    saved_switches,
    selector_matches,
    wireguard_state,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_command_json_rows

_BLOCKING_TYPES = {"prohibit", "unreachable", "blackhole"}


def _earlier_rules(rules: list[dict], selector: dict, table_id: int) -> int:
    priority = selector["priority"]
    return sum(
        isinstance(row.get("priority"), int)
        and row["priority"] <= priority
        and not (row["priority"] == 0 and str(row.get("table")) == "255")
        and not selector_matches(row, selector, table_id)
        for row in rules
    )


def _interface(egress: dict, selector: dict) -> str | None:
    interface = egress.get("interface") or str(
        selector.get("description", "")
    ).removeprefix("VPN kill-switch policy rule for ")
    return interface if isinstance(interface, str) and interface else None


def _switch_evidence(
    table: str,
    table_id: int,
    egress: dict,
    fallback: dict,
    selector: dict,
    rules: list[dict] | None,
    routes: list[dict] | None,
    links: list[dict] | None,
) -> dict:
    interface = _interface(egress, selector)
    lookup = None
    competing = None
    if rules is not None and selector.get("enabled") is True:
        lookup = sum(selector_matches(row, selector, table_id) for row in rules)
        if lookup == 1:
            competing = _earlier_rules(rules, selector, table_id)
    fallback_active = egress_active = other_routes = None
    if routes is not None:
        table_routes = [
            row for row in routes if str(row.get("table", "254")) == str(table_id)
        ]
        fallback_active = fallback.get("route_type") == "prohibit" and (
            has_prohibit_default(table_routes, fallback.get("metric"))
        )
        egress_active = egress.get("route_type") == "static" and has_vpn_default(
            table_routes, interface, egress.get("metric"), egress.get("gateway")
        )
        other_routes = sum(
            route_type(row) not in _BLOCKING_TYPES
            and not plain_vpn_route(row, interface)
            for row in table_routes
        )
    saved_metrics = (egress.get("metric"), fallback.get("metric"))
    ranked = (
        all(isinstance(value, int) for value in saved_metrics)
        and saved_metrics[0] < saved_metrics[1]
    )
    return {
        "table": table,
        "interface": interface,
        "selector_saved": selector.get("enabled") is True,
        "selector_matches": lookup,
        "earlier_or_equal_rules": competing,
        "prohibit_default": fallback_active,
        "vpn_default": egress_active,
        "other_nonblocking_routes": other_routes,
        "vpn_preferred_over_fallback": (
            ranked if egress_active and fallback_active else None
        ),
        "link": wireguard_state(interface, links),
    }


def _switch_message(row: dict, en: bool) -> str:
    unknown = "unavailable" if en else "brak odczytu"
    yes_no = ("absent", "installed") if en else ("brak", "obecna")
    prohibit = row["prohibit_default"]
    egress = row["vpn_default"]
    rules = row["selector_matches"]
    scope = (
        ("no saved selector" if en else "brak zapisanej reguły")
        if not row["selector_saved"]
        else (rules if rules is not None else unknown)
    )
    heading = (
        f"IPv4 table {row['table']}. Matching selection rules: {scope}. "
        f"Saved prohibit fallback: {unknown if prohibit is None else yes_no[prohibit]}. "
        f"VPN default: {unknown if egress is None else yes_no[egress]}."
        if en
        else f"Tablica IPv4 {row['table']}. Zgodne reguły wyboru tablicy: {scope}. "
        f"Zapisana trasa awaryjna prohibit: {unknown if prohibit is None else yes_no[prohibit]}. "
        f"Trasa domyślna przez VPN: {unknown if egress is None else yes_no[egress]}."
    )
    link = {
        "wireguard_up": (
            "WireGuard interface is up.",
            "Interfejs WireGuard jest podniesiony.",
        ),
        "wireguard_down": (
            "WireGuard interface is down.",
            "Interfejs WireGuard jest wyłączony.",
        ),
        "other_kind": (
            "The interface is a different type.",
            "Interfejs jest innego typu.",
        ),
        "absent": ("The interface is absent.", "Brak interfejsu w jądrze."),
    }.get(row["link"])
    if link:
        heading += " " + link[not en]
    if row["earlier_or_equal_rules"]:
        heading += (
            " Earlier or equal-priority rules may change route selection."
            if en
            else " Wcześniejsze reguły lub reguły o tym samym priorytecie mogą zmienić wybór trasy."
        )
    if row["other_nonblocking_routes"]:
        heading += (
            " This table contains other non-blocking routes outside the expected VPN interface."
            if en
            else " Tablica zawiera inne trasy poza oczekiwanym interfejsem VPN."
        )
    if row["vpn_preferred_over_fallback"] is False:
        heading += (
            " The fallback has priority over the VPN route or shares its priority."
            if en
            else " Trasa awaryjna ma taki sam lub wyższy priorytet niż trasa VPN."
        )
    return heading


async def _read_outbound() -> dict:
    from ...network.wireguard import service

    return await service.call("reconcile_state", timeout=2.0)


async def _outbound_protection() -> dict | None:
    evidence = await _read_outbound()
    if not isinstance(evidence, dict):
        return None
    if evidence.get("inactive") is True:
        return {"enabled": False}
    config, state = evidence.get("config"), evidence.get("status")
    if not isinstance(config, dict) or type(config.get("enabled")) is not bool:
        return None
    if not config["enabled"]:
        return {"enabled": False}
    if not isinstance(state, dict):
        return {"enabled": True}
    return {
        "enabled": True,
        **{
            field: state[field]
            for field in ("firewall_verified", "routing_verified", "tunnel_verified")
            if type(state.get(field)) is bool
        },
        "ipv6_blocked": state.get("ipv6") == "blocked",
    }


def _outbound_device_scope(evidence: dict, mac: str) -> str:
    config = evidence.get("config")
    if evidence.get("inactive") is True or (
        isinstance(config, dict) and config.get("enabled") is False
    ):
        return "disabled"
    if not isinstance(config, dict) or config.get("enabled") is not True:
        return "unavailable"
    if config.get("scope") == "all":
        return "included"
    selected = evidence.get("protected_devices")
    if config.get("scope") == "selected" and isinstance(selected, list):
        return "included" if mac in selected else "excluded"
    return "unavailable"


_DEVICE_SCOPE_LABELS = {
    "disabled": (
        "Klient WireGuard routera jest wyłączony.",
        "The router’s outbound WireGuard client is disabled.",
    ),
    "excluded": (
        "Urządzenie jest poza zapisanym zakresem klienta WireGuard routera.",
        "The device is outside the saved scope of the router’s outbound WireGuard client.",
    ),
    "unavailable": (
        "Nie udało się potwierdzić zakresu klienta WireGuard routera dla tego urządzenia.",
        "The router could not confirm the outbound WireGuard scope for this device.",
    ),
}


async def device_vpn_protection_snapshot(name: str, mac: str, language: str) -> dict:
    from ...infrastructure.logging.audit_entities import normalize_mac

    en = language == "en"
    identity = normalize_mac(mac)
    evidence = await optional_read(_read_outbound(), timeout=2.2) if identity else None
    scope = (
        _outbound_device_scope(evidence, identity)
        if isinstance(evidence, dict) and identity
        else "unavailable"
    )
    details: dict = {"scope": scope, "basis": "outbound_wireguard"}
    if scope != "included":
        message = _DEVICE_SCOPE_LABELS[scope][en]
        return {
            "success": scope != "unavailable",
            "message": f"{name}. {message}",
            "data": details,
        }

    state = evidence.get("status", {}) if isinstance(evidence, dict) else {}
    if not isinstance(state, dict):
        state = {}
    firewall = state.get("firewall_verified") is True
    ipv4 = firewall and state.get("routing_verified") is True
    ipv6 = firewall and state.get("ipv6") == "blocked"
    details.update(ipv4_guard_verified=ipv4, ipv6_egress_block_verified=ipv6)
    if en:
        message = (
            "The device is in the scope of the router’s outbound WireGuard client. "
            f"IPv4 kill switch {'verified' if ipv4 else 'unconfirmed'}. "
            f"IPv6 internet egress block {'verified' if ipv6 else 'unconfirmed'}. "
            "This check reads router rules and sends no device traffic."
        )
    else:
        message = (
            "Urządzenie jest w zakresie klienta WireGuard routera. "
            f"Blokada awaryjna IPv4: {'potwierdzona' if ipv4 else 'niepotwierdzona'}. "
            f"Blokada wyjścia IPv6 do internetu: {'potwierdzona' if ipv6 else 'niepotwierdzona'}. "
            "Sprawdzenie odczytuje reguły routera i nie wysyła ruchu z urządzenia."
        )
    return {"success": True, "message": f"{name}. {message}", "data": details}


def _outbound_message(info: dict | None, en: bool) -> str:
    if info is None:
        return (
            "Outbound WireGuard protection is unavailable."
            if en
            else "Odczyt ochrony klienta WireGuard jest niedostępny."
        )
    if not info["enabled"]:
        return (
            "The outbound WireGuard client is disabled."
            if en
            else "Klient WireGuard routera jest wyłączony."
        )
    lines = ["Outbound WireGuard client." if en else "Klient WireGuard routera."]
    states = (
        ("firewall_verified", "Firewall protection", "Ochrona zapory"),
        ("routing_verified", "Routing policy", "Polityka routingu"),
        ("tunnel_verified", "Tunnel configuration", "Konfiguracja tunelu"),
    )
    labels = (
        {True: "verified", False: "unconfirmed", None: "unavailable"}
        if en
        else {True: "potwierdzono", False: "brak potwierdzenia", None: "brak odczytu"}
    )
    lines.extend(
        f"{english if en else polish} — {labels[info.get(key)]}."
        for key, english, polish in states
    )
    if info.get("ipv6_blocked"):
        lines.append(
            "The client policy blocks IPv6." if en else "Polityka klienta blokuje IPv6."
        )
    return " ".join(lines)


def _startup_replay_message(en: bool) -> tuple[str, dict[str, str]]:
    recorded = read_startup_snapshot()["phases"]
    phases = {}
    labels = (
        ("1.vpn", "Blocking policy", "Reguły blokujące"),
        ("3.vpn", "WireGuard default routes", "Trasy domyślne przez WireGuard"),
    )
    verdicts = {
        "ok": ("verified", "potwierdzono"),
        "failed": ("incomplete", "niepełne odtworzenie"),
        "skipped": ("skipped", "pominięto"),
    }
    lines = []
    for phase, english, polish in labels:
        status = recorded.get(phase, {}).get("status")
        if status in verdicts:
            phases[phase] = status
            lines.append(f"{english if en else polish} — {verdicts[status][not en]}.")
    if lines:
        heading = (
            "Current GADNET service startup after Redis recovery."
            if en
            else "Odtwarzanie przy starcie bieżącej usługi GADNET po odzyskaniu Redisa."
        )
    else:
        heading = (
            "There is no VPN replay record for this GADNET process."
            if en
            else "Brak zapisu odtwarzania VPN dla bieżącego procesu GADNET."
        )
    gate = recorded.get("4.vpn", {}).get("status")
    if gate == "ok":
        phases["4.vpn"] = gate
        scope = (
            "OpenRC recorded an IPv4 forwarding gate before Redis. GADNET verified its release."
            if en
            else "OpenRC zapisał blokadę przekazywania IPv4 przed uruchomieniem Redisa. GADNET potwierdził jej zdjęcie."
        )
    elif gate == "failed":
        phases["4.vpn"] = gate
        scope = (
            "Release of the IPv4 startup forwarding gate is unconfirmed."
            if en
            else "Zdjęcie rozruchowej blokady przekazywania IPv4 pozostaje niepotwierdzone."
        )
    else:
        scope = (
            "Routing Stack protection before Redis is unverified."
            if en
            else "Ochrona w trybie Routing Stack przed uruchomieniem Redisa pozostaje niepotwierdzona."
        )
    return " ".join((heading, *lines, scope)), phases


async def _routing_switch_evidence() -> list[dict] | None:
    tables = get_packet_router().routing_tables
    saved = await optional_read(saved_switches(tables, get_db()), timeout=0.8)
    if saved is None:
        return None
    if not saved:
        return []
    rules, routes, links = await asyncio.gather(
        optional_read(
            read_command_json_rows(["ip", "-N", "-j", "-4", "rule", "show"]),
            timeout=0.9,
        ),
        optional_read(
            read_command_json_rows(
                ["ip", "-N", "-j", "-4", "route", "show", "table", "all"]
            ),
            timeout=0.9,
        ),
        optional_read(
            read_command_json_rows(["ip", "-j", "-d", "link", "show"]), timeout=0.9
        ),
    )
    return [
        _switch_evidence(
            table, tables[table], egress, fallback, selector, rules, routes, links
        )
        for table, egress, fallback, selector in saved
    ]


async def vpn_kill_switch_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    op = "get_vpn_kill_switch"
    evidence, outbound = await asyncio.gather(
        _routing_switch_evidence(),
        optional_read(_outbound_protection(), timeout=2.2),
    )
    details = {}
    if outbound is not None:
        details["wireguard_client"] = outbound
    if evidence is None:
        message = (
            "Saved VPN protection is unavailable."
            if en
            else "Zapis blokady VPN jest niedostępny."
        )
    elif not evidence:
        message = (
            "GADNET has no saved IPv4 VPN kill-switch entries."
            if en
            else "GADNET nie ma zapisanych wpisów blokady awaryjnej VPN dla IPv4."
        )
    else:
        scope = (
            "This check covers IPv4 route selection. Verifying a connection requires a separate traffic test."
            if en
            else "Odczyt obejmuje wybór trasy IPv4. Wynik konkretnego połączenia wymaga osobnej próby ruchu."
        )
        message = "\n".join([*(_switch_message(row, en) for row in evidence), scope])
        details["ipv4_tables"] = evidence
    replay, phases = _startup_replay_message(en)
    if phases:
        details["startup_replay"] = phases
    message = "\n".join([_outbound_message(outbound, en), message, replay])
    return ExecutionResult(
        action=op,
        success=evidence is not None or outbound is not None or bool(phases),
        message=message,
        speech_text=message,
        details=details,
    )
