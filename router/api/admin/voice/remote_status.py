import asyncio
import re
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_runtime_record

_WIREGUARD_MAINTENANCE_PATH = Path("/run/gadnet-wireguard-maintain/status")
_WIREGUARD_MAINTENANCE_RECORD = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (unconfigured|idle|pending|rolled_back|failed)\n"
)
_WIREGUARD_MAINTENANCE_OUTCOMES = {
    "unconfigured": (
        "brak zapisanej konfiguracji serwera",
        "no saved server configuration",
    ),
    "idle": (
        "brak zmiany oczekującej na potwierdzenie",
        "no change awaiting confirmation",
    ),
    "pending": (
        "zmiana nadal czekała na potwierdzenie",
        "a change was still awaiting confirmation",
    ),
    "rolled_back": (
        "cofnięto niepotwierdzoną zmianę",
        "an unconfirmed change was rolled back",
    ),
    "failed": ("kontrola nie powiodła się", "the check failed"),
}

_DDNS_STATES = {
    "pending": ("oczekuje na zapisany wynik", "waiting for a recorded result"),
    "updated": ("dostawca przyjął aktualizację", "the provider accepted the update"),
    "wan_error": ("odczyt WAN nie powiódł się", "WAN address check failed"),
    "public_ip_required": (
        "nie znaleziono jednego publicznego IPv4 na WAN",
        "no single public WAN IPv4 address was found",
    ),
    "provider_error": (
        "aktualizacja u dostawcy nie powiodła się",
        "provider update failed",
    ),
    "failed": ("aktualizacja nie powiodła się", "update failed"),
}
_VPN_CLIENT_STATES = {
    "disabled": ("wyłączony", "disabled"),
    "degraded": (
        "konfiguracja lokalna nie przeszła weryfikacji",
        "local configuration did not pass verification",
    ),
    "connected": (
        "ostatnie uzgodnienie tunelu jest aktualne",
        "recent tunnel handshake",
    ),
    "waiting_for_handshake": (
        "brak aktualnego uzgodnienia tunelu",
        "no recent tunnel handshake",
    ),
}
_GRANT_STATES = {
    "eligible": ("kwalifikuje się", "eligible"),
    "suspended": ("wstrzymany", "suspended"),
    "server_disabled": ("serwer wyłączony", "server disabled"),
    "unverified": ("stan nieustalony", "unverified"),
}
_FORWARDING_STATES = {
    "installed": (
        "para reguł przekazywania w zaporze",
        "forwarding rule pair installed",
    ),
    "missing": ("brak pasującej pary reguł", "no matching rule pair"),
    "unverified": ("odczyt reguł niedostępny", "rule observation unavailable"),
}
_HANDSHAKE_STATES = {
    "recent": (
        "uzgodnienie w ostatnich 3 minutach",
        "handshake within the last 3 minutes",
    ),
    "older": ("starsze uzgodnienie", "older handshake"),
    "never": ("brak zapisanego uzgodnienia", "no recorded handshake"),
    "not_loaded": (
        "klienta nie ma w bieżącym interfejsie",
        "peer missing from the current interface",
    ),
    "unavailable": (
        "odczyt uzgodnienia niedostępny",
        "handshake observation unavailable",
    ),
}


def _reply(operation: str, lines: list[str], details: dict) -> ExecutionResult:
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def ddns_snapshot(language: str) -> ExecutionResult:
    from ...network.remote_access import ddns

    en = language == "en"
    info = await optional_read(ddns.status())
    if info is None:
        message = "DDNS status is unavailable." if en else "Stan DDNS jest niedostępny."
        return _reply("get_ddns_status", [message], {})
    enabled = info["config"]["enabled"]
    if not enabled:
        message = (
            "DDNS is disabled in settings."
            if en
            else "DDNS jest wyłączony w ustawieniach."
        )
        return _reply("get_ddns_status", [message], {"enabled": False})
    record = info["status"]
    state = record.get("state") if isinstance(record, dict) else None
    if not isinstance(state, str) or state not in _DDNS_STATES:
        message = (
            "DDNS is enabled, but the last recorded result is unavailable."
            if en
            else "DDNS jest włączony, ale wynik ostatniej aktualizacji jest niedostępny."
        )
        return _reply("get_ddns_status", [message], {"enabled": True})
    lines = [
        "DDNS is enabled in settings." if en else "DDNS jest włączony w ustawieniach.",
        (
            f"Last recorded result — {_DDNS_STATES[state][en]}."
            if en
            else f"Ostatni zapisany stan — {_DDNS_STATES[state][en]}."
        ),
    ]
    details = {"enabled": True, "last_result": state}
    at = record.get("updated_at" if state == "updated" else "checked_at")
    now = int(time.time())
    if type(at) is int and 0 < at <= now:
        age = now - at
        details["last_result_age_seconds"] = age
        lines.append(f"Result age — {age} s." if en else f"Wiek wyniku — {age} s.")
    return _reply("get_ddns_status", lines, details)


async def wireguard_maintenance_snapshot(language: str) -> ExecutionResult:
    operation = "get_wireguard_maintenance_status"
    en = language == "en"
    record = await optional_read(
        asyncio.to_thread(
            read_runtime_record,
            _WIREGUARD_MAINTENANCE_PATH,
            _WIREGUARD_MAINTENANCE_RECORD,
        ),
        timeout=0.8,
    )
    now = time.time()
    if record is None or not CLOCK_SANITY_FLOOR.timestamp() <= int(record[1]) <= now:
        message = (
            "The last scheduled WireGuard server rollback check is unavailable."
            if en
            else "Brak wyniku ostatniej planowej kontroli cofania zmian serwera WireGuard."
        )
        return _reply(operation, [message], {})
    stamp = int(record[1])
    age = int(now - stamp)
    outcome = record[2].decode("ascii")
    label = _WIREGUARD_MAINTENANCE_OUTCOMES[outcome][en]
    older = age >= 180
    lines = [
        (
            f"Last scheduled WireGuard server rollback check, {age} s ago — {label}."
            if en
            else f"Ostatnia planowa kontrola cofania zmian serwera WireGuard, {age} s temu — {label}."
        )
    ]
    if older:
        lines.append(
            "The record is at least three minutes old."
            if en
            else "Zapis ma co najmniej trzy minuty."
        )
    return _reply(
        operation,
        lines,
        {
            "recorded_at": datetime.fromtimestamp(stamp, UTC).isoformat(),
            "age_seconds": age,
            "outcome": outcome,
            "older_than_expected": older,
        },
    )


async def wireguard_server_snapshot(language: str) -> ExecutionResult:
    from ...network.remote_access import service

    server = await optional_read(service.call("server_observe", timeout=3.0))
    return _wireguard_role_snapshot("inbound", server, language)


async def wireguard_role_snapshots(language: str) -> dict[str, ExecutionResult]:
    from ...network.wireguard import service

    observations = (
        await optional_read(service.call("observe_tunnels", timeout=3.0), timeout=None)
        or {}
    )
    return {
        "inbound": _wireguard_role_snapshot(
            "inbound", observations.get("server"), language
        ),
        "outbound": _wireguard_role_snapshot(
            "outbound", observations.get("client"), language
        ),
    }


async def wireguard_snapshot(
    language: str, *, outbound_only: bool = False
) -> ExecutionResult:
    from ...network.wireguard import service

    if outbound_only:
        client = await optional_read(
            service.call("observe_client", timeout=3.0), timeout=None
        )
        return _wireguard_role_snapshot("outbound", client, language)
    roles = await wireguard_role_snapshots(language)
    server, client_snapshot = roles["inbound"], roles["outbound"]
    return _reply(
        "get_wireguard_status",
        [server.message, client_snapshot.message],
        {**server.details, **client_snapshot.details},
    )


def _wireguard_role_snapshot(
    direction: str, observation: dict | None, language: str
) -> ExecutionResult:
    details: dict = {}
    render = (
        _wireguard_server_lines if direction == "inbound" else _wireguard_client_lines
    )
    lines = render(observation, details, language == "en")
    return _reply("get_wireguard_status", lines, details)


def _wireguard_server_lines(server: dict | None, details: dict, en: bool) -> list[str]:
    if server is None:
        return [
            (
                "Inbound WireGuard server status is unavailable."
                if en
                else "Stan serwera WireGuard jest niedostępny."
            )
        ]
    enabled, operational = server["enabled"], server["operational"]
    details["server"] = {
        "enabled": enabled,
        "operational": operational,
        "pending_change": server["pending"],
    }
    labels = {
        "disabled": ("wyłączony", "disabled"),
        "up": ("lokalny interfejs działa", "local interface is up"),
        "unknown": (
            "brak potwierdzenia działania lokalnego interfejsu",
            "local interface not confirmed up",
        ),
    }
    label = labels["disabled" if not enabled else "up" if operational else "unknown"][
        en
    ]
    lines = [f"{'Inbound WireGuard server' if en else 'Serwer WireGuard'} — {label}."]
    if server["pending"]:
        lines.append(
            "A server change is pending."
            if en
            else "Zmiana konfiguracji serwera jest w toku."
        )
    return lines


def _wireguard_client_lines(client: dict | None, details: dict, en: bool) -> list[str]:
    state = client.get("state") if isinstance(client, dict) else None
    observation = (
        client.get("handshake_state", "unavailable")
        if isinstance(client, dict)
        else "unavailable"
    )
    lines = []
    if state in _VPN_CLIENT_STATES:
        details["client"] = {"state": state}
        if state != "waiting_for_handshake" or observation != "unavailable":
            lines.append(
                f"{'Outbound WireGuard client' if en else 'Klient WireGuard'} — {_VPN_CLIENT_STATES[state][en]}."
            )
    else:
        lines.append(
            "Outbound WireGuard client status is unavailable."
            if en
            else "Stan klienta WireGuard jest niedostępny."
        )
    if isinstance(client, dict) and state in _VPN_CLIENT_STATES and state != "disabled":
        handshake = observation
        age = client.get("last_handshake_age_seconds")
        if (
            isinstance(handshake, str)
            and handshake in {"recent", "older"}
            and type(age) is int
            and age >= 0
        ):
            details["client"].update(
                handshake_state=handshake, last_handshake_age_seconds=age
            )
            lines.append(
                f"Last outbound handshake: {age} s ago."
                if en
                else f"Ostatnie uzgodnienie tunelu wychodzącego było {age} s temu."
            )
        else:
            handshake = (
                "never" if handshake == "never" and age is None else "unavailable"
            )
            details["client"]["handshake_state"] = handshake
            label = _HANDSHAKE_STATES[handshake][en]
            lines.append(
                f"{'Outbound WireGuard handshake' if en else 'Uzgodnienie tunelu wychodzącego WireGuard'} — {label}."
            )
    return lines


async def vpn_handshake_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.remote_access import service

    operation = "get_vpn_handshake_status"
    en = language == "en"
    result = await optional_read(
        service.call("server_read_handshakes", {"target": target}, timeout=2.0)
    )
    state = result.get("state") if result is not None else "unavailable"
    if state == "disabled":
        message = "The VPN server is disabled." if en else "Serwer VPN jest wyłączony."
        return _reply(operation, [message], {"state": state})
    client = result.get("client") if result is not None else None
    if client and state in _HANDSHAKE_STATES and result is not None:
        lines = [f"{client} — {_HANDSHAKE_STATES[state][en]}."]
        age = result["last_handshake_age_seconds"]
        details = {"client": client, "state": state, "last_handshake_age_seconds": age}
        if age is not None:
            lines.append(
                f"Last handshake: {age} s ago."
                if en
                else f"Ostatnie uzgodnienie było {age} s temu."
            )
        return _reply(operation, lines, details)
    if state == "observed" and result is not None:
        count = result["client_count"]
        counts = result["counts"]
        lines = [
            (
                f"Configured VPN clients: {count}."
                if en
                else f"Skonfigurowani klienci VPN: {count}."
            )
        ]
        if count:
            lines.append(
                f"Handshakes within the last 3 minutes: {counts.get('recent', 0)}."
                if en
                else f"Uzgodnienia w ostatnich 3 minutach: {counts.get('recent', 0)}."
            )
            lines.extend(
                f"{label[en].capitalize()}: {counts[key]}."
                for key, label in _HANDSHAKE_STATES.items()
                if key != "recent" and key in counts
            )
        return _reply(
            operation, lines, {"state": state, "client_count": count, "counts": counts}
        )
    messages = {
        "ambiguous": (
            "Kilku klientów VPN ma tę nazwę. Sprawdź klientów VPN w panelu.",
            "Several VPN clients share that name. Check VPN clients in the panel.",
        ),
        "unknown_client": (
            "Brak klienta VPN o tej nazwie.",
            "No VPN client has that name.",
        ),
        "unavailable": (
            "Odczyt uzgodnień VPN jest niedostępny.",
            "VPN handshake observation is unavailable.",
        ),
    }
    return _reply(operation, [messages.get(state, messages["unavailable"])[en]], {})


async def vpn_client_access_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.remote_access import forwarding_observation, service
    from ...network.remote_access.models import ServerPlan, peer_name_key

    en = language == "en"
    operation = "get_vpn_client_access"
    unavailable = (
        "VPN client settings are unavailable."
        if en
        else "Ustawienia klientów VPN są niedostępne."
    )
    result = await optional_read(service.call("server_read_plan", timeout=1.5))
    if result is None:
        return _reply(operation, [unavailable], {})
    try:
        plan = ServerPlan.model_validate(result.get("plan"))
    except ValueError:
        return _reply(operation, [unavailable], {})

    peers = plan.peers
    if target is not None:
        peers = [
            peer for peer in peers if peer_name_key(peer.name) == peer_name_key(target)
        ]
        if len(peers) != 1:
            if peers:
                message = (
                    "Several VPN clients share that name. Check VPN clients in the panel."
                    if en
                    else "Kilku klientów VPN ma tę nazwę. Sprawdź klientów VPN w panelu."
                )
            else:
                message = (
                    "No VPN client has that name."
                    if en
                    else "Brak klienta VPN o tej nazwie."
                )
            return _reply(operation, [message], {})

    enabled = plan.settings.enabled
    grants = [(peer.address, grant) for peer in peers for grant in peer.grants]
    live = forwarding = None
    if enabled and grants:
        live, forwarding = await asyncio.gather(
            optional_read(service.snapshot(fresh=True), timeout=1.5),
            optional_read(forwarding_observation.installed_forwarding(), timeout=0.8),
        )
    devices = (
        {row["device_mac"]: row for row in live.candidates} if live is not None else {}
    )
    states = [service.grant_state(enabled, grant, devices, live) for _, grant in grants]
    forwarding_states = []
    for (peer_ip, grant), state in zip(grants, states, strict=True):
        observation = None
        if state == "eligible":
            address = service.grant_address(grant, devices, live)
            if forwarding is None or address is None:
                observation = "unverified"
            elif (peer_ip, address, grant.protocol, grant.port) in forwarding.services:
                observation = "installed"
            else:
                observation = "missing"
        forwarding_states.append(observation)
    counts = dict(Counter(states))
    details: dict = {
        "server_enabled": enabled,
        "client_count": len(peers),
        "grant_counts": counts,
    }
    lines = [
        (
            f"Configured VPN clients: {len(peers)}."
            if en
            else f"Skonfigurowani klienci VPN: {len(peers)}."
        )
    ]
    if target is not None:
        name = peers[0].name
        services = []
        lines = [
            f"{name} — {'configured services' if en else 'skonfigurowane usługi'}: {len(grants)}."
        ]
        for (_, grant), state, observed in zip(
            grants, states, forwarding_states, strict=True
        ):
            device = devices.get(grant.device_mac, {}).get("label")
            protocol = grant.protocol
            service_label = f"{protocol.upper()}/{grant.port}"
            if device:
                service_label = f"{device} {service_label}"
            description = _GRANT_STATES[state][en]
            row = {
                "device": device,
                "protocol": protocol,
                "port": grant.port,
                "state": state,
            }
            if observed:
                row["forwarding_rules"] = observed
                description += f", {_FORWARDING_STATES[observed][en]}"
            lines.append(f"{service_label} — {description}.")
            services.append(row)
        details.update(client=name, services=services)
    if not enabled:
        lines.append(
            "The VPN server is disabled." if en else "Serwer VPN jest wyłączony."
        )
    elif grants:
        forwarding_counts = dict(Counter(filter(None, forwarding_states)))
        if target is None:
            lines.extend(
                f"{_GRANT_STATES[state][en].capitalize()}: {count}."
                for state, count in counts.items()
            )
            lines.extend(
                f"{_FORWARDING_STATES[state][en].capitalize()}: {count}."
                for state, count in forwarding_counts.items()
            )
        if forwarding is not None:
            details["forwarding_backend"] = forwarding.backend
            details["forwarding_dispatch"] = forwarding.dispatch
            if not forwarding.dispatch:
                lines.append(
                    "The standard WireGuard forwarding jump is missing or out of order."
                    if en
                    else "Brakuje standardowego przejścia do reguł WireGuard lub jest ono w złej kolejności."
                )
        details["forwarding_rule_counts"] = forwarding_counts
        lines.append(
            "Installed rules have a time limit. Service reachability is unverified."
            if en
            else "Zainstalowane reguły mają limit czasu. Osiągalność usług pozostaje niezweryfikowana."
        )
    if result.get("pending") is True:
        details["pending_change"] = True
        lines.append(
            "A VPN change is pending." if en else "Zmiana konfiguracji VPN jest w toku."
        )
    return _reply(operation, lines, details)


async def browser_relay_snapshot(language: str) -> ExecutionResult:
    from ...browser.remote_config import get_settings
    from ...browser.remote_connector import STATE

    en = language == "en"
    settings = await optional_read(get_settings())
    if settings is None:
        message = (
            "Browser relay status is unavailable."
            if en
            else "Stan przekaźnika GADNET Browser jest niedostępny."
        )
        return _reply("get_browser_relay_status", [message], {})
    enabled, connected = settings.requested_enabled, STATE["connected"] is True
    lines = [
        (
            (
                "Browser relay is enabled in settings."
                if enabled
                else "Browser relay is disabled in settings."
            )
            if en
            else (
                "Przekaźnik GADNET Browser jest włączony w ustawieniach."
                if enabled
                else "Przekaźnik GADNET Browser jest wyłączony w ustawieniach."
            )
        ),
        (
            (
                "The relay connection is established."
                if connected
                else "The relay connection is not established."
            )
            if en
            else (
                "Połączenie z przekaźnikiem jest zestawione."
                if connected
                else "Połączenie z przekaźnikiem nie jest zestawione."
            )
        ),
    ]
    return _reply(
        "get_browser_relay_status", lines, {"enabled": enabled, "connected": connected}
    )
