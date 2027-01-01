import asyncio
from ipaddress import ip_address
from typing import TYPE_CHECKING, Literal

from .dispatcher import ExecutionResult
from .status_sources import optional_read

if TYPE_CHECKING:
    from ...network.dns_filter.dns_protocol_models import DNSProtocolSettings


async def _saved_settings() -> tuple["DNSProtocolSettings", str]:
    from ...core.config import get_config
    from ...core.database import db
    from ...network.dns_filter.dns_protocol_manager import dns_protocol_manager
    from ...network.dns_filter.dns_protocol_models import DNSProtocolSettings

    (record,) = await db.mget_primary([dns_protocol_manager.REDIS_KEY])
    if record is not None:
        return DNSProtocolSettings.model_validate(record), "redis"
    config = get_config().dns
    return (
        DNSProtocolSettings(
            doh_server_enabled=config.DOH_ENABLED,
            doh_server_port=config.DOH_SERVER_PORT,
            doh_server_endpoint=config.DOH_SERVER_ENDPOINT,
            doq_server_enabled=config.DOQ_ENABLED,
            doq_server_port=config.DOQ_SERVER_PORT,
        ),
        "system_conf",
    )


def _generated_listener(protocol: Literal["DoH", "DoQ"]) -> bool:
    from ...network.dns_filter.dns_protocol_manager import _get_conf_paths

    _, _, doh_path, doq_path, _ = _get_conf_paths()
    path, directive = (
        (doh_path, "https-port:") if protocol == "DoH" else (doq_path, "quic-port:")
    )
    try:
        with path.open(encoding="utf-8") as stream:
            return any(line.lstrip().startswith(directive) for line in stream)
    except FileNotFoundError:
        return False


async def _listening_addresses(
    port: int, *, transport: Literal["TCP", "UDP"]
) -> set[str]:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    flag, expected_state = ("-t", "LISTEN") if transport == "TCP" else ("-u", "UNCONN")
    code, stdout, _ = await run_command_with_timeout(
        ["/sbin/ss", "-H", "-l", flag, "-n", f"sport = :{port}"],
        timeout=0.8,
        quiet_timeout=True,
    )
    if code:
        raise OSError(f"Could not read local {transport} sockets")
    addresses = set()
    for row in stdout.decode().splitlines():
        state, _, _, local, *_ = row.split()
        address, _, local_port = local.rpartition(":")
        if state != expected_state or int(local_port) != port:
            raise ValueError("Unexpected listener observation")
        addresses.add("*" if address == "*" else str(ip_address(address.strip("[]"))))
    return addresses


async def encrypted_dns_status_snapshot(
    language: str, *, protocol: Literal["DoH", "DoQ"]
) -> ExecutionResult:
    from ...network.dns_filter.encrypted_dns_zones import (
        build_listener_plan,
        load_zone_net_info,
        unbound_supports_doq_server,
    )

    en = language == "en"
    is_doh = protocol == "DoH"
    operation = "get_doh_status" if is_doh else "get_doq_status"
    transport: Literal["TCP", "UDP"] = "TCP" if is_doh else "UDP"
    saved, generated = await asyncio.gather(
        optional_read(_saved_settings(), timeout=0.5),
        optional_read(asyncio.to_thread(_generated_listener, protocol), timeout=0.5),
    )
    if saved is None:
        message = (
            f"The saved {protocol} configuration is unavailable."
            if en
            else f"Odczyt zapisanej konfiguracji {protocol} jest niedostępny."
        )
        return ExecutionResult(
            success=False, action=operation, message=message, speech_text=message
        )
    settings, source = saved
    zones = settings.doh_server_zones if is_doh else settings.doq_server_zones
    port = settings.doh_server_port if is_doh else settings.doq_server_port
    details: dict = {
        "configured_zones": zones,
        "configuration_source": source,
        "generated_listener": generated,
    }
    notes = []
    if not is_doh:
        details["unbound_doq_supported"] = await optional_read(
            asyncio.to_thread(unbound_supports_doq_server), timeout=0.5
        )
    if details.get("unbound_doq_supported") is False:
        notes.append(
            "The installed Unbound does not report DoQ support."
            if en
            else "Zainstalowany Unbound nie zgłasza obsługi DoQ."
        )
    if not zones:
        message = (
            f"{protocol} is disabled for all client zones in the saved settings."
            if en
            else f"W zapisanych ustawieniach {protocol} jest wyłączony we wszystkich strefach klientów."
        )
        if generated is True:
            message += (
                f" The generated configuration still contains a {protocol} listener."
                if en
                else f" Wygenerowana konfiguracja wciąż zawiera nasłuch {protocol}."
            )
        message = " ".join([message, *notes])
        return ExecutionResult(
            success=True,
            action=operation,
            message=message,
            speech_text=message,
            details=details,
        )
    zones_info, listening = await asyncio.gather(
        optional_read(load_zone_net_info(), timeout=0.6),
        optional_read(_listening_addresses(port, transport=transport), timeout=0.9),
    )
    plan = (
        build_listener_plan(zones, zone_info=zones_info)
        if zones_info is not None
        else None
    )
    expected = plan.listen_ips if plan is not None else None
    matched = (
        sorted(set(expected) & listening)
        if expected is not None and listening is not None
        else None
    )
    details.update(
        configured_port=port,
        planned_addresses=expected,
    )
    details[f"matching_{transport.lower()}_addresses"] = matched
    if is_doh:
        details["configured_endpoint"] = settings.doh_server_endpoint
    lines = [
        (
            f"{protocol} is configured for {len(zones)} client zones on {transport} port {port}."
            if en
            else f"{protocol} skonfigurowano dla {len(zones)} stref klientów na porcie {transport} {port}."
        )
    ]
    lines.extend(notes)
    if generated is False:
        lines.append(
            f"The generated configuration has no {protocol} listener."
            if en
            else f"W wygenerowanej konfiguracji brak nasłuchu {protocol}."
        )
    if matched is None:
        lines.append(
            f"Matching {transport} sockets could not be inspected."
            if en
            else f"Nie udało się sprawdzić gniazd {transport} na planowanych adresach."
        )
    else:
        lines.append(
            f"Matching {transport} bind addresses: {len(matched)} of {len(expected or [])} planned."
            if en
            else f"Gniazda {transport} wykryto na {len(matched)} z {len(expected or [])} planowanych adresów."
        )
    exchange = "HTTPS" if is_doh else "QUIC"
    lines.append(
        f"A DNS query over {exchange} from the client verifies the service and its reachability."
        if en
        else f"Zapytanie DNS przez {exchange} z urządzenia klienta sprawdza usługę i jej osiągalność."
    )
    message = " ".join(lines)
    return ExecutionResult(
        success=True,
        action=operation,
        message=message,
        speech_text=message,
        details=details,
    )
