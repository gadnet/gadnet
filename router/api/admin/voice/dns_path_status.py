import asyncio
import re
import time
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ...core.clock_floor import CLOCK_SANITY_FLOOR
from .device_routing import _device_ingress, _device_ipv6_ingresses
from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_runtime_record

_DNS_WATCHDOG_STATUS = Path("/run/gadnet-dns-watchdog.status")
_DNS_WATCHDOG_INCIDENT = Path("/run/gadnet-dns-watchdog.incident")
_DNS_WATCHDOG_INCIDENT_RECORD = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (fell_back|partial_fail_open) "
    rb"(0|[1-9][0-9]{0,11}) (open|restored|withdrawn|marker_cleared)\n"
)
_DNS_WATCHDOG_RECORD = re.compile(
    rb"1 ([1-9][0-9]{0,11}) (completed|failed) (responded|no_response|not_probed) "
    rb"(responded|no_response|not_probed|disabled) "
    rb"(none|restored|fell_back|partial_fail_open|withdrawn|retarget_failed) (present|absent|unknown)\n"
)
_DNS_PROBE_LABELS = {
    "responded": ("odpowiedź otrzymana", "response received"),
    "no_response": ("bez oczekiwanej odpowiedzi", "no expected response"),
    "not_probed": ("pominięta", "not performed"),
    "disabled": (
        "pominięta, awaryjne resolvery są wyłączone",
        "skipped because fallback resolvers are disabled",
    ),
}
_DNS_WATCHDOG_ACTION_LABELS = {
    "restored": (
        "przywrócono ścieżkę przez filtr DNS",
        "restored the route through the DNS filter",
    ),
    "fell_back": ("przełączono na ścieżkę awaryjną", "switched to the fallback route"),
    "partial_fail_open": (
        "przełączono ścieżkę IPv4, zmiana IPv6 się nie powiodła",
        "switched the IPv4 route, the IPv6 change failed",
    ),
    "withdrawn": ("polityka została wycofana", "the policy was withdrawn"),
    "retarget_failed": (
        "nie potwierdzono pełnej zmiany przekierowania",
        "the redirect change could not be fully confirmed",
    ),
}

_PATH_STATES = {
    "policy_front": (
        "reguły kierują DNS do filtra",
        "the rules direct DNS to the policy filter",
    ),
    "dnsmasq": (
        "reguły kierują DNS do dnsmasq na port 53",
        "the rules direct DNS to dnsmasq on port 53",
    ),
    "mixed": (
        "reguły wskazują różne cele DNS",
        "the rules point to different DNS targets",
    ),
    "no_redirect": (
        "brak standardowego przekierowania DNS",
        "no standard DNS redirect was found",
    ),
    "incomplete": (
        "standardowe reguły DNS są niepełne lub zmienione",
        "the standard DNS rules are incomplete or differ from the expected format",
    ),
    "unavailable": (
        "odczyt reguł DNS jest niedostępny",
        "the DNS rules could not be read",
    ),
}
_DEVICE_PATHS = {
    "ipv4_router": ("IPv4 do routera", "IPv4 to the router"),
    "ipv4_other": ("IPv4 do innych adresów", "IPv4 to other addresses"),
    "ipv6": ("IPv6", "IPv6"),
}


async def dns_watchdog_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_dns_watchdog_status"
    record = await optional_read(
        asyncio.to_thread(
            read_runtime_record, _DNS_WATCHDOG_STATUS, _DNS_WATCHDOG_RECORD
        ),
        timeout=0.8,
    )
    now = time.time()
    if record is None or not CLOCK_SANITY_FLOOR.timestamp() <= int(record[1]) <= now:
        message = (
            "The last DNS watchdog report is unavailable."
            if en
            else "Brak raportu ostatniej kontroli watchdoga DNS."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    timestamp = int(record[1])
    outcome, front, resolver, action, marker = (
        group.decode("ascii") for group in record.groups()[1:]
    )
    age = int(now - timestamp)
    front_label, resolver_label = (
        _DNS_PROBE_LABELS[front][en],
        _DNS_PROBE_LABELS[resolver][en],
    )
    lines = [
        (
            f"Last recorded DNS watchdog run {age} s ago."
            if en
            else f"Ostatnia zapisana kontrola watchdoga DNS {age} s temu."
        ),
        (
            f"Filter probe — {front_label}. Resolver probe — {resolver_label}."
            if en
            else f"Sonda filtra DNS — {front_label}. Sonda resolvera — {resolver_label}."
        ),
    ]
    if action != "none":
        label = _DNS_WATCHDOG_ACTION_LABELS[action][en]
        lines.append(
            f"Recorded action — {label}." if en else f"Zapisane działanie — {label}."
        )
    if marker == "present":
        lines.append(
            "The bypass marker was present."
            if en
            else "Przy kontroli był obecny znacznik ominięcia filtra."
        )
    if outcome == "failed":
        lines.append(
            "The watchdog reported an error."
            if en
            else "Watchdog zakończył przebieg z błędem."
        )
    if age >= 360:
        lines.append(
            "The report is older than expected."
            if en
            else "Raport jest starszy niż oczekiwano."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={
            "recorded_at": datetime.fromtimestamp(timestamp, UTC).isoformat(),
            "age_seconds": age,
            "older_than_expected": age >= 360,
            "outcome": outcome,
            "front_probe": front,
            "resolver_probe": resolver,
            "front_action": action,
            "recorded_bypass_marker": marker,
        },
    )


def _read_watchdog_incident() -> dict:
    try:
        record = read_runtime_record(
            _DNS_WATCHDOG_INCIDENT, _DNS_WATCHDOG_INCIDENT_RECORD
        )
    except FileNotFoundError:
        return {"incident_status": "absent"}
    if record is None:
        raise ValueError("Invalid DNS watchdog incident record")
    started, ended = int(record[1]), int(record[3])
    closure = record[4].decode("ascii")
    now = time.time()
    if (
        not CLOCK_SANITY_FLOOR.timestamp() <= started <= now
        or (ended == 0) != (closure == "open")
        or (ended and not started <= ended <= now)
    ):
        raise ValueError("Invalid DNS watchdog incident timeline")
    return {
        "incident_status": closure,
        "bypass": record[2].decode("ascii"),
        "trigger": "filter_probe_failed_after_restart_attempt",
        "started_at": datetime.fromtimestamp(started, UTC).isoformat(),
        **(
            {
                "ended_at": datetime.fromtimestamp(ended, UTC).isoformat(),
                "recorded_duration_seconds": ended - started,
            }
            if ended
            else {}
        ),
    }


def _incident_stamp(stamp: str) -> str:
    from ...auth.models import WeeklySchedule

    moment = datetime.fromisoformat(stamp)
    try:
        moment = moment.astimezone(ZoneInfo(WeeklySchedule().timezone))
    except (ValueError, ZoneInfoNotFoundError):
        pass
    return moment.strftime("%Y-%m-%d %H:%M:%S %Z")


async def dns_watchdog_incident_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_dns_watchdog_incident"
    data = await optional_read(asyncio.to_thread(_read_watchdog_incident), timeout=0.8)
    if data is None:
        message = (
            "The DNS bypass incident record could not be verified."
            if en
            else "Nie udało się potwierdzić zapisu o ominięciu filtra DNS."
        )
    elif data["incident_status"] == "absent":
        message = (
            "There is no saved DNS bypass incident from this boot."
            if en
            else "Od tego uruchomienia nie ma zapisu o ominięciu filtra DNS."
        )
    else:
        started = _incident_stamp(data["started_at"])
        label = _DNS_WATCHDOG_ACTION_LABELS[data["bypass"]][en]
        trigger = (
            "The filter still failed the watchdog probe after an attempt to restart it."
            if en
            else "Sonda filtra nie powiodła się także po próbie restartu."
        )
        message = f"DNS watchdog — {started}, {label}. {trigger}"
        closure = data["incident_status"]
        ended = _incident_stamp(data["ended_at"]) if "ended_at" in data else None
        if closure == "restored":
            message += (
                f" The watchdog recorded restoration at {ended}."
                if en
                else f" Zapisano przywrócenie filtrowania o {ended}."
            )
        elif closure == "withdrawn":
            message += (
                f" The filtering route was withdrawn at {ended}."
                if en
                else f" Przekierowanie przez filtr wycofano o {ended}."
            )
        elif closure == "marker_cleared":
            message += (
                f" The marker was absent at {ended}. Restoration was unverified."
                if en
                else f" O {ended} znacznika już nie było. Przywrócenie filtrowania jest niepotwierdzone."
            )
        else:
            message += (
                " The record has no confirmed end."
                if en
                else " Brak potwierdzonego zakończenia w zapisie."
            )
        if "recorded_duration_seconds" in data:
            seconds = data["recorded_duration_seconds"]
            message += (
                f" Recorded interval — {seconds} s."
                if en
                else f" Odstęp między zapisami — {seconds} s."
            )
    return ExecutionResult(
        action=operation,
        success=data is not None,
        message=message,
        speech_text=message,
        details=data or {},
    )


async def dns_path_snapshot(language: str) -> ExecutionResult:
    from ...core.config import get_config
    from ...infrastructure.notifications.alert_watch import dns_filter_failed_open
    from ...network.dns_redirect_observation import observe_dns_redirects

    en = language == "en"
    config = get_config()
    enabled = config.dns.DNS_POLICY_FRONT_ENABLED
    live, marker = await asyncio.gather(
        optional_read(
            observe_dns_redirects(
                config.dns.UNBOUND_FRONT_PORT, config.network.ROUTER_IP
            ),
            timeout=1.5,
        ),
        optional_read(asyncio.to_thread(dns_filter_failed_open), timeout=0.3),
    )

    if enabled:
        configured = (
            "The DNS filter is enabled in the settings."
            if en
            else "Filtr DNS jest włączony w ustawieniach."
        )
    else:
        configured = (
            "The DNS filter is disabled in the settings."
            if en
            else "Filtr DNS jest wyłączony w ustawieniach."
        )
    lines = [configured]
    states = live or {}
    for family in ("IPv4", "IPv6"):
        state = states.get(family.lower(), "unavailable")
        prefix = f"For {family}, " if en else f"Dla {family} "
        lines.append(f"{prefix}{_PATH_STATES[state][en]}.")
    if marker:
        lines.append(
            "The DNS watchdog recorded fallback around the policy filter."
            if en
            else "Watchdog DNS odnotował awaryjne ominięcie filtra."
        )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_dns_policy_path",
        success=marker is True
        or any(
            states.get(family, "unavailable") != "unavailable"
            for family in ("ipv4", "ipv6")
        ),
        message=message,
        speech_text=message,
        details={
            "configured_enabled": enabled,
            "backend": states.get("backend"),
            "ipv4": states.get("ipv4", "unavailable"),
            "ipv6": states.get("ipv6", "unavailable"),
            "watchdog_failopen_marker": marker,
        },
    )


async def _device_dns_bridges(
    mac: str,
) -> tuple[tuple[IPv4Address, str] | None, str | None]:
    ipv4, neighbors = await asyncio.gather(
        optional_read(_device_ingress(mac), timeout=1.2),
        optional_read(_device_ipv6_ingresses(mac), timeout=1.2),
    )
    bridges = set((neighbors or {}).values())
    return ipv4, next(iter(bridges)) if len(bridges) == 1 else None


async def _read_device_dns_paths(mac: str) -> dict[str, str]:
    from ...core.config import get_config
    from ...network.dns_redirect_observation import observe_device_dns_redirects

    ipv4, ipv6 = await _device_dns_bridges(mac)
    if ipv4 is None and ipv6 is None:
        return {}
    config = get_config()
    paths = await observe_device_dns_redirects(
        config.dns.UNBOUND_FRONT_PORT,
        config.network.ROUTER_IP,
        ipv4_ingress=ipv4[1] if ipv4 else None,
        ipv6_ingress=ipv6,
    )
    if not paths:
        return {}
    current_ipv4, current_ipv6 = await _device_dns_bridges(mac)
    return {
        scope: value
        for scope, value in paths.items()
        if (scope == "ipv6" and ipv6 == current_ipv6)
        or (scope != "ipv6" and ipv4 == current_ipv4)
    }


async def named_device_dns_path(name: str, mac: str, language: str) -> dict:
    en = language == "en"
    paths = (
        await optional_read(_read_device_dns_paths(mac), timeout=2.5) if mac else None
    )
    lines = [f"{name}."]
    if paths:
        for scope, labels in _DEVICE_PATHS.items():
            path = paths.get(scope)
            label = labels[en]
            state = (
                _PATH_STATES[path][en]
                if path
                else (
                    "ingress evidence unverified"
                    if en
                    else "brak potwierdzenia mostu wejściowego"
                )
            )
            lines.append(f"{label} — {state}.")
    else:
        lines.append(
            "The device's ingress bridge or installed DNS redirects could not be verified."
            if en
            else "Brak potwierdzenia mostu urządzenia lub wgranych przekierowań DNS."
        )
    lines.append(
        "The read covers standard DNS on port 53. DNS traffic from the device requires separate evidence."
        if en
        else "Odczyt dotyczy standardowego DNS na porcie 53. Ruch DNS z urządzenia wymaga osobnego sprawdzenia."
    )
    return {
        "success": bool(
            paths and any(value != "unavailable" for value in paths.values())
        ),
        "message": "\n".join(lines),
        "data": {"basis": "installed_device_dns_dnat", "paths": paths or {}},
    }
