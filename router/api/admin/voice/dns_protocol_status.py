import asyncio
import os
import stat
from datetime import UTC, datetime
from ipaddress import ip_network

from ...network.dns_filter.dns_protocol_manager import dns_protocol_manager
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_PREVIEW = 5
_DNSMASQ_CONFIG_LIMIT = 256 * 1024
_DNSMASQ_FALLBACK_LABELS = {
    "loaded": (
        "Dnsmasq ma załadowane serwery awaryjne watchdoga.",
        "Dnsmasq has loaded the watchdog fallback servers.",
    ),
    "partial": (
        "Dnsmasq ma załadowaną tylko część serwerów awaryjnych watchdoga.",
        "Dnsmasq has loaded only some watchdog fallback servers.",
    ),
    "pending": (
        "Watchdog zapisał serwery awaryjne, a dnsmasq jeszcze ich nie wykazuje.",
        "The watchdog requested fallback servers and dnsmasq has yet to report them.",
    ),
    "inactive": (
        "Dnsmasq zgłasza tylko serwery lokalne.",
        "Dnsmasq reports local upstreams only.",
    ),
    "other_upstreams": (
        "Dnsmasq zgłasza serwery spoza routera bez potwierdzonego przełączenia watchdoga.",
        "Dnsmasq reports external upstreams without a confirmed watchdog switch.",
    ),
    "unavailable": (
        "Nie udało się odczytać bieżącej listy serwerów dnsmasq.",
        "The current dnsmasq upstream list is unavailable.",
    ),
}
_OBSERVED_ENCRYPTION = {
    (True, False): (
        "Zaobserwowano szyfrowane odpowiedzi z nadrzędnego DNS.",
        "Encrypted upstream DNS replies were observed.",
    ),
    (False, True): (
        "Zaobserwowano nieszyfrowane odpowiedzi z nadrzędnego DNS.",
        "Unencrypted upstream DNS replies were observed.",
    ),
    (True, True): (
        "Zaobserwowano szyfrowane i nieszyfrowane odpowiedzi z nadrzędnego DNS.",
        "Encrypted and unencrypted upstream DNS replies were observed.",
    ),
    (False, False): (
        "Transport zaobserwowanych odpowiedzi nie pozwala potwierdzić szyfrowania.",
        "The observed transport does not establish whether the replies were encrypted.",
    ),
}
_EVENT_LABELS = {
    "dns_apply_succeeded": (
        "zastosowano konfigurację DNS",
        "DNS configuration applied",
    ),
    "dns_apply_failed": (
        "nie zastosowano konfiguracji DNS",
        "DNS configuration apply failed",
    ),
    "dns_apply_reload_failed": ("nie przeładowano Unbound", "Unbound reload failed"),
    "dns_apply_rejected_strict_fallback_conflict": (
        "odrzucono konfigurację z powodu konfliktu z trybem awaryjnym",
        "configuration rejected because of a fallback conflict",
    ),
    "dns_doq_listener_started": ("uruchomiono nasłuch DoQ", "DoQ listener started"),
    "dns_doq_listener_stopped": ("zatrzymano nasłuch DoQ", "DoQ listener stopped"),
    "dns_port_desync_warning": (
        "wykryto rozbieżność portów DNS",
        "DNS port mismatch detected",
    ),
}


def dnsmasq_fallback_message(state: str | None, language: str) -> str:
    labels = _DNSMASQ_FALLBACK_LABELS.get(
        state or "unavailable", _DNSMASQ_FALLBACK_LABELS["unavailable"]
    )
    return labels[language == "en"]


def upstream_transport_observation(language: str) -> tuple[str, dict]:
    from ...network.dns_filter.upstream_transport import upstream_transport_observer

    en = language == "en"
    snapshot = upstream_transport_observer.snapshot()
    if not snapshot.counts:
        if snapshot.connected:
            return (
                (
                    "The resolver stream has no recent upstream replies."
                    if en
                    else "W strumieniu resolvera brak świeżych odpowiedzi z nadrzędnego DNS."
                ),
                {},
            )
        return (
            (
                "Observation of upstream DNS transport is unavailable."
                if en
                else "Pomiar transportu do nadrzędnego DNS jest niedostępny."
            ),
            {},
        )
    labels = {
        "dot": "DoT",
        "doh": "DoH",
        "doq": "DoQ",
        "tcp": "plain TCP" if en else "nieszyfrowany TCP",
        "udp": "plain UDP" if en else "nieszyfrowany UDP",
        "other": "other transport" if en else "inny protokół",
    }
    observed = ", ".join(
        f"{label} {snapshot.counts[key]}"
        for key, label in labels.items()
        if key in snapshot.counts
    )
    message = (
        f"Upstream DNS replies observed in the last {snapshot.window_seconds} s — {observed}."
        if en
        else f"Odpowiedzi z nadrzędnego DNS w ostatnich {snapshot.window_seconds} s — {observed}."
    )
    return message, {
        "upstream_transport_observed": {
            "counts": snapshot.counts,
            "last_observed_at": snapshot.last_observed_at,
            "window_seconds": snapshot.window_seconds,
            "connected": snapshot.connected,
        }
    }


async def dns_upstream_encryption_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.dnsmasq_fallback import dnsmasq_fallback_state

    en = language == "en"
    saved, fallback = await asyncio.gather(
        optional_read(dns_protocol_manager.read_settings(), timeout=0.8),
        optional_read(dnsmasq_fallback_state(), timeout=1.4),
    )
    if saved is None:
        configured = (
            "The router's upstream DNS transport settings are unavailable."
            if en
            else "Brak odczytu ustawień transportu DNS od routera do serwerów nadrzędnych."
        )
        settings_details = {}
    else:
        protocol, source = saved
        transport = protocol.upstream_protocol.value
        label = "plain DNS" if en else "nieszyfrowany DNS"
        if transport != "plain":
            label = {"dot": "DoT", "doq": "DoQ"}[transport]
        configured = (
            f"Configured transport from the router to its upstream DNS servers — {label}."
            if en
            else f"Skonfigurowany transport od routera do nadrzędnych serwerów DNS — {label}."
        )
        settings_details = {
            "configured_transport": transport,
            "configuration_source": source,
            "allow_plain_fallback": protocol.allow_plain_fallback,
        }
        if transport == "dot" and protocol.allow_plain_fallback:
            configured += (
                " Settings allow fallback to plain DNS."
                if en
                else " Ustawienia zezwalają na awaryjne użycie nieszyfrowanego DNS."
            )
    observation, observed_details = upstream_transport_observation(language)
    details = {**settings_details, **observed_details}
    if fallback is not None:
        details["dnsmasq_fallback"] = fallback
    lines = [observation]
    if observed_details:
        counts = observed_details["upstream_transport_observed"]["counts"]
        encrypted = any(
            counts.get(protocol, 0) > 0 for protocol in ("dot", "doh", "doq")
        )
        plain = any(counts.get(protocol, 0) > 0 for protocol in ("udp", "tcp"))
        lines.insert(0, _OBSERVED_ENCRYPTION[encrypted, plain][en])
    lines.append(configured)
    if fallback != "inactive":
        lines.append(dnsmasq_fallback_message(fallback, language))
    message = "\n".join(lines)
    return ExecutionResult(
        action="get_dns_protection",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def _unbound_private_address_count() -> int:
    from ...core.config import _get_system_value
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    path = str(
        _get_system_value("UNBOUND_RESOLVER_CONF", "/etc/unbound/unbound-resolver.conf")
    )
    code, stdout, _ = await run_command_with_timeout(
        ["/usr/sbin/unbound-checkconf", "-o", "private-address", path],
        timeout=1.0,
        quiet_timeout=True,
    )
    if code:
        raise OSError("Could not read the resolver configuration")
    return len(
        {
            ip_network(line.strip(), strict=False)
            for line in stdout.decode().splitlines()
            if line.strip()
        }
    )


def _dnsmasq_rebind_directive() -> bool:
    from ...core.config import _get_system_value

    path = str(_get_system_value("DNSMASQ_CONFIG", "/etc/dnsmasq.conf"))
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as config:
        if not stat.S_ISREG(os.fstat(config.fileno()).st_mode):
            raise OSError("Expected a regular dnsmasq configuration file")
        content = config.read(_DNSMASQ_CONFIG_LIMIT + 1)
    if len(content) > _DNSMASQ_CONFIG_LIMIT:
        raise ValueError("dnsmasq configuration exceeds the read limit")
    return any(
        line.partition(b"#")[0].strip() == b"stop-dns-rebind"
        for line in content.splitlines()
    )


async def dns_rebinding_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    count, directive = await asyncio.gather(
        optional_read(_unbound_private_address_count(), timeout=1.2),
        optional_read(asyncio.to_thread(_dnsmasq_rebind_directive), timeout=0.5),
    )
    unbound = (
        (
            "Unbound configuration unavailable."
            if en
            else "Brak odczytu konfiguracji Unbound."
        )
        if count is None
        else (
            f"Unbound resolver configuration — {count} private-address entries."
            if en
            else f"Konfiguracja resolvera Unbound — liczba wpisów private-address: {count}."
        )
    )
    dnsmasq = {
        True: (
            "Dyrektywa stop-dns-rebind jest w głównym pliku dnsmasq.",
            "The main dnsmasq file contains stop-dns-rebind.",
        ),
        False: (
            "Brak dyrektywy stop-dns-rebind w głównym pliku dnsmasq.",
            "The main dnsmasq file has no stop-dns-rebind directive.",
        ),
        None: (
            "Brak odczytu głównego pliku dnsmasq.",
            "The main dnsmasq file is unavailable.",
        ),
    }[directive][en]
    scope = (
        "These are saved settings. Client-side enforcement requires a separate check."
        if en
        else "To są zapisane ustawienia. Działanie ochrony u klienta wymaga osobnego sprawdzenia."
    )
    message = f"{unbound}\n{dnsmasq}\n{scope}"
    return ExecutionResult(
        action="get_dns_protection",
        success=count is not None or directive is not None,
        message=message,
        speech_text=message,
        details={
            "basis": "saved_dns_rebinding_configuration",
            "unbound_private_address_count": count,
            "dnsmasq_main_rebind_directive": directive,
        },
    )


async def dns_upstream_resolvers_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    saved = await optional_read(dns_protocol_manager.read_settings(), timeout=0.8)
    if saved is None:
        message = (
            "The configured upstream DNS resolvers are unavailable."
            if en
            else "Odczyt konfiguracji nadrzędnych serwerów DNS jest niedostępny."
        )
        details: dict = {}
    else:
        settings, source = saved
        resolvers = sorted(settings.upstream_resolvers, key=lambda row: row.priority)
        enabled = [row for row in resolvers if row.enabled]
        preview = enabled[:_PREVIEW]
        details = {
            "configuration_source": source,
            "configured_transport": settings.upstream_protocol.value,
            "total_resolvers": len(resolvers),
            "enabled_resolvers": len(enabled),
            "enabled_preview": [
                {
                    "name": row.name,
                    "address": row.address,
                    "port": row.port,
                    "priority": row.priority,
                }
                for row in preview
            ],
        }
        transport = {
            "dot": "DoT",
            "doq": "DoQ",
            "plain": "plain DNS" if en else "nieszyfrowany DNS",
        }[settings.upstream_protocol.value]
        message = (
            f"Configured upstream transport: {transport}. Enabled resolvers: {len(enabled)} of {len(resolvers)}."
            if en
            else f"Skonfigurowany protokół nadrzędny: {transport}. Włączone serwery: {len(enabled)} z {len(resolvers)}."
        )
        if preview:
            message += (
                " " + ", ".join(f"{row.name} ({row.address})" for row in preview) + "."
            )
    return ExecutionResult(
        action="get_dns_upstream_resolvers",
        success=saved is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def dns_resolver_presets_snapshot(language: str) -> ExecutionResult:
    presets = dns_protocol_manager.get_presets()
    sizes = {name: len(resolvers) for name, resolvers in sorted(presets.items())}
    catalog = ", ".join(f"{name.title()} ({count})" for name, count in sizes.items())
    message = (
        f"Built-in DNS resolver presets and server counts — {catalog}."
        if language == "en"
        else f"Wbudowane zestawy serwerów DNS i liczba serwerów — {catalog}."
    )
    return ExecutionResult(
        action="get_dns_resolver_presets",
        success=True,
        message=message,
        speech_text=message,
        details={"preset_sizes": sizes},
    )


async def dnssec_exceptions_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    saved = await optional_read(dns_protocol_manager.read_settings(), timeout=0.8)
    if saved is None:
        message = (
            "Configured DNSSEC exceptions are unavailable."
            if en
            else "Odczyt skonfigurowanych wyjątków DNSSEC jest niedostępny."
        )
        details: dict = {}
    else:
        settings, source = saved
        domains = settings.domain_insecure_list
        preview = domains[:_PREVIEW]
        message = (
            f"Configured DNSSEC exceptions: {len(domains)}."
            if en
            else f"Liczba skonfigurowanych wyjątków DNSSEC: {len(domains)}."
        )
        if preview:
            message += " " + ", ".join(preview) + "."
        details = {
            "configuration_source": source,
            "exception_count": len(domains),
            "domain_preview": preview,
        }
    return ExecutionResult(
        action="get_dnssec_exceptions",
        success=saved is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def dns_protocol_audit_snapshot(language: str) -> ExecutionResult:
    from ..routes.dns_protocol import read_dns_apply_events

    en = language == "en"
    events = await optional_read(read_dns_apply_events(primary_only=True), timeout=0.8)
    details: dict = {}
    if events is None:
        message = (
            "Recent DNS protocol events are unavailable."
            if en
            else "Odczyt ostatnich zdarzeń konfiguracji DNS jest niedostępny."
        )
    elif not events:
        details["event_count"] = 0
        message = (
            "The recent audit sample contains no DNS protocol events."
            if en
            else "W ostatniej próbce dziennika brak zdarzeń konfiguracji DNS."
        )
    else:
        latest = events[0]
        details["event_count"] = len(events)
        message = (
            f"Recent DNS protocol events in the audit sample: {len(events)}."
            if en
            else f"Liczba zdarzeń konfiguracji DNS w ostatniej próbce dziennika: {len(events)}."
        )
        if latest.event_type in _EVENT_LABELS:
            label = _EVENT_LABELS[latest.event_type][en]
            details["latest_event_type"] = latest.event_type
            message += f" Latest: {label}." if en else f" Ostatnie zdarzenie: {label}."
        if latest.timestamp is not None:
            try:
                details["latest_event_at"] = datetime.fromtimestamp(
                    latest.timestamp, UTC
                ).isoformat()
            except (ValueError, OverflowError, OSError):
                pass
    return ExecutionResult(
        action="get_dns_protocol_audit",
        success=events is not None,
        message=message,
        speech_text=message,
        details=details,
    )
