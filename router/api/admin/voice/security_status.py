import asyncio
import os
import re
import stat
import sys
from datetime import UTC, datetime, timedelta
from math import inf, nextafter
from pathlib import Path
from time import perf_counter

from .dispatcher import ExecutionResult
from .dns_protocol_status import (
    dnsmasq_fallback_message,
    upstream_transport_observation,
)
from .status_sources import optional_read

_IPS_MODES = {
    "off": ("wyłączony", "off"),
    "dry_run": ("symulacja", "dry run"),
    "auto": ("automatyczna reakcja", "automatic enforcement"),
}
_ALERT_SEVERITY = {
    "critical": ("krytyczne", "critical"),
    "high": ("wysokie", "high"),
    "medium": ("średnie", "medium"),
    "low": ("niskie", "low"),
}
_ALERT_TYPES = {
    "traffic_spike": ("skok natężenia ruchu", "traffic spike"),
    "unusual_pattern": ("nietypowy wzorzec", "unusual pattern"),
    "behavioral_change": ("zmiana zachowania", "behavioral change"),
    "device_anomaly": ("anomalia urządzenia", "device anomaly"),
    "network_anomaly": ("anomalia sieciowa", "network anomaly"),
    "security_threat": ("sygnał zagrożenia", "threat signal"),
    "performance_degradation": ("spadek wydajności", "performance degradation"),
    "tls_fingerprint_blocked": ("zablokowany odcisk TLS", "blocked TLS fingerprint"),
}
_LATEST_ALERT_READ_LIMIT = 32
_SNI_MODES = {
    "off": ("wyłączony", "off"),
    "monitor": ("obserwacja SNI", "SNI monitoring"),
    "hide": ("weryfikacja ECH w DNS", "DNS ECH verification"),
}
_HEALTH_SERVICES = {
    "firewall": ("Zapora", "Firewall"),
    "bridges": ("Mosty sieciowe", "Network bridges"),
    "redis": ("Redis", "Redis"),
    "security_monitor": ("Monitor bezpieczeństwa", "Security monitor"),
    "wifi": ("Wi-Fi", "Wi-Fi"),
    "unbound": ("Front DNS (Unbound)", "DNS policy front (Unbound)"),
    "dnsmasq": ("dnsmasq", "dnsmasq"),
    "unbound_resolver": ("Resolver nadrzędny", "Upstream resolver"),
}
_HEALTH_LABELS = {
    "healthy": ("kontrola zaliczona", "check passed"),
    "degraded": ("kontrola częściowa", "partial check"),
    "error": ("kontrola nie powiodła się", "check failed"),
    "unhealthy": ("kontrola nie powiodła się", "check failed"),
    "warning": ("ostrzeżenie", "warning"),
    "down": ("niedostępny w pomiarze", "down in the check"),
    "disabled": ("wyłączony", "disabled"),
    "initializing": ("uruchamianie", "initializing"),
    "not_available": ("komponent niedostępny", "component unavailable"),
    "unknown": ("brak wyniku", "result unavailable"),
}
_HEALTH_OPERATIONS = {
    "get_router_health": tuple(_HEALTH_SERVICES),
    "get_dns_runtime": ("unbound", "dnsmasq", "unbound_resolver"),
    "get_dhcp_runtime": ("dnsmasq",),
}
_OVERALL_HEALTH = {
    "healthy": ("prawidłowy", "healthy"),
    "degraded": ("pogorszony", "degraded"),
    "unhealthy": ("nieprawidłowy", "unhealthy"),
    "unknown": ("nieustalony", "unknown"),
}
_LIVE_FIREWALL_RESULTS = {
    "firewall_disabled": (
        "disabled",
        "Dynamiczna zapora jest wyłączona w ustawieniach.",
        "The dynamic firewall is disabled in settings.",
    ),
    "ruleset_loading": (
        "initializing",
        "Router wczytuje reguły zapory dla stref.",
        "The router is loading the firewall rules for its zones.",
    ),
    "forward_flushed": (
        "degraded",
        "Bieżące reguły przekazywania ruchu nie przeszły kontroli zapory.",
        "The current forwarding rules failed the firewall check.",
    ),
    "firewall_fallback": (
        "degraded",
        "Zapora działa na regułach zapasowych. Reguły stref mogą nie obowiązywać.",
        "The firewall runs on its fallback rules. Zone rules may not apply.",
    ),
    "domain_rules_off": (
        "degraded",
        "Zapora działa, ale reguły oparte na nazwach domen nie obowiązują.",
        "The firewall works, but rules that match a domain name do not apply.",
    ),
    "zone_chains_missing": (
        "degraded",
        "Bieżąca kontrola nie potwierdziła wszystkich wymaganych łańcuchów stref.",
        "The live check could not verify all required zone chains.",
    ),
}
_ZONE_ENFORCEMENT_LOG = Path("/var/log/gadnet/zone-enforcement.log")
_ZONE_ENFORCEMENT_MAX_AGE = 75 * 60
_ZONE_ENFORCEMENT_FOOTER = re.compile(
    rb"(?:^|\n)([1-9][0-9]{0,3}) checks run, ([0-9]{1,4}) failure\(s\)\n\Z"
)


def _read_zone_enforcement_log(path: Path) -> tuple[float, int, int] | None:
    fd = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            return None
        os.lseek(fd, max(0, before.st_size - 4096), os.SEEK_SET)
        footer = _ZONE_ENFORCEMENT_FOOTER.search(os.read(fd, 4096))
        after = os.fstat(fd)
    finally:
        os.close(fd)
    if footer is None or (
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        return None
    return after.st_mtime, int(footer[1]), int(footer[2])


async def zone_enforcement_snapshot(language: str) -> ExecutionResult:
    operation = "get_zone_enforcement_check"
    en = language == "en"
    sample = await optional_read(
        asyncio.to_thread(_read_zone_enforcement_log, _ZONE_ENFORCEMENT_LOG),
        timeout=0.8,
    )
    now = datetime.now(UTC)
    if sample is None or not 0 < sample[0] <= now.timestamp():
        return _reply(
            operation,
            [
                (
                    "The last completed scheduled zone enforcement result is unavailable."
                    if en
                    else "Brak wyniku ostatniej zakończonej okresowej kontroli zapory stref."
                )
            ],
            {},
        )
    modified, checks, failures = sample
    written = datetime.fromtimestamp(modified, UTC)
    age = int((now - written).total_seconds())
    overdue = age >= _ZONE_ENFORCEMENT_MAX_AGE
    lines = [
        (
            f"The last recorded zone enforcement run reported {checks} checks and {failures} failures. "
            f"The result was recorded {age // 60} min ago."
            if en
            else f"Ostatnia okresowa kontrola zapory stref. Liczba kontroli {checks}, wykryte problemy {failures}. "
            f"Wynik zapisano {age // 60} min temu."
        ),
        (
            (
                "The record is older than expected for the hourly job."
                if en
                else "Zapis jest starszy niż oczekiwano przy kontroli co godzinę."
            )
            if overdue
            else (
                "Current firewall health is checked separately."
                if en
                else "Bieżący stan zapory można sprawdzić osobno."
            )
        ),
    ]
    return _reply(
        operation,
        lines,
        {
            "recorded_at": written.isoformat(timespec="seconds"),
            "age_seconds": age,
            "older_than_expected": overdue,
            "checks": checks,
            "failures": failures,
        },
    )


def _sample_age(raw: object) -> int | None:
    if not isinstance(raw, str):
        return None
    try:
        timestamp = datetime.fromisoformat(raw)
        if timestamp.utcoffset() is None:
            return None
        age = (datetime.now(UTC) - timestamp).total_seconds()
    except (ValueError, OverflowError):
        return None
    return int(age) if age >= 0 else None


def _reply(operation: str, lines: list[str], details: dict) -> ExecutionResult:
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def firewall_backend_snapshot(language: str) -> ExecutionResult:
    from ...network.netfilter import backend

    configured = backend.configured_backend()
    recorded = await optional_read(
        asyncio.to_thread(backend.recorded_backend), timeout=0.5
    )
    if language == "en":
        lines = [f"Configured firewall engine: {configured}."]
        lines.append(
            f"Engine selected by the firewall service: {recorded}."
            if recorded
            else "The firewall service's engine selection is unavailable."
        )
    else:
        lines = [f"Silnik zapory w ustawieniach to {configured}."]
        lines.append(
            f"Usługa zapory wybrała {recorded}."
            if recorded
            else "Brak danych o silniku wybranym przez usługę zapory."
        )
    return _reply(
        "get_firewall_backend",
        lines,
        {"configured_backend": configured, "recorded_backend": recorded},
    )


async def zone_ipv6_warnings_snapshot(language: str) -> ExecutionResult:
    from ..routes.zones import read_zone_ipv6_warnings

    en = language == "en"
    records, complete = await optional_read(read_zone_ipv6_warnings(), timeout=1.5) or (
        [],
        False,
    )
    sample = records[:12]
    lines = []
    if sample:
        labels = []
        for row in sample:
            label = " ".join(row.get("zone_name", "").split())[:100] or row["zone_id"]
            if row.get("reason") == "subnet_v6_unset":
                label += " (IPv6 prefix unset)" if en else " (brak prefiksu IPv6)"
            labels.append(label)
        lines.append(
            (
                "The router recorded skipped per-zone IPv6 enforcement for: "
                if en
                else "Router zapisał pominięcie ochrony IPv6 dla stref: "
            )
            + ", ".join(labels)
            + "."
        )
        if len(records) > len(sample):
            lines.append(
                f"Warnings recorded: {len(records)}."
                if en
                else f"Liczba zapisanych ostrzeżeń — {len(records)}."
            )
    elif complete:
        lines.append(
            "Redis contains no retained IPv6 zone warnings."
            if en
            else "W Redisie nie ma zachowanych ostrzeżeń o ochronie IPv6 stref."
        )
    if not complete:
        lines.append(
            "The warning read is incomplete."
            if en
            else "Odczyt ostrzeżeń jest niekompletny."
        )
    lines.append(
        "These records describe rule application. Current firewall enforcement requires a separate check."
        if en
        else "Te wpisy pochodzą ze stosowania reguł. Aktualne działanie zapory wymaga osobnego sprawdzenia."
    )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_zone_ipv6_warnings",
        success=complete or bool(records),
        message=message,
        speech_text=message,
        details={
            "read_complete": complete,
            "warnings_found": len(records) if complete or records else None,
            "zones": [row["zone_id"] for row in sample],
        },
    )


async def _startup_dns_fallback_marker() -> bool:
    from ...network.dns_filter.unbound_utils import (
        STARTUP_PLAIN_DNS_FALLBACK_HEADER,
        resolver_forward_conf_path,
    )

    def marked() -> bool:
        with resolver_forward_conf_path().open(encoding="utf-8") as conf:
            return conf.readline(256).rstrip() == STARTUP_PLAIN_DNS_FALLBACK_HEADER

    return await asyncio.to_thread(marked)


def _root_forwarder_count(report: str) -> int | None:
    root_count = None
    for line in report.splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 4 or fields[1:3] != ["IN", "forward"]:
            return None
        if fields[0] != ".":
            continue
        targets = fields[4:] if fields[3] == "+i" else fields[3:]
        if root_count is not None or not targets:
            return None
        root_count = len(set(targets))
    return root_count or 0


async def _read_root_forwarder_count() -> int | None:
    from ...infrastructure.system.privileged import priv_command_argv
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout
    from ...network.dns_filter.unbound_utils import resolver_conf_path

    code, stdout, stderr = await run_command_with_timeout(
        priv_command_argv(
            "unbound-control", "-c", resolver_conf_path(), "list_forwards"
        ),
        timeout=1.0,
        quiet_timeout=True,
    )
    if code or stderr.strip():
        return None
    return _root_forwarder_count(stdout.decode("ascii"))


async def dns_protection_snapshot(language: str) -> ExecutionResult:
    from ...monitoring.admin_readiness import read_startup_snapshot
    from ...network.dns_filter.dns_protocol_manager import dns_protocol_manager
    from ...network.dns_filter.dnsmasq_fallback import dnsmasq_fallback_state
    from ...network.dns_filter.manager import dns_filter_manager

    en = language == "en"
    measurements = await asyncio.gather(
        optional_read(dns_protocol_manager.get_settings()),
        optional_read(dns_filter_manager.get_settings(for_policy_apply=True)),
        optional_read(_startup_dns_fallback_marker(), timeout=0.5),
        optional_read(dnsmasq_fallback_state(), timeout=1.4),
        optional_read(_read_root_forwarder_count(), timeout=1.3),
    )
    protocol, filtering, startup_fallback, watchdog_fallback, root_forwarders = (
        measurements
    )
    details: dict = {}
    lines = ["DNS settings." if en else "Ustawienia DNS."]
    lines.append(dnsmasq_fallback_message(watchdog_fallback, language))
    if watchdog_fallback is not None:
        details["dnsmasq_fallback"] = watchdog_fallback
    if root_forwarders is not None:
        details["active_root_forwarder_count"] = root_forwarders
    if root_forwarders is None:
        lines.append(
            "The resolver's active default forwarders could not be checked."
            if en
            else "Brak odczytu aktywnych domyślnych serwerów przekazywania DNS."
        )
    elif root_forwarders:
        lines.append(
            f"Default forwarding destinations loaded in the resolver: {root_forwarders}."
            if en
            else f"Liczba domyślnych celów przekazywania załadowanych w resolverze — {root_forwarders}."
        )
    else:
        lines.append(
            "The resolver has no default forwarding destinations loaded."
            if en
            else "Resolver nie ma załadowanych domyślnych celów przekazywania DNS."
        )
    if protocol is None:
        lines.append(
            "Upstream and DNSSEC settings are unavailable."
            if en
            else "Ustawienia serwerów nadrzędnych i DNSSEC są niedostępne."
        )
    else:
        upstream = {
            "dot": "DoT",
            "doq": "DoQ",
            "plain": "Plain DNS" if en else "Nieszyfrowany DNS",
        }[protocol.upstream_protocol.value]
        dnssec = protocol.dnssec_mode.value if protocol.dnssec_enabled else "off"
        dnssec_label = {
            "strict": ("ścisły", "strict"),
            "permissive": ("permisywny", "permissive"),
            "off": ("wyłączony", "off"),
        }[dnssec][en]
        details.update(
            upstream=protocol.upstream_protocol.value,
            dnssec=dnssec,
            allow_plain_fallback=protocol.allow_plain_fallback,
        )
        lines.append(
            f"Upstream DNS — {upstream}. DNSSEC — {dnssec_label}."
            if en
            else f"Nadrzędny DNS — {upstream}. DNSSEC — {dnssec_label}."
        )
        if protocol.upstream_protocol.value == "dot" and protocol.allow_plain_fallback:
            lines.append(
                "Settings allow fallback to plain DNS."
                if en
                else "Ustawienia zezwalają na awaryjne użycie nieszyfrowanego DNS."
            )
    if startup_fallback is None:
        lines.append(
            "The resolver's startup fallback configuration is unavailable."
            if en
            else "Brak odczytu pliku konfiguracji awaryjnego DNS resolvera."
        )
    else:
        details["startup_plain_fallback_marker"] = startup_fallback
        if startup_fallback:
            lines.append(
                "The resolver's file contains the plain DNS fallback generated at startup."
                if en
                else "Plik resolvera zawiera konfigurację nieszyfrowanego DNS przygotowaną awaryjnie przy starcie."
            )
        else:
            lines.append(
                "The resolver's file has no startup fallback marker."
                if en
                else "W pliku resolvera brak oznaczenia, że przy starcie przygotowano konfigurację awaryjną."
            )
    startup_result = read_startup_snapshot()["phases"].get("3.8", {}).get("status")
    if startup_result in ("ok", "failed"):
        details["startup_dns_check"] = startup_result
        startup_messages = {
            "ok": (
                "Sonda DNS podczas startu otrzymała adres.",
                "The startup DNS probe received an address answer.",
            ),
            "failed": (
                "Sonda DNS podczas startu zakończyła się błędem.",
                "The startup DNS check failed.",
            ),
        }
        lines.append(startup_messages[startup_result][en])
    observation, observed_details = upstream_transport_observation(language)
    lines.append(observation)
    details.update(observed_details)
    if filtering is None:
        lines.append(
            "Filter settings are unavailable."
            if en
            else "Ustawienia filtra DNS są niedostępne."
        )
    else:
        applies_to_all = filtering.safe_search_router_wide
        scoped = any(
            (
                filtering.safe_search_zones,
                filtering.safe_search_device_uuids,
                filtering.safe_search_usernames,
                filtering.safe_search_roles,
            )
        )
        mode = "router_wide" if applies_to_all else "scoped" if scoped else "off"
        label = {
            "router_wide": ("dla całej sieci", "router-wide"),
            "scoped": ("dla wybranych odbiorców", "selected targets"),
            "off": ("wyłączone", "off"),
        }[mode][en]
        details["safe_search"] = mode
        lines.append(f"SafeSearch — {label}.")
    return _reply("get_dns_protection", lines, details)


async def dot_upstream_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.dns_protocol_manager import dns_protocol_manager
    from ...network.dns_filter.dns_protocol_models import UpstreamProtocol

    en = language == "en"
    operation = "get_dot_upstream_health"
    settings = await optional_read(dns_protocol_manager.get_settings(), timeout=0.5)
    if settings is None:
        message = "DNS settings are unavailable." if en else "Brak ustawień DNS."
        return _reply(operation, [message], {})

    protocol = settings.upstream_protocol
    if protocol != UpstreamProtocol.DOT:
        message = (
            "The router settings have a different upstream DNS protocol selected."
            if en
            else "W ustawieniach routera wybrano inny protokół nadrzędnego DNS."
        )
        return _reply(operation, [message], {"configured_upstream": protocol.value})

    candidates = sorted(
        (r for r in settings.upstream_resolvers if r.enabled and r.tls_hostname),
        key=lambda r: r.priority,
    )
    if not candidates:
        message = (
            "There are no enabled upstream servers with a TLS authentication name."
            if en
            else "Brak włączonych serwerów nadrzędnych z nazwą do uwierzytelniania TLS."
        )
        return _reply(operation, [message], {"configured_upstream": "dot"})

    results = await asyncio.gather(
        *(
            optional_read(
                dns_protocol_manager.check_resolver_health(
                    resolver.model_copy(update={"protocol": UpstreamProtocol.DOT})
                ),
                timeout=2.0,
            )
            for resolver in candidates[:2]
        )
    )
    tls = sum(r is not None and r.tls_valid is True for r in results)
    dns = sum(r is not None and r.resolves is True for r in results)
    disabled = sum(r is not None and r.probe_status == "disabled" for r in results)
    unavailable = results.count(None)
    attempted = len(results)
    lines = [
        (
            f"Direct DoT test. Validated TLS {tls}/{attempted}. DNS replies {dns}/{attempted}."
            if en
            else f"Bezpośrednia próba DoT. Poprawny TLS {tls}/{attempted}. Odpowiedzi DNS {dns}/{attempted}."
        )
    ]
    if disabled:
        lines.append(
            "The DNS query is disabled in settings."
            if en
            else "Zapytanie testowe DNS wyłączono w ustawieniach."
        )
    if unavailable:
        lines.append(
            f"Missing results {unavailable}."
            if en
            else f"Liczba brakujących wyników {unavailable}."
        )
    lines.append(
        "The test connects directly to the configured servers. Unbound forwarding is unverified."
        if en
        else "Próba łączy się bezpośrednio z ustawionymi serwerami. Ruch przekazywany przez Unbound pozostaje niezweryfikowany."
    )
    return _reply(
        operation,
        lines,
        {
            "attempted": attempted,
            "tls_validated": tls,
            "dns_replies": dns,
            "dns_probe_disabled": disabled,
            "unavailable": unavailable,
            "basis": "direct_dot_probe",
        },
    )


async def dnssec_runtime_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.dnssec_probe import probe_dnssec

    observation = await probe_dnssec()
    status = observation.status
    messages = {
        "authenticated": (
            "Lokalny resolver potwierdził DNSSEC dla odpowiedzi z kluczami strefy głównej.",
            "The local resolver authenticated the root DNSKEY response.",
        ),
        "not_authenticated": (
            "Lokalny resolver odpowiedział na próbę DNSSEC bez potwierdzonego uwierzytelnienia odpowiedzi.",
            "The local resolver replied without authenticating the DNSSEC probe response.",
        ),
        "resolver_error": (
            f"Lokalny resolver zwrócił błąd DNS w próbie DNSSEC (kod {observation.rcode}).",
            f"The local resolver returned a DNS error during the DNSSEC probe (code {observation.rcode}).",
        ),
        "unavailable": (
            "Brak wyniku lokalnej próby DNSSEC.",
            "The local DNSSEC probe result is unavailable.",
        ),
    }
    return _reply(
        "get_dnssec_runtime",
        [messages[status][language == "en"]],
        (
            {
                "status": status,
                "rcode": observation.rcode,
                "basis": "recursive_resolver_root_dnskey",
            }
            if status != "unavailable"
            else {}
        ),
    )


async def dnssec_rejection_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.dnssec_probe import probe_dnssec_rejection

    status = await probe_dnssec_rejection()
    messages = {
        "rejected": (
            "Resolver odrzucił odpowiedź dla domeny testowej przy włączonym sprawdzaniu. Zapytanie kontrolne z flagą CD zwróciło dane.",
            "The resolver rejected the test domain with checking enabled. The control query with CD returned data.",
        ),
        "answered": (
            "Resolver zwrócił dane testowe także przy włączonym sprawdzaniu, bez potwierdzenia ich uwierzytelnienia.",
            "The resolver returned the test data with checking enabled, without authenticating it.",
        ),
        "inconclusive": (
            "Nie uzyskano rozstrzygającej pary odpowiedzi w próbie odrzucania niepoprawnego DNSSEC.",
            "The DNSSEC rejection probe did not get a conclusive pair of responses.",
        ),
    }
    return _reply(
        "get_dnssec_rejection",
        [messages[status][language == "en"]],
        (
            {"status": status, "basis": "recursive_resolver_dnssec_cd_comparison"}
            if status != "inconclusive"
            else {}
        ),
    )


async def dnssec_path_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.dnssec_probe import probe_dnssec_path

    observation = await probe_dnssec_path()
    en = language == "en"
    authentication = {
        "authenticated": ("uwierzytelniono odpowiedź", "response authenticated"),
        "not_authenticated": (
            "brak potwierdzenia uwierzytelnienia",
            "authentication not confirmed",
        ),
        "resolver_error": ("błąd odpowiedzi DNS", "DNS response error"),
        "unavailable": ("brak wyniku", "unavailable"),
    }
    rejection = {
        "rejected": ("odrzucono niepoprawne dane", "rejected bogus data"),
        "answered": (
            "zwrócono nieuwierzytelnione dane testowe",
            "returned unauthenticated test data",
        ),
        "inconclusive": (
            "próba odrzucania nierozstrzygająca",
            "rejection probe inconclusive",
        ),
    }
    lines = []
    details: dict = {}
    for key, label, answer, denied in (
        (
            "resolver",
            "Recursive resolver" if en else "Resolver rekurencyjny",
            observation.resolver,
            observation.resolver_rejection,
        ),
        (
            "policy_front",
            "Policy front over loopback" if en else "Lokalny nasłuch filtra DNS",
            observation.front,
            observation.front_rejection,
        ),
    ):
        lines.append(
            f"{label} — {authentication[answer.status][en]}, {rejection[denied][en]}."
        )
        details[key] = {
            "authentication": answer.status,
            "rcode": answer.rcode,
            "rejection": denied,
        }
    available = any(
        row["authentication"] != "unavailable" or row["rejection"] != "inconclusive"
        for row in details.values()
    )
    return ExecutionResult(
        action="get_dnssec_path",
        success=available,
        message="\n".join(lines),
        speech_text=" ".join(lines),
        details={"basis": "local_dns_service_comparison", **details},
    )


async def _dashboard_health_evidence(timeout: float = 3.0) -> tuple[dict, int] | None:
    from ...cache.advanced_cache import advanced_cache
    from ...core.config import _get_system_value

    health = await optional_read(
        advanced_cache.get("cache:admin:dashboard:panel:health_checks"), timeout=timeout
    )
    if not isinstance(health, dict):
        return None
    ttl = _get_system_value("DASHBOARD_PANEL_CACHE_TTL_SEC", 90, int)
    age = _sample_age(health.get("timestamp"))
    if age is None or age >= ttl or not isinstance(health.get("checks"), dict):
        return None
    return health, age


async def redis_health_snapshot(language: str) -> ExecutionResult:
    from ...core.database import get_db

    db = get_db()
    backend = db.redis_backend
    client = backend.client if backend is not None else None
    en = language == "en"
    started = perf_counter()
    details: dict = {"basis": "primary_redis_ping", "probe": "unavailable"}
    if client is None:
        message = (
            "The primary Redis connection is unavailable for a live check."
            if en
            else "Brak połączenia z główną instancją Redis do bieżącej kontroli."
        )
    elif await optional_read(client.ping(), timeout=0.8) is True:
        latency_ms = round((perf_counter() - started) * 1000, 1)
        details.update(probe="responding", latency_ms=latency_ms)
        message = (
            f"Primary Redis answered the live check in {latency_ms:g} ms."
            if en
            else f"Główny Redis odpowiedział na bieżącą kontrolę w {latency_ms:g} ms."
        )
    else:
        details["probe"] = "no_reply"
        message = (
            "The assistant did not receive a reply from primary Redis."
            if en
            else "Asystent nie otrzymał odpowiedzi od głównej instancji Redis."
        )
    return ExecutionResult(
        action="get_redis_health",
        success=details["probe"] == "responding",
        message=message,
        speech_text=message,
        details=details,
    )


async def firewall_health_snapshot(language: str) -> ExecutionResult:
    from ...monitoring.dashboard_health import dashboard_health_checker

    en = language == "en"
    sample = await optional_read(
        dashboard_health_checker._check_firewall(max_age=0.0), timeout=2.0
    )
    sample = sample if isinstance(sample, dict) else {}
    details: dict = {"basis": "live_firewall_check"}
    zones = sample.get("zone_chains")
    if sample.get("status") == "healthy":
        zones_verified = (
            isinstance(zones, dict)
            and bool(zones)
            and all(state == "present" for state in zones.values())
        )
        if zones_verified:
            status = "healthy"
            message = (
                "The live check passed for forwarding and the configured zone chains."
                if en
                else "Bieżąca kontrola reguł przekazywania i łańcuchów stref zakończyła się poprawnie."
            )
        else:
            status = "partial"
            message = (
                "The forwarding check passed. Verification of the zone chains is unavailable."
                if en
                else "Reguły przekazywania przeszły kontrolę. Brak wyniku dla łańcuchów stref."
            )
    elif result := _LIVE_FIREWALL_RESULTS.get(str(sample.get("reason"))):
        status, polish, english = result
        message = english if en else polish
    else:
        status = "unavailable"
        message = (
            "The router could not complete a live firewall check."
            if en
            else "Router nie mógł wykonać bieżącej kontroli zapory."
        )
    details["status"] = status
    rule_count = sample.get("forward_rule_count")
    if status != "unavailable" and type(rule_count) is int and rule_count >= 0:
        details["forward_rule_count"] = rule_count
    return ExecutionResult(
        action="get_firewall_health",
        success=status != "unavailable",
        message=message,
        speech_text=message,
        details=details,
    )


async def dashboard_health_snapshot(
    operation: str, language: str, *, timeout: float = 3.0
) -> ExecutionResult:
    en = language == "en"
    evidence = await _dashboard_health_evidence(timeout=timeout)
    if evidence is None:
        message = (
            "A recent service check is unavailable."
            if en
            else "Brak aktualnego wyniku kontroli usług."
        )
        return _reply(operation, [message], {})

    health, age = evidence
    checks = health["checks"]
    states: dict[str, str] = {}
    for service in _HEALTH_OPERATIONS[operation]:
        row = checks.get(service)
        state = (
            row.get("status")
            if isinstance(row, dict)
            and row.get("reason") not in ("check_exception", "control_timeout")
            else None
        )
        if not isinstance(state, str) or state not in _HEALTH_LABELS:
            state = "unknown"
        states[service] = state
    details: dict = {}
    if any(state != "unknown" for state in states.values()):
        details.update(
            services=states,
            measurement_age_seconds=age,
            basis="dashboard_health_checks",
        )
    lines = []
    if operation == "get_router_health":
        overall = health.get("overall_status")
        unknown = sum(state == "unknown" for state in states.values())
        if (
            not isinstance(overall, str)
            or overall not in _OVERALL_HEALTH
            or not details
        ):
            overall = "unknown"
        if overall == "healthy" and unknown:
            overall = "unknown"
        if details:
            details["overall_status"] = overall
        label = _OVERALL_HEALTH[overall][en]
        lines.append(
            f"Dashboard health — {label}." if en else f"Stan według panelu — {label}."
        )
        attention = [
            service
            for service, state in states.items()
            if state in {"error", "unhealthy", "down", "degraded", "warning"}
        ]
        if attention:
            names = ", ".join(
                _HEALTH_SERVICES[service][en] for service in attention[:3]
            )
            lines.append(
                f"Checks needing attention — {len(attention)}. {names}."
                if en
                else f"Kontrole wymagające uwagi — {len(attention)}. {names}."
            )
        if unknown:
            lines.append(
                f"Results unavailable — {unknown}."
                if en
                else f"Brak wyniku — {unknown}."
            )
    else:
        lines.extend(
            f"{_HEALTH_SERVICES[service][en]} — {_HEALTH_LABELS[state][en]}."
            for service, state in states.items()
        )
    lines.append(
        f"Dashboard check — {age} s ago." if en else f"Odczyt panelu — {age} s temu."
    )
    return _reply(operation, lines, details)


async def health_check_settings_snapshot(language: str) -> ExecutionResult:
    from ...monitoring.dashboard_health import ALL_BRIDGES, dashboard_health_checker
    from ..dashboard_panel_refresher import (
        panel_refresh_timeout_seconds,
        refresh_interval_seconds,
    )

    en = language == "en"
    selection, evidence, timing = await asyncio.gather(
        optional_read(
            dashboard_health_checker.read_bridge_selection(strict=True), timeout=0.8
        ),
        _dashboard_health_evidence(timeout=0.8),
        optional_read(
            asyncio.to_thread(
                lambda: (refresh_interval_seconds(), panel_refresh_timeout_seconds())
            ),
            timeout=0.8,
        ),
    )
    details: dict = {}
    lines = []
    if selection is None:
        lines.append(
            "The bridge selection could not be verified."
            if en
            else "Brak potwierdzonego odczytu listy mostów."
        )
    else:
        bridges, source = selection
        details.update(configured_bridges=bridges, bridge_selection_source=source)
        title = (
            ("Zapisana lista mostów", "Saved bridges")
            if source == "saved"
            else ("Domyślna lista mostów", "Default bridges")
        )
        lines.append(f"{title[en]} — {', '.join(bridges) or '0'}.")
    if evidence is not None:
        health, age = evidence
        row = health["checks"].get("bridges")
        observed = row.get("bridges") if isinstance(row, dict) else None
        if isinstance(observed, dict) and all(
            name in ALL_BRIDGES and state in ("up", "down", "error", "not_configured")
            for name, state in observed.items()
        ):
            details["last_bridge_check"] = {"bridges": observed, "age_seconds": age}
            names = ", ".join(observed) or "0"
            lines.append(
                f"Bridges in the last check — {names}. Checked {age} s ago."
                if en
                else f"Mosty w ostatniej kontroli — {names}. Odczyt sprzed {age} s."
            )
    if "last_bridge_check" not in details:
        lines.append(
            "A recent bridge check is unavailable."
            if en
            else "Brak aktualnego wyniku kontroli mostów."
        )
    if timing and all(type(value) is int and value > 0 for value in timing):
        interval, deadline = timing
        details.update(
            configured_refresh_interval_seconds=interval,
            configured_panel_timeout_seconds=deadline,
        )
        lines.append(
            f"Configured panel refresh interval with an active administrator — {interval} s. Per-panel deadline — {deadline} s."
            if en
            else f"Ustawiony odstęp odświeżania panelu przy aktywnym administratorze — {interval} s. Limit na panel — {deadline} s."
        )
    else:
        lines.append(
            "The panel refresh timing is unavailable."
            if en
            else "Brak odczytu ustawień czasu odświeżania panelu."
        )
    return _reply("get_health_check_settings", lines, details)


async def dns_runtime_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.dnssec_probe import probe_local_dns_replies
    from ...startup.lifespan import STARTUP_PHASES

    if sys.platform == "linux":
        result, replies = await asyncio.gather(
            _dns_service_snapshot(language),
            optional_read(probe_local_dns_replies(), timeout=1.6),
        )
    else:
        result = await _dns_service_snapshot(language)
        replies = None
    lines = [result.message]
    details = dict(result.details)
    success = result.success
    en = language == "en"
    if replies is not None:
        labels = {
            "resolver": ("Resolver rekurencyjny", "Recursive resolver"),
            "policy_front": ("Lokalny filtr DNS", "Local DNS policy front"),
        }
        outcomes = {
            "answered": ("odpowiedział na próbę", "answered the probe"),
            "empty": ("zwrócił pustą odpowiedź", "returned an empty answer"),
            "resolver_error": ("zwrócił błąd DNS", "returned a DNS error"),
            "unavailable": ("brak odpowiedzi w próbie", "no reply verified"),
        }
        details["local_dns_replies"] = {
            key: row._asdict() for key, row in replies.items()
        }
        for key, label in labels.items():
            row = replies[key]
            lines.append(f"{label[en]} — {outcomes[row.status][en]}.")
            success = success or row.status != "unavailable"
    elif sys.platform == "linux":
        lines.append(
            "The local DNS probe is unavailable."
            if en
            else "Brak wyniku lokalnej próby DNS."
        )
    phase = STARTUP_PHASES.get("3.6", {})
    status = phase.get("status")
    messages = {
        "ok": (
            "Reguły DNS zastosowano podczas startu aplikacji.",
            "DNS filtering rules were applied during application startup.",
        ),
        "failed": (
            "Nie udało się zastosować reguł DNS podczas startu aplikacji.",
            "Applying DNS filtering rules during application startup failed.",
        ),
        "skipped": (
            "Podczas startu aplikacji pominięto synchronizację reguł DNS.",
            "DNS filtering synchronization was skipped during application startup.",
        ),
    }
    if status in messages:
        lines.append(messages[status][en])
        details["startup_dns_apply"] = {
            "status": status,
            "duration_ms": phase.get("duration_ms"),
        }
        success = True
    return ExecutionResult(
        action=result.action,
        success=success,
        message="\n".join(lines),
        speech_text="\n".join(lines),
        details=details,
    )


async def _dns_service_snapshot(language: str) -> ExecutionResult:
    operation = "get_dns_runtime"
    if sys.platform != "linux":
        return await dashboard_health_snapshot(operation, language)

    checks = {
        "unbound": "unbound",
        "dnsmasq": "dnsmasq",
        "unbound_resolver": "unbound-resolver",
    }
    results = await asyncio.gather(
        *(_read_openrc_service_state(name, detailed=True) for name in checks.values())
    )
    if all(state == "unknown" for state in results):
        return await dashboard_health_snapshot(operation, language, timeout=0.5)
    states = dict(zip(checks, results, strict=True))
    en = language == "en"
    labels = {
        "running": ("usługa uruchomiona", "service started"),
        "stopped": ("usługa zatrzymana", "service stopped"),
        "unknown": ("brak danych", "unavailable"),
        "starting": ("uruchamianie", "starting"),
        "stopping": ("zatrzymywanie", "stopping"),
        "inactive": ("nieaktywna", "inactive"),
        "crashed": ("awaria procesu", "process crashed"),
    }
    lines = [
        f"{_HEALTH_SERVICES[key][en]} — {labels[state][en]}."
        for key, state in states.items()
    ]
    lines.append(
        "Local OpenRC service state." if en else "Lokalny stan usług w OpenRC."
    )
    return _reply(
        operation, lines, {"services": states, "basis": "openrc_service_status"}
    )


async def _read_openrc_service_state(service: str, *, detailed: bool = False) -> str:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    result = await optional_read(
        run_command_with_timeout(["/sbin/rc-service", service, "status"], timeout=1.5),
        timeout=None,
    )
    if result is None:
        return "unknown"
    states = {0: "running", 3: "stopped"}
    if detailed:
        states.update({4: "stopping", 8: "starting", 16: "inactive", 32: "crashed"})
    return states.get(result[0], "unknown")


async def _standard_dhcp_ipv4_socket() -> bool | None:
    from ...infrastructure.system.subprocess_manager import run_command_with_timeout

    result = await optional_read(
        run_command_with_timeout(
            ["/sbin/ss", "-H", "-4", "-l", "-u", "-n", "sport = :bootps"],
            timeout=0.8,
            quiet_timeout=True,
        ),
        timeout=None,
    )
    if result is None or result[0] != 0:
        return None
    return bool(result[1].strip())


async def dhcp_runtime_snapshot(language: str) -> ExecutionResult:
    from ...network.dhcp_verification import read_leased_ipv4_addresses
    from ...network.zones.services.dhcp_service import DHCPService

    operation = "get_dhcp_runtime"
    en = language == "en"
    if sys.platform != "linux":
        return await dashboard_health_snapshot(operation, language)

    service, socket_present, leases = await asyncio.gather(
        _read_openrc_service_state("dnsmasq", detailed=True),
        _standard_dhcp_ipv4_socket(),
        optional_read(
            read_leased_ipv4_addresses(DHCPService().DHCP_LEASE_FILE), timeout=1.2
        ),
    )
    details: dict = {}
    lines: list[str] = []
    labels = {
        "running": ("uruchomiony", "started"),
        "stopped": ("zatrzymany", "stopped"),
        "stopping": ("zatrzymywanie", "stopping"),
        "starting": ("uruchamianie", "starting"),
        "inactive": ("nieaktywny", "inactive"),
        "crashed": ("awaria procesu", "crashed"),
    }
    if service in labels:
        details["openrc_dnsmasq"] = service
        lines.append(f"dnsmasq (OpenRC) — {labels[service][en]}.")
    else:
        dashboard = await optional_read(
            dashboard_health_snapshot(operation, language), timeout=0.6
        )
        if dashboard is not None and dashboard.success:
            details.update(dashboard.details)
            lines.append(dashboard.message)
        else:
            lines.append(
                "The dnsmasq service state is unavailable."
                if en
                else "Stan usługi dnsmasq jest niedostępny."
            )

    if socket_present is None:
        socket_label = "odczyt niedostępny", "inspection unavailable"
    else:
        details["standard_udp_socket_present"] = socket_present
        socket_label = (
            ("widoczne", "observed") if socket_present else ("brak", "absent")
        )
    lines.append(
        f"Local socket on the standard DHCPv4 server port — {socket_label[en]}."
        if en
        else f"Lokalne gniazdo na standardowym porcie serwera DHCPv4 — {socket_label[en]}."
    )
    if leases is None:
        lines.append(
            "The main lease file is unavailable."
            if en
            else "Brak odczytu głównego pliku dzierżaw."
        )
    else:
        details["active_ipv4_lease_addresses"] = len(leases)
        lines.append(
            f"IPv4 addresses with active leases in the main file — {len(leases)}."
            if en
            else f"Adresy IPv4 z aktywną dzierżawą w głównym pliku — {len(leases)}."
        )
    lines.append(
        "A new lease from a client remains unverified."
        if en
        else "Przydzielenie nowej dzierżawy klientowi pozostaje niezweryfikowane."
    )
    return _reply(operation, lines, details)


async def _fresh_anomaly_stats() -> tuple[dict, int] | None:
    from ...detection.anomaly_detector import ANOMALY_SNAPSHOT_TTL_SEC, anomaly_detector

    stats = await optional_read(anomaly_detector.get_detection_stats())
    if not isinstance(stats, dict):
        return None
    age = _sample_age(stats.get("snapshot_timestamp"))
    if age is None or age >= ANOMALY_SNAPSHOT_TTL_SEC:
        return None
    return stats, age


def _anomaly_age(age: int, en: bool) -> str:
    return (
        f"Detector snapshot — {age} s ago."
        if en
        else f"Odczyt detektora — {age} s temu."
    )


async def ips_config_snapshot(language: str) -> ExecutionResult:
    from ..dashboards.anomaly import _current_ips_posture

    en = language == "en"
    operation = "get_ips_config"
    posture = await optional_read(asyncio.to_thread(_current_ips_posture), timeout=1.0)
    if posture is None or posture["enforcement_mode"] not in _IPS_MODES:
        message = (
            "IPS settings are unavailable." if en else "Ustawienia IPS są niedostępne."
        )
        return _reply(operation, [message], {})
    mode = _IPS_MODES[posture["enforcement_mode"]][en]
    zones = posture["enforcement_zones"]
    enabled_types = posture["auto_types"]
    expiry = posture["auto_expire_hours"]
    scope = (
        ("all zones" if en else "wszystkie strefy") if "*" in zones else str(len(zones))
    )
    lines = [
        (
            f"Configured IPS mode — {mode}. Zone scope — {scope}. Automatic alert types — {len(enabled_types)}. Isolation duration — {expiry} h."
            if en
            else f"Skonfigurowany tryb IPS — {mode}. Zakres stref — {scope}. Typy alertów z automatyczną reakcją — {len(enabled_types)}. Czas izolacji — {expiry} godz."
        )
    ]
    details = {
        key: posture[key]
        for key in (
            "enforcement_mode",
            "auto_critical",
            "auto_types",
            "auto_expire_hours",
            "require_tier_agreement",
            "enforcement_zones",
            "portscan_detection_enabled",
            "bruteforce_detection_enabled",
        )
    }
    return _reply(operation, lines, details)


async def ips_blocked_snapshot(language: str) -> ExecutionResult:
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ..dashboards.anomaly import read_ips_drop_rules

    en = language == "en"
    operation = "get_ips_blocked_inventory"
    rules = await optional_read(read_ips_drop_rules(primary_only=True), timeout=1.5)
    if rules is None:
        message = (
            "Saved IPS block records are unavailable."
            if en
            else "Zapisane reguły blokad IPS są niedostępne."
        )
        return _reply(operation, [message], {})
    sources = {
        mac
        for rule in rules
        if rule.source_mac and (mac := validate_mac_address(rule.source_mac))
    }
    next_expiry = min(
        (rule.expires_at for rule in rules if rule.expires_at is not None), default=None
    )
    lines = [
        (
            f"Unexpired saved IPS block rules — {len(rules)}. Identified source devices — {len(sources)}."
            if en
            else f"Niewygasłe zapisane reguły blokad IPS — {len(rules)}. Rozpoznane urządzenia źródłowe — {len(sources)}."
        )
    ]
    return _reply(
        operation,
        lines,
        {
            "unexpired_saved_rules": len(rules),
            "identified_source_devices": len(sources),
            "next_expiry_at": (
                next_expiry.astimezone(UTC).isoformat(timespec="seconds")
                if next_expiry is not None
                else None
            ),
        },
    )


async def anomaly_snapshot(language: str) -> ExecutionResult:
    from ...core.config import get_config

    en = language == "en"
    mode = get_config().security.IPS_ENFORCEMENT_MODE
    sample = await _fresh_anomaly_stats()
    details: dict = {}
    lines = []
    if mode in _IPS_MODES:
        details["ips_mode"] = mode
        lines.append(
            f"Configured IPS mode — {_IPS_MODES[mode][en]}."
            if en
            else f"Skonfigurowany tryb IPS — {_IPS_MODES[mode][en]}."
        )
    if sample is None:
        lines.append(
            "A recent detector snapshot is unavailable."
            if en
            else "Brak aktualnego odczytu detektora anomalii."
        )
    else:
        stats, age = sample
        details["measurement_age_seconds"] = age
        lines.append(_anomaly_age(age, en))
        if (state := stats.get("system_status")) in {"running", "stopped"}:
            details["detector_state"] = state
            lines.append(
                (
                    "The detector was running."
                    if state == "running"
                    else "The detector was stopped."
                )
                if en
                else (
                    "Detektor działał."
                    if state == "running"
                    else "Detektor był zatrzymany."
                )
            )
        if type(count := stats.get("active_alerts")) is int and count >= 0:
            details["active_alerts"] = count
            lines.append(
                f"Open anomaly alerts — {count}."
                if en
                else f"Otwarte alerty anomalii — {count}."
            )
    return _reply("get_anomaly_status", lines, details)


def _alert_counts(distribution: object) -> dict[str, int] | None:
    if not isinstance(distribution, dict) or any(
        key not in _ALERT_SEVERITY or type(count) is not int or count < 0
        for key, count in distribution.items()
    ):
        return None
    return {key: distribution.get(key, 0) for key in _ALERT_SEVERITY}


def _open_alert_counts(stats: dict, security_only: bool) -> dict[str, int] | None:
    counts = _alert_counts(stats.get("active_severity_distribution"))
    total = stats.get("active_alerts")
    if counts is None or type(total) is not int or sum(counts.values()) != total:
        return None
    if not security_only:
        return counts
    security = _alert_counts(stats.get("active_security_severity_distribution"))
    if security is None or any(security[level] > counts[level] for level in counts):
        return None
    return security


async def anomaly_alerts_snapshot(
    language: str, *, security_only: bool = False, severity: str | None = None
) -> ExecutionResult:
    operation = "get_security_anomaly_alerts" if security_only else "get_anomaly_alerts"
    en = language == "en"
    sample = await _fresh_anomaly_stats()
    if sample is not None:
        stats, age = sample
        counts = _open_alert_counts(stats, security_only)
        if counts is not None and (severity is None or severity in _ALERT_SEVERITY):
            return _anomaly_alert_reply(
                operation, counts, age, severity, en, security_only=security_only
            )
    if security_only:
        message = (
            "A recent count of open security anomaly alerts is unavailable."
            if en
            else "Brak aktualnego odczytu otwartych alertów bezpieczeństwa z detektora anomalii."
        )
    else:
        message = (
            "A recent breakdown of open anomaly alerts is unavailable."
            if en
            else "Brak aktualnego zestawienia otwartych alertów anomalii."
        )
    return _reply(operation, [message], {})


def _anomaly_alert_reply(
    operation: str,
    counts: dict[str, int],
    age: int,
    severity: str | None,
    en: bool,
    *,
    security_only: bool,
) -> ExecutionResult:
    details: dict = {"measurement_age_seconds": age}
    count_key = "active_security_alerts" if security_only else "active_alerts"
    if security_only:
        heading = (
            "Open security anomaly alerts"
            if en
            else "Otwarte alerty bezpieczeństwa z detektora anomalii"
        )
    else:
        heading = "Open anomaly alerts" if en else "Otwarte alerty anomalii"
    if severity is None:
        count = sum(counts.values())
        breakdown = ", ".join(
            f"{labels[en]} {counts[key]}" for key, labels in _ALERT_SEVERITY.items()
        )
        distribution_key = (
            "active_security_severity_distribution"
            if security_only
            else "active_severity_distribution"
        )
        details[distribution_key] = counts
        message = (
            f"{heading} — {count}. Severity — {breakdown}."
            if en
            else f"{heading} — {count}. Ważność — {breakdown}."
        )
    else:
        label = _ALERT_SEVERITY[severity][en]
        count = counts[severity]
        details["severity"] = severity
        message = (
            f"{heading} at {label} severity — {count}."
            if en
            else f"{heading} o ważności „{label}” — {count}."
        )
    details[count_key] = count
    return _reply(operation, [message, _anomaly_age(age, en)], details)


async def _indexed_anomaly_counts(through: datetime) -> tuple[int, int] | None:
    from ...core.database import get_db
    from ...detection.anomaly_detector import INDEX_ANOMALY_ALERT

    db = get_db()
    if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
        return None
    midpoint = (through - timedelta(days=1)).timestamp()
    start = (through - timedelta(days=2)).timestamp()
    async with db.redis_backend.client.pipeline(transaction=True) as pipe:
        pipe.zcount(INDEX_ANOMALY_ALERT, start, nextafter(midpoint, -inf))
        pipe.zcount(INDEX_ANOMALY_ALERT, midpoint, through.timestamp())
        previous, recent = await pipe.execute()
    return previous, recent


async def anomaly_trend_snapshot(language: str) -> ExecutionResult:
    operation = "get_anomaly_trend"
    en = language == "en"
    through = datetime.now(UTC)
    sample = await optional_read(_indexed_anomaly_counts(through), timeout=1.5)
    if sample is None:
        message = (
            "The anomaly alert index in Redis is unavailable."
            if en
            else "Indeks alertów anomalii w Redisie jest niedostępny."
        )
        return _reply(operation, [message], {})
    previous, recent = sample
    if not (previous or recent):
        message = (
            "The index contains no anomaly alerts from the last 48 hours. There is no trend to report."
            if en
            else "W indeksie brak alertów anomalii z ostatnich 48 godzin. Brakuje danych do oceny trendu."
        )
        return _reply(operation, [message], {})
    counts = (
        f"Indexed anomaly alerts in the last 24 hours — {recent}. Previous 24 hours — {previous}."
        if en
        else f"Alerty anomalii w indeksie z ostatnich 24 godzin — {recent}. Poprzednie 24 godziny — {previous}."
    )
    difference = recent - previous
    if difference > 0:
        summary = (
            "More anomaly alerts were indexed."
            if en
            else "Zapisano więcej alertów anomalii."
        )
    elif difference < 0:
        summary = (
            "Fewer anomaly alerts were indexed."
            if en
            else "Zapisano mniej alertów anomalii."
        )
    else:
        summary = (
            "The indexed count is unchanged."
            if en
            else "Liczba alertów w indeksie jest taka sama."
        )
    return _reply(
        operation,
        [summary, counts],
        {
            "source": "redis_anomaly_alert_index",
            "previous_24h": previous,
            "last_24h": recent,
            "difference": difference,
            "through": through.isoformat(),
        },
    )


async def _recent_alert_records() -> tuple[list[object], bool] | None:
    from ...core.database import get_db
    from ...core.worker_mode import is_separate_worker_mode
    from ...detection.anomaly_detector import INDEX_ANOMALY_ALERT, anomaly_detector

    if not is_separate_worker_mode():
        alerts = await anomaly_detector.get_active_alerts()
        return [
            {
                "type": alert.type.value,
                "severity": alert.severity.value,
                "detected_at": alert.detected_at.isoformat(),
                "resolved": alert.resolved,
            }
            for alert in alerts[:_LATEST_ALERT_READ_LIMIT]
        ], len(alerts) > _LATEST_ALERT_READ_LIMIT

    db = get_db()
    if not db.use_redis or not db.redis_backend or not db.redis_backend.client:
        return None
    keys = await db.redis_backend.client.zrevrange(
        INDEX_ANOMALY_ALERT, 0, _LATEST_ALERT_READ_LIMIT
    )
    more_records = len(keys) > _LATEST_ALERT_READ_LIMIT
    record_keys = [
        key.decode() if isinstance(key, bytes) else key
        for key in keys[:_LATEST_ALERT_READ_LIMIT]
    ]
    return await db.mget_primary(record_keys), more_records


def _newest_open_alert(
    records: list[object], more_records: bool
) -> tuple[dict | None, bool]:
    partial = False
    for record in records:
        if not isinstance(record, dict) or type(record.get("resolved")) is not bool:
            partial = True
            continue
        if record["resolved"]:
            continue
        kind, severity = record.get("type"), record.get("severity")
        detected_at = record.get("detected_at")
        age = _sample_age(detected_at)
        if (
            age is not None
            and isinstance(kind, str)
            and kind in _ALERT_TYPES
            and isinstance(severity, str)
            and severity in _ALERT_SEVERITY
        ):
            return {
                "type": kind,
                "severity": severity,
                "detected_at": detected_at,
                "age_seconds": age,
            }, partial
        partial = True
    return None, partial or more_records


async def latest_anomaly_alert_snapshot(language: str) -> ExecutionResult:
    operation = "get_latest_anomaly_alert"
    en = language == "en"
    sample = await optional_read(_recent_alert_records(), timeout=1.5)
    if sample is None:
        message = (
            "Anomaly alert records are unavailable."
            if en
            else "Zapisy alertów anomalii są niedostępne."
        )
        return _reply(operation, [message], {})

    alert, partial = _newest_open_alert(*sample)
    if alert is not None:
        kind = _ALERT_TYPES[alert["type"]][en]
        severity = _ALERT_SEVERITY[alert["severity"]][en]
        stamp = alert["detected_at"]
        lines = [
            (
                f"Most recent open anomaly alert found — {kind}, {severity}, detected at {stamp}."
                if en
                else f"Najnowszy znaleziony otwarty alert anomalii — {kind}. Znaczenie — {severity}. Wykryto {stamp}."
            ),
            (
                "The alert records a detector signal. Review the event in Anomaly detection."
                if en
                else "Alert to sygnał detektora. Szczegóły zdarzenia są w panelu Wykrywanie anomalii."
            ),
        ]
    else:
        lines = [
            (
                "No open anomaly alert found in the records reviewed."
                if en
                else "W sprawdzonych wpisach nie znaleziono otwartego alertu anomalii."
            )
        ]
    if partial:
        lines.append(
            "The records checked were incomplete."
            if en
            else "Odczyt wpisów był częściowy."
        )
    return _reply(
        operation, lines, {"alert": alert, "observation_complete": not partial}
    )


async def anomaly_model_snapshot(language: str) -> ExecutionResult:
    operation = "get_anomaly_model_status"
    en = language == "en"
    sample = await _fresh_anomaly_stats()
    if sample is None:
        message = (
            "A recent model readiness snapshot is unavailable."
            if en
            else "Brak aktualnego odczytu gotowości modelu detekcji."
        )
        return _reply(operation, [message], {})
    stats, age = sample
    enabled, trained = stats.get("ml_enabled"), stats.get("model_trained")
    if enabled is False:
        state = "disabled"
        message = (
            "The detector's ML component was disabled."
            if en
            else "Moduł ML detektora był wyłączony."
        )
    elif enabled is True and trained is True:
        state = "trained"
        message = (
            "Training on observed traffic had completed for at least one model."
            if en
            else "Co najmniej jeden model zakończył trening na zaobserwowanym ruchu."
        )
    elif enabled is True and trained is False:
        state = "untrained"
        message = (
            "Training on observed traffic had yet to complete."
            if en
            else "Trening na zaobserwowanym ruchu jeszcze się nie zakończył."
        )
    else:
        message = (
            "Model readiness was unavailable in the snapshot."
            if en
            else "Odczyt detektora nie zawierał stanu gotowości modelu."
        )
        return _reply(operation, [message, _anomaly_age(age, en)], {})
    details: dict = {"model_state": state, "measurement_age_seconds": age}
    lines = [message, _anomaly_age(age, en)]
    total, ready = stats.get("model_cohorts_total"), stats.get("model_cohorts_trained")
    if (
        enabled
        and type(total) is int
        and type(ready) is int
        and 0 <= ready <= total
        and total > 0
    ):
        details.update(model_cohorts_total=total, model_cohorts_trained=ready)
        lines.append(
            f"Trained traffic groups — {ready} of {total}."
            if en
            else f"Grupy ruchu z wytrenowanym modelem — {ready} z {total}."
        )
    if stats.get("model_cohorts_evicting") is True:
        evictions = stats.get("model_cohort_evictions", 0)
        details["model_cohort_evictions"] = evictions
        details["model_cohorts_evicting"] = True
        lines.append(
            f"Some device baselines were evicted ({evictions}); raise ML_ANOMALY_MAX_COHORTS."
            if en
            else f"Część modeli urządzeń została wyparta ({evictions}); zwiększ ML_ANOMALY_MAX_COHORTS."
        )
    if state == "trained" and stats.get("model_stale") is True:
        lines.append(
            "The detector marked the model as stale."
            if en
            else "Detektor oznaczył model jako nieaktualny."
        )
        details["model_stale"] = True
    return _reply(operation, lines, details)


async def _sni_monitor_runtime(en: bool) -> tuple[list[str], dict]:
    from ...network.tls_fingerprint.capture import tls_capture_backend
    from ...network.tls_fingerprint.sni_observer import sni_observer

    count = await optional_read(sni_observer.retained_count(), timeout=1.0)
    active = tls_capture_backend.supervisor_running
    workers = len(tls_capture_backend.interfaces) if active else 0
    age = sni_observer.retention_write_age()
    details = {
        "capture_supervisor_running": active,
        "capture_workers": workers,
        "retained_observations": count,
        "last_retention_write_age_seconds": age,
    }
    if active:
        capture = (
            f"TLS capture supervisor running on this process. Live interface tasks — {workers}."
            if en
            else f"Nadzór przechwytywania TLS działa w tym procesie. Aktywne zadania interfejsów — {workers}."
        )
    else:
        capture = (
            "The TLS capture supervisor is inactive in this process."
            if en
            else "Nadzór przechwytywania TLS jest nieaktywny w tym procesie."
        )
    if count is None:
        retained = (
            "The Redis observation count is unavailable."
            if en
            else "Brak odczytu liczby zachowanych obserwacji z Redis."
        )
    else:
        retained = (
            f"Observations in the retained recent list — {count}."
            if en
            else f"Obserwacje na liście ostatnich wpisów — {count}."
        )
    if age is None:
        observed = (
            "This process has no confirmed observation write."
            if en
            else "Brak potwierdzonego zapisu obserwacji od uruchomienia tego procesu."
        )
    else:
        observed = (
            f"Last confirmed SNI observation write in this process — {age} s ago."
            if en
            else f"Ostatni potwierdzony zapis obserwacji SNI w tym procesie — {age} s temu."
        )
    return [capture, retained, observed], details


async def sni_observations_snapshot(language: str) -> ExecutionResult:
    from ...core.config import get_config
    from ...network.tls_fingerprint.sni_observer import sni_observer

    en = language == "en"
    operation = "get_sni_observations"
    security = get_config().security
    mode = security.SNI_MODE
    if mode != "monitor":
        label = _SNI_MODES[mode][en]
        message = (
            f"Configured SNI mode — {label}. Retained observations are available in monitoring mode."
            if en
            else f"Skonfigurowany tryb SNI — {label}. Zapisy obserwacji są dostępne w trybie monitorowania."
        )
        return _reply(
            operation, [message], {"sni_mode": mode, "observations_available": False}
        )

    limit = 50
    rows = await optional_read(
        sni_observer.list_recent(limit=limit, require_readable=True), timeout=1.0
    )
    if rows is None or get_config().security.SNI_MODE != "monitor":
        message = (
            "Retained SNI observations are unavailable."
            if en
            else "Zachowane obserwacje SNI są niedostępne."
        )
        return _reply(operation, [message], {})
    ages = [age for row in rows if (age := _sample_age(row.get("ts"))) is not None]
    latest = min(ages, default=None)
    lines = [
        (
            f"Recent retained SNI observations read — {len(rows)}."
            if en
            else f"Odczytane ostatnie obserwacje SNI — {len(rows)}."
        )
    ]
    if latest is not None:
        lines.append(
            f"Newest dated observation — {latest} s ago."
            if en
            else f"Najnowsza obserwacja z datą — {latest} s temu."
        )
    if len(ages) < len(rows):
        lines.append(
            "Some records have unconfirmed timestamps."
            if en
            else "Część wpisów ma niepotwierdzony czas zapisu."
        )
    return _reply(
        operation,
        lines,
        {
            "sni_mode": mode,
            "observations_available": True,
            "sample_limit": limit,
            "sample_count": len(rows),
            "unconfirmed_timestamps": len(rows) - len(ages),
            "latest_observation_age_seconds": latest,
        },
    )


async def sni_snapshot(language: str) -> ExecutionResult:
    from ...core.config import get_config
    from ...network.dns_filter.echconfig_verifier import get_last_check

    en = language == "en"
    security = get_config().security
    mode = security.SNI_MODE
    lines = [
        (
            f"Configured SNI mode — {_SNI_MODES[mode][en]}."
            if en
            else f"Skonfigurowany tryb SNI — {_SNI_MODES[mode][en]}."
        )
    ]
    details: dict = {"sni_mode": mode}
    if mode == "monitor":
        hours = security.SNI_MONITOR_RETENTION_HOURS
        details["retention_hours"] = hours
        lines.append(
            f"Configured retention — {hours} h."
            if en
            else f"Skonfigurowany czas przechowywania — {hours} godz."
        )
        runtime_lines, runtime_details = await _sni_monitor_runtime(en)
        lines.extend(runtime_lines)
        details.update(runtime_details)
    if mode == "hide":
        check = await optional_read(get_last_check()) or {}
        age = _sample_age(check.get("ts"))
        intact = check.get("intact")
        if (
            age is None
            or age > (security.SNI_HIDE_VERIFY_INTERVAL_HOURS + 1) * 3600
            or intact not in {"true", "false"}
        ):
            lines.append(
                "A recent ECH verification result is unavailable."
                if en
                else "Brak aktualnego wyniku weryfikacji ECH."
            )
        else:
            details.update(ech_intact=intact == "true", measurement_age_seconds=age)
            lines.append(
                (
                    "The probe confirmed an ECH parameter in the DNS reply."
                    if intact == "true"
                    else "The probe did not confirm an ECH parameter in the DNS reply."
                )
                if en
                else (
                    "Próba potwierdziła parametr ECH w odpowiedzi DNS."
                    if intact == "true"
                    else "Próba nie potwierdziła parametru ECH w odpowiedzi DNS."
                )
            )
    return _reply("get_sni_status", lines, details)
