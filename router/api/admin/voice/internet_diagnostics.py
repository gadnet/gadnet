import asyncio
from collections import Counter

from .dispatcher import (
    _STATUS_MESSAGES,
    ExecutionResult,
    _internet_verdict,
    wan_connection_snapshot,
)
from .status_sources import optional_read

_FAILURES = {
    "dns": {
        "timeout": ("przekroczony czas", "timed out"),
        "dns_empty": ("brak adresów w odpowiedzi", "no addresses returned"),
        "dns_error": ("błąd rozwiązywania nazwy", "name resolution error"),
    },
    "https": {
        "timeout": ("przekroczony czas", "timed out"),
        "certificate_error": (
            "błąd weryfikacji certyfikatu",
            "certificate validation error",
        ),
        "tls_error": ("błąd TLS", "TLS error"),
        "connection_error": ("błąd połączenia", "connection error"),
        "unexpected_status": ("nieoczekiwany status HTTP", "unexpected HTTP status"),
    },
}


def _append_probe_details(
    lines: list[str], details: dict, panel: dict, en: bool
) -> None:
    probe_rows = panel.get("targets")
    targets = (
        [row for row in probe_rows[:4] if isinstance(row, dict)]
        if isinstance(probe_rows, list)
        else []
    )
    probes = {}
    for kind, labels in _FAILURES.items():
        reported = [row for row in targets if type(row.get(f"{kind}_ok")) is bool]
        if not reported:
            continue
        succeeded = sum(row[f"{kind}_ok"] for row in reported)
        reasons: Counter[str] = Counter()
        for row in reported:
            if not row[f"{kind}_ok"]:
                reason = row.get(f"{kind}_reason")
                code = (
                    reason
                    if isinstance(reason, str) and reason in labels
                    else "unknown"
                )
                reasons[code] += 1
        probes[kind] = {
            "checked": len(reported),
            "passed": succeeded,
            "failures": dict(reasons),
        }
        line = (
            f"{kind.upper()} succeeded at {succeeded} of {len(reported)} targets."
            if en
            else f"{kind.upper()} działa dla {succeeded} z {len(reported)} celów testu."
        )
        if reasons:
            descriptions = [
                f"{labels.get(code, ('przyczyna nieznana', 'reason unknown'))[en]} ({count})"
                for code, count in sorted(reasons.items())
            ]
            line += " " + ", ".join(descriptions) + "."
        lines.append(line)
    if probes:
        details["probes"] = probes
    else:
        lines.append(
            "The measurement has no per-target details."
            if en
            else "Brakuje szczegółów pomiaru dla poszczególnych celów."
        )


def _append_wan_details(
    lines: list[str], details: dict, source: dict, en: bool
) -> None:
    link = {}
    physical = source.get("physical_interface")
    carrier = source.get("carrier")
    if isinstance(physical, str) and type(carrier) is bool:
        link.update(physical_interface=physical, carrier=carrier)
        state = (
            ("sygnał obecny", "link detected")
            if carrier
            else ("brak sygnału", "no link detected")
        )
        lines.append(f"WAN ({physical}) — {state[en]}.")
    assigned = source.get("ipv4_assigned")
    if type(assigned) is bool:
        link["ipv4_assigned"] = assigned
        has_address = (
            ("WAN ma przypisany adres IPv4.", "WAN has an IPv4 address.")
            if assigned
            else ("WAN nie ma przypisanego adresu IPv4.", "WAN has no IPv4 address.")
        )
        lines.append(has_address[en])
    if link:
        details["wan"] = link


async def internet_diagnostics_snapshot(language: str) -> ExecutionResult:
    from ..pwa import get_panel_or_placeholder

    en = language == "en"
    cached_panel, wan = await asyncio.gather(
        optional_read(get_panel_or_placeholder("internet_connectivity"), timeout=0.8),
        optional_read(wan_connection_snapshot(language), timeout=0.8),
    )
    panel = cached_panel if isinstance(cached_panel, dict) else {}
    verdict = _internet_verdict(panel)
    lines = [_STATUS_MESSAGES[verdict][en]]
    details: dict = {"status": verdict}
    if verdict != "unknown":
        age = panel.get("_age_seconds")
        if type(age) is int and age >= 0:
            details["measurement_age_seconds"] = age
            lines.append(
                f"The router ran the probes {age} s ago."
                if en
                else f"Router wykonał pomiar {age} s temu."
            )
        _append_probe_details(lines, details, panel, en)
    if wan is not None:
        _append_wan_details(lines, details, wan.details, en)
    lines.append(
        "Connectivity from a client device requires a separate check."
        if en
        else "Połączenie z urządzenia w sieci wymaga osobnego sprawdzenia."
    )
    message = "\n".join(lines)
    return ExecutionResult(
        success=verdict != "unknown" or "wan" in details,
        action="get_internet_diagnostics",
        message=message,
        speech_text=message,
        details=details,
    )
