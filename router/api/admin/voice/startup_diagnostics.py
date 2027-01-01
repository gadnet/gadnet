import re
from datetime import UTC, datetime

from ...monitoring import admin_readiness
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_PHASE_ID = re.compile(r"[0-9]{1,2}(?:\.[0-9a-z]{1,4}){0,3}")
_PHASE_LABELS = {
    "1.vpn": ("reguły blokujące VPN", "VPN blocking policy"),
    "3.vpn": ("trasy domyślne VPN", "VPN default routes"),
    "3.1": ("reguły zapory dla certyfikatów", "certificate firewall rules"),
    "3.2": ("powiązania adresów administratora", "admin address bindings"),
    "3.2b": ("liczniki przydziałów w strefach", "zone assignment counters"),
    "3.2c": ("dostęp administratora między mostami", "cross-bridge admin access"),
    "3.3": ("gotowość stref po konfiguracji", "setup zone readiness"),
    "3.4": ("przełączenie DNS z trybu konfiguracji", "captive DNS handoff"),
    "3.5": ("usługi API panelu", "admin API services"),
    "3.5.b0": ("wstępne odczyty sekcji panelu", "dashboard panel warm-up"),
    "3.5.b": ("wstępne przygotowanie pulpitu", "dashboard prewarm"),
    "3.6": ("reguły filtrowania DNS", "DNS filtering policy"),
    "3.6b": ("nasłuch portalu", "captive portal listener"),
    "3.7": ("zarządzane przełączniki", "managed switches"),
    "3.8": ("rozwiązywanie nazw DNS przy starcie", "startup DNS resolution"),
    "4.vpn": ("zwolnienie blokady przekazywania IPv4", "IPv4 forwarding gate release"),
}
_ISSUE_LABELS = {
    "stage_transition_pending": (
        "router jest nadal w trybie konfiguracji",
        "router is still in setup mode",
    ),
    "finalize_incomplete": (
        "ostatni etap konfiguracji nie zakończył się",
        "last setup stage did not finish",
    ),
    "restart_in_progress": ("GADNET uruchamia się ponownie", "GADNET is restarting"),
    "zone_manager_init_failed": (
        "nie uruchomiono obsługi stref",
        "network zones failed to start",
    ),
    "firewall_init_failed": ("nie uruchomiono zapory", "firewall failed to start"),
    "backend_unhealthy": (
        "kontrola usług wykazała awarię",
        "core service checks failed",
    ),
    "backend_degraded": (
        "część usług działa w ograniczonym zakresie",
        "some services are degraded",
    ),
    "last_restart_with_issues": (
        "ostatnie ponowne uruchomienie zgłosiło problemy",
        "the last restart reported issues",
    ),
}


def _reply(
    operation: str, message: str, *, success: bool = True, **details: object
) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )


def _completed_at(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    try:
        stamp = datetime.fromisoformat(raw)
        if stamp.tzinfo is not None:
            return stamp.astimezone(UTC).isoformat()
    except (ValueError, OverflowError):
        return None
    return None


def _phase_label(phase: str, en: bool) -> str:
    names = _PHASE_LABELS.get(phase)
    if names:
        return f"{names[en]} ({phase})"
    return f"{'phase' if en else 'etap'} {phase}"


async def startup_status_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_startup_status"
    sample = admin_readiness.read_startup_snapshot()
    completed = _completed_at(sample["completed_at"])
    raw_duration = sample["yield_at_ms"]
    duration = raw_duration if type(raw_duration) is int and raw_duration >= 0 else None
    phases = {
        phase: record["status"]
        for phase, record in sample["phases"].items()
        if _PHASE_ID.fullmatch(phase)
        and record.get("status") in ("ok", "failed", "skipped")
    }
    if not phases and completed is None:
        message = (
            "The startup record for the running GADNET process is unavailable."
            if en
            else "Brak danych o uruchomieniu bieżącego procesu GADNET."
        )
        return _reply(operation, message, success=False)

    failed = [
        _phase_label(phase, en)
        for phase, status in phases.items()
        if status == "failed"
    ]
    skipped = sum(status == "skipped" for status in phases.values())
    ok = sum(status == "ok" for status in phases.values())
    if completed is None:
        first = (
            "There is no recorded startup completion time."
            if en
            else "Brak zapisanego czasu zakończenia uruchamiania."
        )
    else:
        first = (
            f"The running GADNET process recorded startup completion at {completed}."
            if en
            else f"Zakończenie uruchamiania aplikacji GADNET zapisano o {completed}."
        )
    counts = (
        f"Recorded phases — successful {ok}, failed {len(failed)}, skipped {skipped}."
        if en
        else f"Zapisane etapy — udane {ok}, nieudane {len(failed)}, pominięte {skipped}."
    )
    message = first
    if duration is not None and completed is not None:
        seconds = f"{duration / 1000:.1f}"
        message += (
            f" Application startup took {seconds} s."
            if en
            else f" Uruchamianie aplikacji trwało {seconds.replace('.', ',')} s."
        )
    message += f" {counts}"
    if failed:
        prefix = "Failed phases" if en else "Nieudane etapy"
        message += f" {prefix} — {', '.join(failed)}."
    return _reply(
        operation,
        message,
        completed_at=completed,
        duration_ms=duration,
        phases=phases,
    )


def _readiness_issue(
    issue: admin_readiness.ReadinessIssue, en: bool
) -> tuple[str, str]:
    code = issue.code
    if (
        code == "stage_transition_pending"
        and issue.detail == "certificate_not_installed"
    ):
        label = (
            "setup is waiting for the administrator certificate"
            if en
            else "konfiguracja czeka na certyfikat administratora"
        )
        return "certificate_not_installed", label
    known = _ISSUE_LABELS.get(code)
    if known is not None:
        return code, known[en]
    key, _, phase = code.partition(":")
    if key == "startup_phase_failed" and _PHASE_ID.fullmatch(phase):
        label = "failed during startup" if en else "wystąpił błąd podczas uruchamiania"
        return code, f"{_phase_label(phase, en)} — {label}"
    return "unclassified", (
        "unclassified issue" if en else "problem bez rozpoznanego typu"
    )


async def admin_readiness_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_admin_readiness"
    sample = await optional_read(admin_readiness.collect_admin_readiness())
    if sample is None:
        message = (
            "The current admin panel readiness verdict is unavailable."
            if en
            else "Bieżąca ocena gotowości panelu administratora jest niedostępna."
        )
        return _reply(operation, message, success=False)

    if sample.ready:
        message = (
            "The readiness check allows the admin panel to open."
            if en
            else "Kontrola gotowości pozwala otworzyć panel administratora."
        )
    else:
        message = (
            "The readiness check is blocking the admin panel."
            if en
            else "Kontrola gotowości blokuje otwarcie panelu administratora."
        )
    health = sample.health_status
    if health not in {"healthy", "degraded", "unhealthy"}:
        health = "unknown"
        message += (
            " The service health reading is unavailable."
            if en
            else " Brak wyniku bieżącej kontroli usług."
        )
    issues = []
    for issue in sorted(sample.issues, key=lambda item: not item.blocking):
        code, label = _readiness_issue(issue, en)
        issues.append({"code": code, "label": label, "blocking": issue.blocking})
    if issues:
        labels = ", ".join(str(issue["label"]) for issue in issues[:8])
        prefix = "Reported issues" if en else "Zgłoszone problemy"
        message += f" {prefix} — {labels}"
        message += "…" if len(issues) > 8 else "."
    return _reply(
        operation,
        message,
        ready=sample.ready,
        health_status=health,
        restart_in_progress=sample.restart_in_progress,
        issues=[
            {"code": issue["code"], "blocking": issue["blocking"]} for issue in issues
        ],
    )
