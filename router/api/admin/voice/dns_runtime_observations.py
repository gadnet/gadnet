from .dispatcher import ExecutionResult
from .status_sources import optional_read


def _reply(action: str, message: str, details: dict | None = None) -> ExecutionResult:
    return ExecutionResult(
        action=action,
        success=details is not None,
        message=message,
        speech_text=message,
        details=details or {},
    )


async def dns_refresh_jobs_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.runtime_status import read_dns_runtime_summary

    action = "get_dns_refresh_jobs"
    en = language == "en"
    data = await optional_read(read_dns_runtime_summary("refresh_jobs"), timeout=1.0)
    if data is None:
        return _reply(
            action,
            (
                "The active DNS refresh schedule is unavailable."
                if en
                else "Odczyt aktywnego harmonogramu odświeżania DNS jest niedostępny."
            ),
        )
    message = (
        f"Scheduled DNS refresh jobs — {data['total']}. DNS lists — {data['list_jobs']}, category sources — {data['category_jobs']}."
        if en
        else f"Zadania odświeżania DNS — {data['total']}. Listy DNS — {data['list_jobs']}, źródła kategorii — {data['category_jobs']}."
    )
    if data["preview"]:
        next_job = data["preview"][0]
        message += (
            f" Next — {next_job['name']}, {next_job['next_run']}."
            if en
            else f" Najbliższe zadanie — {next_job['name']}, {next_job['next_run']}."
        )
    return _reply(action, message, data)


async def dns_ech_observations_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.ech_observer import ech_observer
    from ...network.tls_fingerprint.capture import tls_capture_backend

    action = "get_dns_ech_observations"
    en = language == "en"
    stats = ech_observer.get_stats()
    recent = ech_observer.list_recent(limit=1)
    active = tls_capture_backend.supervisor_running
    workers = len(tls_capture_backend.interfaces) if active else 0
    data = {
        "capture_running": active,
        "capture_interfaces": workers,
        "observations_total": stats["observations_total"],
        "tracked_pairs": stats["tracked_pairs"],
        "last_retained_unix": recent[0]["last_seen_unix"] if recent else None,
    }
    if workers:
        message = (
            f"TLS capture is running on {workers} interfaces."
            if en
            else f"Przechwytywanie TLS działa na {workers} interfejsach."
        )
    else:
        message = (
            "No active TLS capture interfaces are reported."
            if en
            else "Brak aktywnych interfejsów przechwytywania TLS."
        )
    count = data["observations_total"]
    message += (
        f" ECH extensions seen in this process — {count}. Detection alone does not confirm that ECH was accepted."
        if en
        else f" Rozszerzenia ECH zaobserwowane w tym procesie — {count}. Samo wykrycie rozszerzenia nie potwierdza uzgodnienia ECH."
    )
    return _reply(action, message, data)


async def dns_c2_suspects_snapshot(language: str) -> ExecutionResult:
    from ...network.dns_filter.runtime_status import read_dns_runtime_summary

    action = "get_dns_c2_suspects"
    en = language == "en"
    data = await optional_read(read_dns_runtime_summary("c2"), timeout=1.0)
    if data is None:
        return _reply(
            action,
            (
                "The DNS C2 detector snapshot is unavailable."
                if en
                else "Stan detektora C2 w DNS jest niedostępny."
            ),
        )
    if not data["monitor_running"]:
        state = (
            "The DNS query monitor is inactive."
            if en
            else "Monitor zapytań DNS jest nieaktywny."
        )
    elif data["enabled"]:
        state = (
            "The DNS C2 detector is enabled."
            if en
            else "Detektor C2 w DNS jest włączony."
        )
    else:
        state = (
            "The DNS C2 detector is disabled."
            if en
            else "Detektor C2 w DNS jest wyłączony."
        )
    message = state + (
        f" Retained candidate signals — {data['retained']}. Review them as leads, since they do not prove an infection."
        if en
        else f" Zachowane sygnały do sprawdzenia — {data['retained']}. Sam sygnał nie potwierdza infekcji."
    )
    return _reply(action, message, data)
