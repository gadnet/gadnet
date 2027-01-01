from ...monitoring.metrics_history import summarize_series
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_METRICS = {
    "cpu_percent": ("Wykorzystanie CPU", "CPU utilization", "%"),
    "cpu_temp": ("Temperatura CPU", "CPU temperature", " °C"),
    "ram_percent": ("Wykorzystanie RAM", "RAM utilization", "%"),
    "dns_qps": ("Zapytania DNS na sekundę", "DNS queries per second", ""),
    "dns_blocked_per_min": ("Blokady DNS na minutę", "DNS blocks per minute", ""),
    "threats_blocked": ("Aktywne alerty anomalii", "Open anomaly alerts", ""),
    "failed_auth": (
        "Nieudane logowania w 24-godzinnych odczytach panelu",
        "Failed sign-ins in 24-hour dashboard counts",
        "",
    ),
}


async def metric_history_snapshot(
    language: str, *, target: str | None = None, hours: int | None = None
) -> ExecutionResult:
    en = language == "en"
    name = target or "cpu_percent"
    requested_window = (hours or 1) * 3600
    details: dict = {}
    if name not in _METRICS:
        message = (
            "The requested metric has no assistant history view."
            if en
            else "Brak odczytu historii tego pomiaru."
        )
    else:
        labels = _METRICS[name]
        label = labels[en]
        result = await optional_read(
            summarize_series(name, requested_window), timeout=1.5
        )
        if result is None:
            message = (
                f"{label}. No samples are available in the requested history window."
                if en
                else f"{label}. Brak próbek w dostępnym okresie."
            )
        else:
            details = {
                **result,
                "metric": name,
                "requested_window_seconds": requested_window,
            }
            message = _format_summary(label, labels[2], details, en)
    return ExecutionResult(
        action="get_metric_history",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _format_summary(label: str, unit: str, stats: dict, en: bool) -> str:
    average = f"{stats['average']:g}{unit}"
    minimum = f"{stats['minimum']:g}{unit}"
    maximum = f"{stats['maximum']:g}{unit}"
    first = f"{stats['first']:g}{unit}"
    latest = f"{stats['latest']:g}{unit}"
    age = stats["latest_sample_age_seconds"]
    count = stats["sample_count"]
    minutes = stats["window_seconds"] / 60
    if en:
        lines = [
            f"{label}. Last {minutes:g} min. Samples — {count}.",
            f"Sample average — {average}. Recorded minimum — {minimum}. Recorded maximum — {maximum}.",
            f"First sample — {first}. Latest sample — {latest}, {age} s ago.",
        ]
    else:
        lines = [
            f"{label}. Ostatnie {minutes:g} min. Liczba próbek — {count}.",
            f"Średnia z próbek — {average}. Najniższy pomiar — {minimum}. Najwyższy pomiar — {maximum}.",
            f"Pierwsza próbka — {first}. Ostatnia próbka — {latest}, {age} s temu.",
        ]
    if stats["window_seconds"] < stats["requested_window_seconds"]:
        lines.append(
            "The stored history covers a shorter window."
            if en
            else "Zapisana historia obejmuje krótszy okres."
        )
    if stats["partial"]:
        lines.append(
            "Sample coverage in this window is incomplete."
            if en
            else "Próbki obejmują tylko część tego okresu."
        )
    return "\n".join(lines)
