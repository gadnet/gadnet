import time

from ...network.dns_filter.dns_stats import (
    DEFAULT_WINDOW_HOURS,
    WINDOW_HOURS,
    dns_stats_aggregator,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_OPERATION = "get_dns_query_counts"


def _query_totals(stats: dict, hours: int, published_at: float, source: str) -> dict:
    queries, blocked = stats.get("queries"), stats.get("blocked")
    start, coverage = stats.get("window_start"), stats.get("coverage_start")
    gaps = stats.get("gaps")
    if not (
        stats.get("window_hours") == hours
        and type(queries) is int
        and type(blocked) is int
        and queries >= 0
        and blocked >= 0
        and type(start) is int
        and type(coverage) in {int, float}
        and 0 <= start <= coverage <= published_at + 1
        and isinstance(gaps, list)
        and all(
            isinstance(gap, dict)
            and type(gap.get("start")) is int
            and type(gap.get("end")) is int
            and start <= gap["start"] <= gap["end"] <= published_at + 1
            for gap in gaps
        )
    ):
        return {}
    if queries == blocked == 0:
        covered_from = coverage
        for gap in sorted(gaps, key=lambda gap: gap["start"]):
            if gap["start"] > covered_from:
                break
            covered_from = max(covered_from, gap["end"])
        if covered_from >= int(published_at):
            return {}
    return {
        "queries": queries,
        "blocked": blocked,
        "window_hours": hours,
        "window_start": start,
        "coverage_start": int(coverage),
        "published_at": int(published_at),
        "snapshot_age_seconds": max(0, int(time.time() - published_at)),
        "source": source,
        "gaps": [{"start": gap["start"], "end": gap["end"]} for gap in gaps],
        "partial": coverage > start or bool(gaps),
    }


async def dns_query_volume_snapshot(
    language: str, *, hours: int = DEFAULT_WINDOW_HOURS
) -> ExecutionResult:
    en = language == "en"
    details: dict = {}
    if hours not in WINDOW_HOURS:
        message = (
            "DNS analytics supports windows of 1, 6 or 24 hours."
            if en
            else "Statystyki DNS są dostępne dla okien 1, 6 lub 24 godzin."
        )
    else:
        sample = await optional_read(
            dns_stats_aggregator.read_volume(hours), timeout=1.5
        )
        if sample is not None:
            stats, published_at, source = sample
            details = _query_totals(stats, hours, published_at, source)
        message = (
            "The DNS monitor's aggregate counts are unavailable."
            if en
            else "Zbiorcze liczniki monitora DNS są niedostępne."
        )
    if details:
        queries, blocked = details["queries"], details["blocked"]
        age = details["snapshot_age_seconds"]
        lines = [
            (
                f"DNS analytics window of up to {hours} h. Observed queries — {queries}. Recorded blocks — {blocked}."
                if en
                else f"Okno statystyk DNS do {hours} godz. Zarejestrowane zapytania — {queries}. Zapisane blokady — {blocked}."
            ),
            f"Reading from {age} s ago." if en else f"Odczyt sprzed {age} s.",
        ]
        if details["partial"]:
            lines.append(
                "The monitor covered only part of the window."
                if en
                else "Dane monitora obejmują tylko część tego okna."
            )
        message = "\n".join(lines)
    return ExecutionResult(
        action=_OPERATION,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )
