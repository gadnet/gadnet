import asyncio
import re
from collections.abc import Iterable

from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

_EVENT_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_:.-]{0,127}")
_EXAMPLES_IN_REPLY = 12


def _event_identifiers(values: Iterable[str]) -> list[str]:
    return [value for value in values if _EVENT_IDENTIFIER.fullmatch(value)]


def _event_examples(identifiers: list[str], en: bool) -> str:
    examples = ", ".join(identifiers[:_EXAMPLES_IN_REPLY])
    remaining = len(identifiers) - _EXAMPLES_IN_REPLY
    if remaining > 0:
        examples += f" (+{remaining})"
    return examples or ("none" if en else "brak")


async def audit_viewer_snapshot(language: str) -> ExecutionResult:
    from ..routes.audit import audit_viewer_settings

    en = language == "en"
    operation = "get_audit_viewer_settings"
    settings = await optional_read(
        asyncio.to_thread(audit_viewer_settings), timeout=0.8
    )
    if settings is None:
        message = (
            "The audit viewer settings could not be read."
            if en
            else "Nie udało się odczytać ustawień widoku audytu."
        )
        return _reply(operation, message, success=False)

    excluded = settings["excluded_events_default"]
    identifiers = _event_identifiers(excluded)
    if en:
        message = (
            "Audit viewer — {default_limit} rows per page by default, maximum {max_limit}. "
            "Filter scanning stops at {scan_cap} indexed entries. Configured retention — "
            "security {retention_days} days, authentication {auth_retention_days} days."
        )
        exclusion_label = "Hidden from the viewer by default"
        fallback = "Some configured filter values could not be displayed."
    else:
        message = (
            "Widok audytu — domyślnie {default_limit} wpisów na stronę, maksymalnie {max_limit}. "
            "Filtrowanie sprawdza do {scan_cap} wpisów indeksu. Ustawiony okres przechowywania — "
            "zdarzenia bezpieczeństwa {retention_days} dni, uwierzytelnianie {auth_retention_days} dni."
        )
        exclusion_label = "Typy domyślnie ukryte w widoku"
        fallback = "Nie można wyświetlić części ustawionych wartości filtra."
    message = message.format(**settings)
    if len(identifiers) == len(excluded) or identifiers:
        message += f" {exclusion_label} — {_event_examples(identifiers, en)}."
    if len(identifiers) != len(excluded):
        message += f" {fallback}"
    return _reply(
        operation,
        message,
        default_limit=settings["default_limit"],
        max_limit=settings["max_limit"],
        scan_cap=settings["scan_cap"],
        retention_days=settings["retention_days"],
        auth_retention_days=settings["auth_retention_days"],
        excluded_count=len(excluded),
        excluded_event_types=identifiers[:_EXAMPLES_IN_REPLY],
    )


async def audit_event_types_snapshot(language: str) -> ExecutionResult:
    from ..routes._audit_query import (
        AUDIT_EVENT_TYPE_SAMPLE_PER_INDEX,
        read_recent_audit_event_types,
    )

    en = language == "en"
    operation = "get_audit_event_types"
    sample = await optional_read(
        read_recent_audit_event_types(primary_only=True), timeout=1.5
    )
    if sample is None:
        message = (
            "The current Redis audit indexes could not be read."
            if en
            else "Nie udało się odczytać aktualnych indeksów audytu w Redisie."
        )
        return _reply(operation, message, success=False)

    identifiers = _event_identifiers(sample.event_types)
    if en:
        heading = f"Found {len(identifiers)} event types in the recent indexed sample ({sample.indexed_rows} entries)."
        examples = "Types"
        partial = "Some entries or event names could not be read."
    else:
        heading = f"W próbce ostatnich zdarzeń z indeksów ({sample.indexed_rows} wpisów) znaleziono {len(identifiers)} typów."
        examples = "Typy"
        partial = "Nie udało się odczytać części wpisów lub nazw typów."
    message = f"{heading} {examples} — {_event_examples(identifiers, en)}."
    if sample.unclassified_rows or len(identifiers) < len(sample.event_types):
        message += f" {partial}"
    return _reply(
        operation,
        message,
        indexed_rows=sample.indexed_rows,
        unclassified_rows=sample.unclassified_rows,
        sample_limit_per_index=AUDIT_EVENT_TYPE_SAMPLE_PER_INDEX,
        event_type_count=len(identifiers),
        event_types=identifiers[:_EXAMPLES_IN_REPLY],
    )
