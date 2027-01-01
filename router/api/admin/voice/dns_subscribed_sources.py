from uuid import UUID

from ...network.dns_filter.models import DNSListSource, ListType
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_PREVIEW = 6
_ERROR_REASONS = {
    "fetch": ("nie udało się pobrać listy", "the list could not be fetched"),
    "checksum": ("suma kontrolna się nie zgadza", "the checksum did not match"),
    "empty": ("pobrana lista była pusta", "the downloaded list was empty"),
    "shrink": (
        "lista zbyt mocno się skurczyła",
        "the list shrank beyond the allowed limit",
    ),
    "interrupted": ("próba została przerwana", "the attempt was interrupted"),
}


def _reply(
    operation: str, message: str, details: dict | None = None
) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=details is not None,
        message=message,
        speech_text=message,
        details=details or {},
    )


def _source_name(source: DNSListSource) -> str:
    return " ".join(source.name.split())


def _source_preview(source: DNSListSource) -> dict:
    return {
        "name": _source_name(source),
        "list_type": source.list_type.value,
        "enabled": source.enabled,
        "status": source.status.value,
        "last_recorded_entries": source.domain_count,
        "last_refresh": (
            source.last_refresh.isoformat() if source.last_refresh else None
        ),
        "refresh_error_recorded": bool(source.last_error_code or source.last_error),
    }


async def _list_sources() -> list[DNSListSource]:
    from ...network.dns_filter.manager import dns_filter_manager

    return await dns_filter_manager.list_sources(
        require_complete=True, primary_only=True
    )


def _unavailable(operation: str, en: bool) -> ExecutionResult:
    return _reply(
        operation,
        (
            "The saved DNS subscriptions are unavailable."
            if en
            else "Odczyt zapisanych subskrypcji DNS jest niedostępny."
        ),
    )


async def dns_subscribed_sources_snapshot(language: str) -> ExecutionResult:
    operation = "get_dns_subscribed_sources"
    en = language == "en"
    sources = await optional_read(_list_sources(), timeout=1.5)
    if sources is None:
        return _unavailable(operation, en)
    enabled = sum(source.enabled for source in sources)
    errors = sum(
        bool(source.last_error_code or source.last_error) for source in sources
    )
    preview = [_source_preview(source) for source in sources[:_PREVIEW]]
    message = (
        f"Saved DNS subscriptions: {len(sources)}. Enabled: {enabled}. With a recorded refresh error: {errors}."
        if en
        else f"Zapisane subskrypcje DNS: {len(sources)}. Włączone: {enabled}. Z zapisanym błędem odświeżania: {errors}."
    )
    if preview:
        names = ", ".join(item["name"] for item in preview)
        message += f" Shown — {names}." if en else f" Widoczne źródła — {names}."
    if len(sources) > len(preview):
        message += (
            " Open External DNS filtering sources for the full list."
            if en
            else " Pełna lista jest w panelu Zewnętrzne źródła filtrowania DNS."
        )
    return _reply(
        operation,
        message,
        {
            "total": len(sources),
            "enabled": enabled,
            "with_refresh_error": errors,
            "preview": preview,
        },
    )


async def _matching_sources(target: str) -> list[DNSListSource]:
    from ...network.dns_filter.manager import dns_filter_manager

    try:
        source_id = str(UUID(target))
    except ValueError:
        name = " ".join(target.split()).casefold()
        return [
            row for row in await _list_sources() if _source_name(row).casefold() == name
        ]
    source = await dns_filter_manager.get_source(source_id, primary_only=True)
    return [source] if source else []


async def dns_subscribed_source_detail_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    operation = "get_dns_subscribed_source_detail"
    en = language == "en"
    if not target or not target.strip() or len(target) > 100:
        return _reply(
            operation,
            (
                "Specify the subscription name or ID."
                if en
                else "Podaj nazwę lub identyfikator subskrypcji."
            ),
        )
    matches = await optional_read(_matching_sources(target.strip()), timeout=1.5)
    if matches is None:
        return _unavailable(operation, en)
    if not matches:
        return _reply(
            operation,
            (
                "No subscription matches that name or ID."
                if en
                else "Brak subskrypcji o tej nazwie lub identyfikatorze."
            ),
        )
    if len(matches) > 1:
        return _reply(
            operation,
            (
                "Several subscriptions have that name. Find the ID in External DNS filtering sources."
                if en
                else "Kilka subskrypcji ma tę nazwę. Sprawdź identyfikator w panelu Zewnętrzne źródła filtrowania DNS."
            ),
        )
    source = matches[0]
    details = _source_preview(source)
    last_attempt = source.last_attempt.isoformat() if source.last_attempt else None
    reason = _ERROR_REASONS.get(source.last_error_code or "")
    details.update(
        last_attempt=last_attempt,
        refresh_interval_minutes=source.refresh_interval_minutes,
        refresh_error_reason=source.last_error_code if reason else None,
    )
    kind = (
        ("lista zezwalająca", "allowlist")
        if source.list_type == ListType.WHITELIST
        else ("lista blokująca", "blocklist")
    )[en]
    state = (("włączona", "enabled") if source.enabled else ("wyłączona", "disabled"))[
        en
    ]
    missing = "no record" if en else "brak zapisu"
    if en:
        message = (
            f"{details['name']} — {kind}, {state}. Last recorded entries: {source.domain_count}. "
            f"Last successful refresh: {details['last_refresh'] or missing}. Last attempt: {last_attempt or missing}."
        )
    else:
        message = (
            f"{details['name']} — {kind}, {state}. Ostatnia zapisana liczba wpisów: {source.domain_count}. "
            f"Ostatnie udane odświeżenie: {details['last_refresh'] or missing}. Ostatnia próba: {last_attempt or missing}."
        )
    if details["refresh_error_recorded"]:
        error = (
            reason[en]
            if reason
            else ("brak zapisanego powodu", "no reason was recorded")[en]
        )
        message += (
            f" Recorded refresh error — {error}."
            if en
            else f" Zapisany błąd odświeżania — {error}."
        )
    return _reply(operation, message, details)
