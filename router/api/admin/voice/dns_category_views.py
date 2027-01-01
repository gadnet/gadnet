from heapq import nsmallest
from uuid import UUID

from ...network.dns_filter.category_manager import (
    DOMAIN_CATEGORY_METADATA,
    category_manager,
)
from ...network.dns_filter.models import CategorySource, DomainCategory
from .dispatcher import ExecutionResult
from .inventory_index import normalized
from .status_sources import optional_read

_PREVIEW = 6
_POLISH_NAMES = {
    "malware": "Złośliwe oprogramowanie",
    "phishing": "Phishing",
    "ransomware": "Ransomware",
    "cryptojacking": "Kopanie kryptowalut",
    "adult": "Treści dla dorosłych",
    "gambling": "Hazard",
    "drugs": "Narkotyki",
    "violence": "Przemoc",
    "weapons": "Broń",
    "dating": "Randki",
    "social_networks": "Media społecznościowe",
    "streaming": "Streaming",
    "games": "Gry",
    "shopping": "Zakupy",
    "news": "Wiadomości",
    "advertising": "Reklamy",
    "tracker": "Śledzenie",
    "audio_video": "Audio i wideo",
    "forums": "Fora",
    "webmail": "Poczta internetowa",
    "chat": "Komunikatory",
    "vpn": "VPN",
    "mixed_adult": "Mieszane treści dla dorosłych",
    "warez": "Warez",
    "p2p": "P2P",
    "hacking": "Hacking",
    "redirect": "Przekierowania",
    "custom": "Własna",
}


def _category_name(category: DomainCategory, language: str) -> str:
    fallback = category.value.replace("_", " ").title()
    if language == "en":
        return DOMAIN_CATEGORY_METADATA.get(category, {}).get("name", fallback)
    return _POLISH_NAMES.get(category.value, fallback)


def _resolve_category(target: str | None) -> DomainCategory | None:
    if not target:
        return None
    requested = normalized(target)
    return next(
        (
            category
            for category in DomainCategory
            if requested
            in {
                normalized(category.value),
                normalized(_category_name(category, "en")),
                normalized(_category_name(category, "pl")),
            }
        ),
        None,
    )


def _reply(action: str, message: str, data: dict | None = None) -> ExecutionResult:
    return ExecutionResult(
        action=action,
        success=data is not None,
        message=message,
        speech_text=message,
        details=data or {},
    )


def _source_summary(row: CategorySource, language: str) -> dict:
    return {
        "name": " ".join(row.name.split())[:100],
        "category": row.category.value,
        "category_name": _category_name(row.category, language),
        "enabled": row.enabled,
        "last_recorded_entries": row.domain_count,
        "refresh_hours": row.refresh_hours,
        "last_refresh": row.last_refresh.isoformat() if row.last_refresh else None,
        "last_refresh_error": bool(row.last_error),
    }


async def dns_categories_snapshot(language: str) -> ExecutionResult:
    action = "get_dns_categories"
    en = language == "en"
    stats = await optional_read(
        category_manager.get_category_statistics(primary_only=True), timeout=1.5
    )
    if stats is None:
        return _reply(
            action,
            (
                "The DNS category catalog is unavailable."
                if en
                else "Katalog kategorii DNS jest niedostępny."
            ),
        )
    categories = [
        {
            "id": row.category.value,
            "name": _category_name(row.category, language),
            "sources": row.source_count,
            "enabled_sources": row.enabled_sources,
            "last_recorded_entries": row.domain_count,
        }
        for row in stats.categories
    ]
    examples = ", ".join(str(row["name"]) for row in categories[:_PREVIEW])
    total = len(categories)
    message = (
        f"DNS categories in the catalog — {total}. Examples — {examples}. See DNS filtering → DNS policies for the full list."
        if en
        else f"Kategorie DNS w katalogu — {total}. Przykłady — {examples}. Pełną listę znajdziesz w Filtrowanie domen (DNS) → Polityki DNS."
    )
    return _reply(action, message, {"total": total, "categories": categories})


async def dns_category_sources_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    action = "get_dns_category_sources"
    en = language == "en"
    category = _resolve_category(target)
    if target and category is None:
        return _unknown_category(action, en)
    sources = await optional_read(
        category_manager.list_category_sources(category, primary_only=True), timeout=1.5
    )
    if sources is None:
        return _unavailable_sources(action, en)
    preview = [_source_summary(row, language) for row in sources[:_PREVIEW]]
    enabled = sum(row.enabled for row in sources)
    message = (
        f"Configured DNS category sources — {len(sources)}, enabled — {enabled}."
        if en
        else f"Skonfigurowane źródła kategorii DNS — {len(sources)}, włączone — {enabled}."
    )
    if category is not None:
        message = f"{_category_name(category, language)}. {message}"
    if preview:
        shown = ", ".join(row["name"] for row in preview)
        message += f" Shown — {shown}." if en else f" Widoczne źródła — {shown}."
    return _reply(
        action,
        message,
        {
            "category": category.value if category else None,
            "total": len(sources),
            "enabled": enabled,
            "preview": preview,
        },
    )


async def dns_category_source_detail_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    action = "get_dns_category_source_detail"
    en = language == "en"
    if not target or len(target) > 128:
        return _reply(
            action,
            (
                "Specify the source name or ID."
                if en
                else "Podaj nazwę lub identyfikator źródła."
            ),
        )
    sources = await optional_read(
        category_manager.list_category_sources(primary_only=True), timeout=1.5
    )
    if sources is None:
        return _unavailable_sources(action, en)
    try:
        source_id = str(UUID(target))
    except ValueError:
        source_id = target
    matches = [row for row in sources if row.source_id == source_id]
    if not matches:
        requested = " ".join(target.split()).casefold()
        matches = [
            row for row in sources if " ".join(row.name.split()).casefold() == requested
        ]
    if not matches:
        return _reply(
            action,
            (
                "No saved source has that name or ID."
                if en
                else "Brak zapisanego źródła o tej nazwie lub identyfikatorze."
            ),
        )
    if len(matches) > 1:
        ids = ", ".join(row.source_id for row in matches[:_PREVIEW])
        return _reply(
            action,
            (
                f"Several sources share that name. Specify the source ID. {ids}."
                if en
                else f"Kilka źródeł ma tę nazwę. Podaj identyfikator źródła. {ids}."
            ),
        )
    data = _source_summary(matches[0], language)
    if en:
        state = "enabled" if data["enabled"] else "disabled"
        message = (
            f"{data['name']} — {data['category_name']}, {state}. "
            f"Last recorded entries — {data['last_recorded_entries']}. "
            f"Refresh interval — {data['refresh_hours']} h."
        )
    else:
        state = "włączone" if data["enabled"] else "wyłączone"
        message = (
            f"{data['name']} — {data['category_name']}, źródło {state}. "
            f"Ostatnia zapisana liczba wpisów — {data['last_recorded_entries']}. "
            f"Odstęp między odświeżeniami — {data['refresh_hours']} godz."
        )
    if data["last_refresh_error"]:
        message += (
            " A refresh error is recorded." if en else " Zapisano błąd odświeżania."
        )
    from_refresh = data["last_refresh"]
    if from_refresh:
        message += (
            f" Last recorded successful refresh — {from_refresh}."
            if en
            else f" Ostatnie udane odświeżenie — {from_refresh}."
        )
    return _reply(action, message, data)


async def dns_category_detail_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    action = "get_dns_category_detail"
    en = language == "en"
    category = _resolve_category(target)
    if category is None:
        return _unknown_category(action, en)
    sources = await optional_read(
        category_manager.list_category_sources(category, primary_only=True), timeout=1.5
    )
    if sources is None:
        return _unavailable_sources(action, en)
    domains = await optional_read(
        category_manager.get_category_domains(
            category, primary_only=True, sources=sources
        ),
        timeout=1.5,
    )
    name = _category_name(category, language)
    enabled = sum(row.enabled for row in sources)
    message = (
        f"{name} — enabled sources {enabled} of {len(sources)}."
        if en
        else f"{name} — włączone źródła {enabled} z {len(sources)}."
    )
    data: dict = {
        "category": category.value,
        "name": name,
        "sources": len(sources),
        "enabled_sources": enabled,
        "source_preview": [
            _source_summary(row, language) for row in sources[:_PREVIEW]
        ],
    }
    if data["source_preview"]:
        names = ", ".join(row["name"] for row in data["source_preview"])
        message += (
            f" Shown sources — {names}." if en else f" Widoczne źródła — {names}."
        )
    if domains is None:
        message += (
            " The saved domain set is unavailable."
            if en
            else " Zapisany zbiór domen jest niedostępny."
        )
    else:
        data.update(
            unique_domains=len(domains), sample_domains=nsmallest(_PREVIEW, domains)
        )
        message += (
            f" Unique domains in saved enabled lists — {len(domains)}."
            if en
            else f" Unikalne domeny w zapisanych włączonych źródłach — {len(domains)}."
        )
    return _reply(action, message, data)


def _unknown_category(action: str, en: bool) -> ExecutionResult:
    return _reply(
        action,
        (
            "Specify a category from the DNS category catalog."
            if en
            else "Podaj nazwę kategorii z katalogu DNS."
        ),
    )


def _unavailable_sources(action: str, en: bool) -> ExecutionResult:
    return _reply(
        action,
        (
            "The saved DNS category sources are unavailable."
            if en
            else "Zapisane źródła kategorii DNS są niedostępne."
        ),
    )
