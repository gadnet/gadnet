import asyncio

from ...browser.filter_lists import CATALOG, RESOURCES_ID, public_index
from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def browser_filter_catalog_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    catalog = {
        list_id: spec.kind
        for list_id, spec in CATALOG.items()
        if list_id != RESOURCES_ID
    }
    index = await optional_read(
        asyncio.to_thread(public_index, list(catalog), strict=True), timeout=0.8
    )
    cached = {row["id"] for row in index["lists"]} if index is not None else set()
    if en:
        summary = f"GADNET Browser filter lists in the catalog — {len(catalog)}."
        cache = (
            f"Local copies — {len(cached)}."
            if index is not None
            else "The local filter cache could not be read."
        )
        available_label, cached_label = "Catalog", "Local copies"
    else:
        summary = f"Listy filtrów GADNET Browser w katalogu — {len(catalog)}."
        cache = (
            f"Lokalne kopie — {len(cached)}."
            if index is not None
            else "Nie udało się odczytać lokalnego cache filtrów."
        )
        available_label, cached_label = "Katalog", "Lokalne kopie"
    rows = [f"{summary} {cache}", f"{available_label} — {', '.join(catalog)}."]
    if cached:
        rows.append(
            f"{cached_label} — {', '.join(list_id for list_id in catalog if list_id in cached)}."
        )
    return ExecutionResult(
        action="get_browser_filter_catalog",
        success=True,
        message="\n".join(rows),
        speech_text=rows[0],
        details={
            "cache_available": index is not None,
            "catalog_count": len(catalog),
            "local_copy_count": len(cached) if index is not None else None,
            "lists": [
                {
                    "id": list_id,
                    "kind": kind,
                    "has_local_copy": list_id in cached if index is not None else None,
                }
                for list_id, kind in catalog.items()
            ],
        },
    )
