import asyncio
import unicodedata
from datetime import date

from ...auth import User
from ..security_news import (
    NewsError,
    normalize_url,
    security_news_service,
    source_catalog,
)
from .dispatcher import ExecutionResult
from .operations_status import _reply
from .status_sources import optional_read

SOURCE_ALIASES = {
    "cert polska": "cert",
    "niebezpiecznik": "niebezpiecznik",
    "sekurak": "sekurak",
    "zaufana trzecia strona": "z3s",
    "bleepingcomputer": "bleeping",
    "the hacker news": "thn",
    "sans internet storm center": "sans",
}
_FEED_WAIT_SECONDS = 1.8
_MAX_HEADLINES = 6


async def _catalog() -> dict[str, list[dict[str, str]]]:
    return await optional_read(asyncio.to_thread(source_catalog), timeout=0.5) or {}


async def news_sources_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_security_news_sources"
    catalog = await _catalog()
    if not catalog:
        message = (
            "The news source catalog is unavailable."
            if en
            else "Katalog źródeł aktualności jest niedostępny."
        )
        return _reply(operation, message, success=False)
    lines = []
    links = []
    for package, heading in (
        ("polish", "Polish sources" if en else "Źródła polskojęzyczne"),
        ("english", "English sources" if en else "Źródła anglojęzyczne"),
    ):
        sources = catalog.get(package, [])
        if sources:
            lines.append(
                f"{heading} — {', '.join(source['name'] for source in sources)}."
            )
            links.extend(
                {"label": source["name"], "url": source["url"]} for source in sources
            )
    return _reply(operation, "\n".join(lines), success=bool(links), news_links=links)


def _selected_sources(catalog, language, target):
    if target is None:
        return catalog.get("english" if language == "en" else "polish", [])[:2]
    return [
        source
        for package in catalog.values()
        for source in package
        if source["id"] == target
    ][:1]


async def _feed(source: dict[str, str], principal: str):
    url = source["url"]
    cached = security_news_service.cached(url)
    if cached is not None and not cached["stale"]:
        return cached
    refreshed = await optional_read(
        security_news_service.get(url, principal), timeout=_FEED_WAIT_SECONDS
    )
    return refreshed if refreshed is not None else security_news_service.cached(url)


def _headline_links(sources, feeds):
    headlines = []
    for source, feed in zip(sources, feeds, strict=True):
        if feed is None:
            continue
        for item in feed["items"]:
            title = "".join(
                character
                for character in item["title"]
                if unicodedata.category(character) not in {"Cc", "Cf"}
            ).strip()
            if not title:
                continue
            try:
                url = normalize_url(item["url"])
            except NewsError:
                continue
            try:
                published = (
                    date.fromisoformat(item["date"]) if item["date"] else date.min
                )
            except ValueError:
                published = date.min
            headings = [source["name"], title]
            if published != date.min:
                headings.append(published.isoformat())
            headlines.append((published, url, " · ".join(headings)))
    headlines.sort(key=lambda row: row[0], reverse=True)
    distinct: dict[str, str] = {}
    for _, url, heading in headlines:
        distinct.setdefault(url, heading)
        if len(distinct) >= _MAX_HEADLINES:
            break
    return [{"label": label, "url": url} for url, label in distinct.items()]


async def news_snapshot(language: str, target: str | None, request) -> ExecutionResult:
    operation = "get_security_news"
    en = language == "en"
    user = getattr(request.state, "user_obj", None) if request is not None else None
    if (
        not isinstance(user, User)
        or not user.is_active
        or "admin" not in user.roles
        or getattr(request.state, "household_listener", False) is True
    ):
        message = (
            "News requires an active administrator session."
            if en
            else "Aktualności wymagają aktywnej sesji administratora."
        )
        return _reply(operation, message, success=False)
    sources = _selected_sources(await _catalog(), language, target)
    if not sources:
        message = (
            "The requested news source is unavailable in the router catalog."
            if en
            else "Brak wybranego źródła aktualności w katalogu routera."
        )
        return _reply(operation, message, success=False)
    feeds = await asyncio.gather(*(_feed(source, user.uuid) for source in sources))
    links = _headline_links(sources, feeds)
    names = ", ".join(source["name"] for source in sources)
    if links:
        message = (
            f"Security news from {names}."
            if en
            else f"Aktualności bezpieczeństwa ze źródeł {names}."
        )
    else:
        message = (
            f"No headlines available from {names}."
            if en
            else f"Brak dostępnych nagłówków ze źródeł {names}."
        )
    if links and any(feed is None for feed in feeds):
        message += (
            " No result was available from some sources."
            if en
            else " Brakuje wyników z części źródeł."
        )
    if any(feed and feed["stale"] for feed in feeds):
        message += (
            " An older cached result is included."
            if en
            else " Uwzględniono starszy wynik z pamięci podręcznej."
        )
    return _reply(
        operation,
        message,
        success=bool(links),
        news_links=links,
        feeds=[
            {
                "source": source["name"],
                "fetched_at": feed["fetched_at"] if feed else None,
                "stale": feed["stale"] if feed else None,
            }
            for source, feed in zip(sources, feeds, strict=True)
        ],
    )
