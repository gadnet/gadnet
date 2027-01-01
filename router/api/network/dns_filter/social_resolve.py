#!/usr/bin/env python3

from __future__ import annotations

import html
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .entry_types import channel_aliases, normalise_entries, parse_entry_input

_logger = get_module_logger(__name__)

_ALLOWED_HOSTS = frozenset({"youtube.com", "www.youtube.com", "m.youtube.com"})
_MAX_REDIRECTS = 3
_YOUTUBE_MAX_HEADER_FIELD_SIZE = 32 * 1024
_HEADERS = {
    "User-Agent": "Mozilla/5.0 (GADNET-Router channel lookup)",
    "Accept-Language": "en",
    "Cookie": "SOCS=CAI; CONSENT=PENDING+999",
}

_ID_PATTERNS = (
    re.compile(r'<meta itemprop="identifier" content="(UC[\w-]{22})"'),
    re.compile(r'"externalId":"(UC[\w-]{22})"'),
    re.compile(
        r'<link rel="canonical" href="https://www\.youtube\.com/channel/(UC[\w-]{22})"'
    ),
)
_HANDLE_PATTERNS = (
    re.compile(r'"vanityChannelUrl":"https?://www\.youtube\.com/(@[\w.-]{3,30})"'),
    re.compile(r'"canonicalBaseUrl":"/(@[\w.-]{3,30})"'),
)
_TITLE = re.compile(r'<meta property="og:title" content="([^"]{1,200})"')


def resolve_enabled() -> bool:
    return str(_get_system_value("SOCIAL_RESOLVE_ENABLED", "true")).lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _int_setting(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_get_system_value(name, default, int))
    except (TypeError, ValueError):
        value = default
    return max(low, min(value, high))


def _channel_url(entry: str) -> str | None:
    if entry.startswith("UC"):
        return f"https://www.youtube.com/channel/{entry}"
    if entry.startswith("@"):
        return f"https://www.youtube.com/{entry}"
    kind, _, name = entry.partition(":")
    if kind in ("c", "user") and name:
        return f"https://www.youtube.com/{kind}/{name}"
    return None


def _allowed(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" and (parts.hostname or "") in _ALLOWED_HOSTS


def parse_channel_page(page: str) -> dict[str, str] | None:
    channel_id = next((m.group(1) for p in _ID_PATTERNS if (m := p.search(page))), None)
    if not channel_id:
        return None
    handle = next((m.group(1) for p in _HANDLE_PATTERNS if (m := p.search(page))), "")
    title_match = _TITLE.search(page)
    title = html.unescape(title_match.group(1)) if title_match else ""
    return {"channel_id": channel_id, "handle": handle, "title": title}


async def _fetch(url: str) -> str | None:
    import aiohttp

    timeout = aiohttp.ClientTimeout(
        total=_int_setting("SOCIAL_RESOLVE_TIMEOUT_SECONDS", 10, 2, 60)
    )
    cap = _int_setting(
        "SOCIAL_RESOLVE_MAX_BYTES", 3 * 1024 * 1024, 65536, 16 * 1024 * 1024
    )
    async with aiohttp.ClientSession(
        timeout=timeout, headers=_HEADERS, max_field_size=_YOUTUBE_MAX_HEADER_FIELD_SIZE
    ) as session:
        for _ in range(_MAX_REDIRECTS + 1):
            if not _allowed(url):
                _logger.info("channel lookup stopped at a foreign host: %s", url)
                return None
            async with session.get(url, allow_redirects=False) as resp:
                if resp.status in (301, 302, 303, 307, 308):
                    url = urljoin(url, resp.headers.get("Location", ""))
                    continue
                if resp.status != 200:
                    return None
                body = bytearray()
                async for chunk in resp.content.iter_chunked(65536):
                    body += chunk
                    if len(body) >= cap:
                        break
                return bytes(body[:cap]).decode("utf-8", errors="replace")
    return None


_SHORT_LINK_HOSTS = frozenset({"vm.tiktok.com", "vt.tiktok.com"})
_TIKTOK_HOSTS = frozenset(
    {"tiktok.com", "www.tiktok.com", "m.tiktok.com", *_SHORT_LINK_HOSTS}
)
_SHORT_LINK_MAX_REDIRECTS = 5


def is_short_link(text: str) -> bool:
    raw = (text or "").strip()
    parts = urlsplit(raw if "://" in raw else f"https://{raw}")
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or host not in _TIKTOK_HOSTS:
        return False
    segs = [s for s in parts.path.split("/") if s]
    if host in _SHORT_LINK_HOSTS:
        return len(segs) == 1
    return len(segs) == 2 and segs[0] == "t"


async def expand_short_link(text: str) -> str | None:
    if not is_short_link(text) or not resolve_enabled():
        return None
    import aiohttp

    raw = text.strip()
    url = raw if "://" in raw else f"https://{raw}"
    url = "https://" + url.split("://", 1)[1]
    timeout = aiohttp.ClientTimeout(
        total=_int_setting("SOCIAL_RESOLVE_TIMEOUT_SECONDS", 10, 2, 60)
    )
    try:
        async with aiohttp.ClientSession(timeout=timeout, headers=_HEADERS) as session:
            for _ in range(_SHORT_LINK_MAX_REDIRECTS):
                async with session.get(url, allow_redirects=False) as resp:
                    if resp.status not in (301, 302, 303, 307, 308):
                        break
                    url = urljoin(url, resp.headers.get("Location", ""))
                parts = urlsplit(url)
                if (
                    parts.scheme != "https"
                    or (parts.hostname or "").lower() not in _TIKTOK_HOSTS
                ):
                    _logger.info("short link left TikTok: %s", parts.hostname)
                    return None
                if not is_short_link(url):
                    break
    except Exception as exc:
        _logger.info("short link lookup failed: %s", exc)
        return None
    found = None if is_short_link(url) else parse_entry_input(url)
    return url if found and found[0] == "social_handle" else None


async def resolve_youtube_channel(text: str) -> dict[str, Any] | None:
    ok, _ = normalise_entries("youtube_channel", [text])
    if not ok or not resolve_enabled():
        return None
    typed = ok[0]
    url = _channel_url(channel_aliases(typed)[0])
    if url is None:
        return None
    try:
        page = await _fetch(url)
    except Exception as exc:
        _logger.info("channel lookup failed for %s: %s", typed, exc)
        return None
    found = parse_channel_page(page) if page else None
    if not found:
        return None
    forms = [found["channel_id"], found["handle"]] + [
        f for f in channel_aliases(typed) if not f.startswith("UC")
    ]
    merged, _ = normalise_entries("youtube_channel", ["|".join(f for f in forms if f)])
    return {**found, "entry": merged[0] if merged else typed}
