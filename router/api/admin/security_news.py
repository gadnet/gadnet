from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import re
import time
import xml.etree.ElementTree as ET
from collections import OrderedDict, defaultdict, deque
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_BYTES = 1024 * 1024
MAX_ITEMS = 20
MAX_CACHE = 48
TTL = 900
STALE_TTL = 86400


class NewsError(ValueError):
    pass


def normalize_url(value: str) -> str:
    try:
        if not isinstance(value, str) or not 1 <= len(value) <= 2048:
            raise ValueError
        if any(ord(c) <= 32 or ord(c) == 127 for c in value) or "\\" in value:
            raise ValueError
        parts = urlsplit(value)
        host = parts.hostname
        if (
            parts.scheme != "https"
            or not host
            or parts.username is not None
            or parts.password is not None
            or parts.port not in (None, 443)
        ):
            raise ValueError
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
        if host == "localhost" or host.endswith(
            (".localhost", ".local", ".lan", ".internal", ".home.arpa")
        ):
            raise ValueError
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if "." not in host or not re.fullmatch(r"[a-z0-9.-]+", host):
                raise ValueError from None
        else:
            if (
                not address.is_global
                or address.is_multicast
                or (
                    getattr(address, "ipv4_mapped", None)
                    and not address.ipv4_mapped.is_global
                )
            ):
                raise ValueError
        netloc = f"[{host}]" if ":" in host else host
        return urlunsplit(("https", netloc, parts.path or "/", parts.query, ""))
    except (ValueError, UnicodeError):
        raise NewsError("invalid_url") from None


class FeedDiscovery(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if (
            tag == "link"
            and "alternate" in values.get("rel", "").lower().split()
            and values.get("type", "").lower()
            in ("application/rss+xml", "application/atom+xml")
        ):
            self.links.append(values.get("href", ""))


def clean_text(value: str) -> str:
    return re.sub(
        r"\s+", " ", re.sub(r"<[^>]*>", "", html.unescape(value or ""))
    ).strip()[:240]


def parse_feed(data: bytes, base: str) -> list[dict]:
    if len(data) > MAX_BYTES:
        raise NewsError("too_large")
    declarations = data.replace(b"\0", b"").upper()
    if b"<!DOCTYPE" in declarations or b"<!ENTITY" in declarations:
        raise NewsError("invalid_feed")
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError):
        raise NewsError("invalid_feed") from None

    def tag(element):
        return element.tag.split("}")[-1]

    if tag(root) not in ("rss", "feed", "RDF"):
        raise NewsError("invalid_feed")
    items, seen = [], set()
    for entry in root.iter():
        if tag(entry) not in ("item", "entry"):
            continue
        fields, link = {}, None
        for child in entry:
            name = tag(child)
            fields[name] = "".join(child.itertext())
            if name == "link" and child.get("rel", "alternate") == "alternate":
                link = child.get("href") or child.text
        title = clean_text(fields.get("title", ""))
        if not title or not link:
            continue
        try:
            link = normalize_url(urljoin(base, link.strip()))
        except NewsError:
            continue
        if link in seen:
            continue
        stamp = (
            fields.get("pubDate")
            or fields.get("published")
            or fields.get("updated")
            or fields.get("date")
        )
        parsed = None
        if stamp:
            try:
                parsed = parsedate_to_datetime(stamp)
            except (ValueError, TypeError, OverflowError):
                try:
                    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                except (ValueError, TypeError):
                    pass
        items.append(
            {
                "title": title,
                "url": link,
                "date": parsed.date().isoformat() if parsed else None,
            }
        )
        seen.add(link)
        if len(items) >= MAX_ITEMS:
            break
    if not items:
        raise NewsError("empty_feed")
    return items


async def fetch_document(url: str) -> tuple[bytes, str, str]:
    import aiohttp

    from api.infrastructure.security.url_validator import (
        make_pinned_aiohttp_connector,
        validate_and_pin,
    )

    current = normalize_url(url)
    for _ in range(5):
        pinned = await asyncio.to_thread(validate_and_pin, current)
        if pinned is None or not pinned.resolved_ips:
            raise NewsError("not_public")
        if any(
            not ipaddress.ip_address(ip).is_global
            or ipaddress.ip_address(ip).is_multicast
            for ip in pinned.resolved_ips
        ):
            raise NewsError("not_public")
        connector = make_pinned_aiohttp_connector(pinned)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=aiohttp.ClientTimeout(total=10, connect=5),
            trust_env=False,
            cookie_jar=aiohttp.DummyCookieJar(),
            auto_decompress=False,
            headers={
                "User-Agent": "Gadnet-Security-News/1.0",
                "Accept-Encoding": "identity",
                "Accept": "application/rss+xml, application/atom+xml, application/xml, text/html",
            },
        ) as session:
            async with session.get(current, allow_redirects=False) as response:
                if response.status in (301, 302, 303, 307, 308):
                    destination = urljoin(current, response.headers.get("Location", ""))
                    parts = urlsplit(destination)
                    if parts.scheme == "http":
                        destination = urlunsplit(parts._replace(scheme="https"))
                    current = normalize_url(destination)
                    continue
                if response.status != 200:
                    raise NewsError("upstream_error")
                if response.headers.get("Content-Encoding", "identity").lower() not in (
                    "",
                    "identity",
                ):
                    raise NewsError("invalid_feed")
                chunks, size = [], 0
                async for chunk in response.content.iter_chunked(16384):
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise NewsError("too_large")
                    chunks.append(chunk)
                return (
                    b"".join(chunks),
                    response.headers.get("Content-Type", ""),
                    current,
                )
    raise NewsError("too_many_redirects")


class SecurityNewsService:
    def __init__(self, fetcher=fetch_document, clock=time.monotonic):
        self.fetcher, self.clock = fetcher, clock
        self.cache = OrderedDict()
        self.pending = {}
        self.budget = defaultdict(deque)
        self.semaphore = asyncio.Semaphore(2)

    def cached(self, url):
        key = normalize_url(url)
        stored = self.cache.get(key)
        if stored is None:
            return None
        age = self.clock() - stored[0]
        if not 0 <= age < STALE_TTL:
            return None
        self.cache.move_to_end(key)
        return {**stored[1], "stale": age >= TTL}

    async def _read(self, url):
        async with asyncio.timeout(18), self.semaphore:
            data, mime, final = await self.fetcher(url)
            if "html" in mime.lower():
                discovery = FeedDiscovery()
                discovery.feed(data.decode("utf-8", "replace"))
                if not discovery.links:
                    raise NewsError("no_feed")
                data, _, final = await self.fetcher(
                    normalize_url(urljoin(final, discovery.links[0]))
                )
            result = {
                "items": parse_feed(data, final),
                "feed_url": final,
                "fetched_at": datetime.now(UTC).isoformat(),
                "stale": False,
            }
            self.cache[url] = (self.clock(), result)
            self.cache.move_to_end(url)
            while len(self.cache) > MAX_CACHE:
                self.cache.popitem(last=False)
            return result

    async def get(self, url, principal):
        url, now = normalize_url(url), self.clock()
        cached = self.cache.get(url)
        if cached and now - cached[0] < TTL:
            self.cache.move_to_end(url)
            return cached[1]
        if url not in self.pending:
            if len(self.pending) >= 8:
                raise NewsError("busy")
            attempts = self.budget[principal]
            while attempts and now - attempts[0] >= 60:
                attempts.popleft()
            if len(attempts) >= 20:
                raise NewsError("rate_limited")
            attempts.append(now)
            if len(self.budget) > 256:
                self.budget = defaultdict(
                    deque,
                    {k: v for k, v in self.budget.items() if v and now - v[-1] < 60},
                )
                while len(self.budget) > 256:
                    self.budget.pop(next(iter(self.budget)))
            task = asyncio.create_task(self._read(url))
            self.pending[url] = task

            def finished(done):
                if self.pending.get(url) is done:
                    self.pending.pop(url, None)
                if not done.cancelled():
                    done.exception()

            task.add_done_callback(finished)
        try:
            return await asyncio.shield(self.pending[url])
        except Exception as error:
            if cached and now - cached[0] < STALE_TTL:
                return {**cached[1], "stale": True}
            if isinstance(error, NewsError):
                raise
            raise NewsError("unavailable") from None


def source_catalog():
    return json.loads(
        (
            Path(__file__).resolve().parents[1] / "data" / "security_news_sources.json"
        ).read_text(encoding="utf-8")
    )


security_news_service = SecurityNewsService()
