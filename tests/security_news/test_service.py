import asyncio
import importlib.util
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "tested_security_news", ROOT / "router/api/admin/security_news.py"
)
news = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(news)

RSS = b"""<rss><channel><item><title>A &amp; B</title><link>https://example.org/post</link><pubDate>Mon, 02 Nov 2026 10:00:00 GMT</pubDate></item></channel></rss>"""


@pytest.mark.parametrize(
    "url",
    [
        "http://example.org/",
        "file:///etc/passwd",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://100.64.1.2/",
        "https://169.254.169.254/",
        "https://224.1.2.3/",
        "https://admin.gadnet.lan/",
        "https://localhost./",
        "https://example.org:8443/",
        "https://u:p@example.org/",
        "https://example.org/\nfoo",
        "https://example.org\\@127.0.0.1/",
        "https://example.org:bad/",
    ],
)
def test_only_public_credential_free_https(url):
    with pytest.raises(news.NewsError, match="invalid_url"):
        news.normalize_url(url)


def test_normalization_and_catalog():
    assert (
        news.normalize_url("https://EXAMPLE.org:443/test?q=1#fragment")
        == "https://example.org/test?q=1"
    )
    assert (
        news.normalize_url("https://[2606:4700:4700::1111]/")
        == "https://[2606:4700:4700::1111]/"
    )
    catalog = news.source_catalog()
    assert len(catalog["polish"]) == 4 and len(catalog["english"]) == 3
    assert {s["id"] for s in catalog["polish"]} == {
        "cert",
        "niebezpiecznik",
        "sekurak",
        "z3s",
    }
    for package in catalog.values():
        for source in package:
            news.normalize_url(source["url"])


def test_rss_atom_dates_and_no_html_execution():
    assert news.parse_feed(RSS, "https://example.org/") == [
        {"title": "A & B", "url": "https://example.org/post", "date": "2026-11-02"}
    ]
    atom = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>&lt;img src=x onerror=alert(1)&gt;Plain</title><link href="/entry"/><updated>2026-11-01T12:00:00Z</updated></entry><entry><title>Bad</title><link href="javascript:alert(1)"/></entry><entry><title>Duplicate</title><link href="/entry"/></entry></feed>"""
    assert news.parse_feed(atom, "https://example.org/feed") == [
        {"title": "Plain", "url": "https://example.org/entry", "date": "2026-11-01"}
    ]
    unknown = RSS.replace(b"Mon, 02 Nov 2026 10:00:00 GMT", b"not a date")
    assert news.parse_feed(unknown, "https://example.org/")[0]["date"] is None


@pytest.mark.parametrize(
    "payload",
    [
        b"<html/>",
        b"not XML",
        b"<!DOCTYPE rss><rss/>",
        "<!DOCTYPE rss><rss/>".encode("utf-16"),
        b"<rss><channel/></rss>",
    ],
)
def test_invalid_or_empty_feeds_are_not_success(payload):
    with pytest.raises(news.NewsError):
        news.parse_feed(payload, "https://example.org/")


def test_feed_size_and_item_caps():
    with pytest.raises(news.NewsError, match="too_large"):
        news.parse_feed(b"x" * (news.MAX_BYTES + 1), "https://example.org/")
    entries = "".join(
        f"<item><title>{i}</title><link>https://example.org/{i}</link></item>"
        for i in range(30)
    )
    assert (
        len(
            news.parse_feed(
                ("<rss><channel>" + entries + "</channel></rss>").encode(),
                "https://example.org/",
            )
        )
        == 20
    )


def test_cache_coalescing_stale_and_recovery():
    async def scenario():
        calls, now, broken = [], [0], [False]

        async def fetch(url):
            calls.append(url)
            await asyncio.sleep(0)
            if broken[0]:
                raise OSError("offline")
            return RSS, "application/rss+xml", url

        service = news.SecurityNewsService(fetcher=fetch, clock=lambda: now[0])
        one, two = await asyncio.gather(
            service.get("https://example.org/", "a"),
            service.get("https://example.org/", "b"),
        )
        assert one == two and len(calls) == 1
        await service.get("https://example.org/", "a")
        assert len(calls) == 1
        now[0] = news.TTL + 1
        broken[0] = True
        stale = await service.get("https://example.org/", "a")
        assert stale["stale"] is True and stale["fetched_at"] == one["fetched_at"]
        now[0] = news.STALE_TTL + 1
        with pytest.raises(news.NewsError, match="unavailable"):
            await service.get("https://example.org/", "a")
        broken[0] = False
        assert (await service.get("https://example.org/", "a"))["stale"] is False

    asyncio.run(scenario())


def test_html_feed_discovery_and_missing_channel():
    async def scenario():
        calls = []

        async def fetch(url):
            calls.append(url)
            if url.endswith("/feed"):
                return RSS, "application/rss+xml", url
            return (
                b'<html><link rel="alternate" type="application/rss+xml" href="/feed"></html>',
                "text/html",
                url,
            )

        service = news.SecurityNewsService(fetcher=fetch)
        assert len((await service.get("https://example.org/", "a"))["items"]) == 1
        assert calls == ["https://example.org/", "https://example.org/feed"]

        async def missing(url):
            return b"<html/>", "text/html", url

        with pytest.raises(news.NewsError, match="no_feed"):
            await news.SecurityNewsService(fetcher=missing).get(
                "https://example.org/", "a"
            )

    asyncio.run(scenario())


def test_cancellation_does_not_cancel_another_reader():
    async def scenario():
        gate = asyncio.Event()

        async def fetch(url):
            await gate.wait()
            return RSS, "application/rss+xml", url

        service = news.SecurityNewsService(fetcher=fetch)
        first = asyncio.create_task(service.get("https://example.org/", "a"))
        await asyncio.sleep(0)
        second = asyncio.create_task(service.get("https://example.org/", "b"))
        await asyncio.sleep(0)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        gate.set()
        assert (await second)["items"]

    asyncio.run(scenario())


def test_miss_budget_and_bounded_cache(monkeypatch):
    async def scenario():
        async def fetch(url):
            return RSS, "application/rss+xml", url

        service = news.SecurityNewsService(fetcher=fetch, clock=lambda: 0)
        for i in range(20):
            await service.get(f"https://example.org/{i}", "one-admin")
        with pytest.raises(news.NewsError, match="rate_limited"):
            await service.get("https://example.org/21", "one-admin")
        monkeypatch.setattr(news, "MAX_CACHE", 3)
        for i in range(10):
            await service.get(f"https://example.org/new-{i}", "another-admin")
        assert len(service.cache) == 3

    asyncio.run(scenario())


def test_transport_pins_every_redirect_and_never_follows_private_targets(monkeypatch):
    calls, pins, connectors = [], [], []
    responses = []

    async def chunks(size):
        yield RSS

    class Response:
        status = 200
        headers = {}
        content = types.SimpleNamespace(iter_chunked=chunks)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    class Session:
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False and kwargs["auto_decompress"] is False
            assert "Authorization" not in kwargs["headers"]

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        def get(self, url, **kwargs):
            assert kwargs == {"allow_redirects": False}
            calls.append(url)
            return responses.pop(0)

    def validate(url):
        pins.append(url)
        return types.SimpleNamespace(resolved_ips=("93.184.216.34",), url=url)

    helper = types.ModuleType("api.infrastructure.security.url_validator")
    helper.validate_and_pin = validate
    helper.make_pinned_aiohttp_connector = lambda pinned: connectors.append(pinned.url)
    fake = types.SimpleNamespace(
        ClientSession=Session,
        ClientTimeout=lambda **kwargs: kwargs,
        DummyCookieJar=lambda: None,
    )
    monkeypatch.setitem(sys.modules, "aiohttp", fake)
    monkeypatch.setitem(sys.modules, helper.__name__, helper)

    async def scenario():
        redirect = Response()
        redirect.status = 302
        redirect.headers = {"Location": "https://second.example.org/feed"}
        responses.extend([redirect, Response()])
        assert (await news.fetch_document("https://example.org/"))[0] == RSS
        assert (
            calls
            == pins
            == connectors
            == ["https://example.org/", "https://second.example.org/feed"]
        )
        private = Response()
        private.status = 302
        private.headers = {"Location": "https://127.0.0.1/private"}
        responses.append(private)
        with pytest.raises(news.NewsError, match="invalid_url"):
            await news.fetch_document("https://example.org/")
        assert calls[-1] == "https://example.org/"
        helper.validate_and_pin = lambda url: types.SimpleNamespace(
            resolved_ips=("127.0.0.1",)
        )
        count = len(calls)
        with pytest.raises(news.NewsError, match="not_public"):
            await news.fetch_document("https://rebind.example.org/")
        assert len(calls) == count

    asyncio.run(scenario())


def test_feed_routes_are_admin_gated_and_registered():
    import ast

    tree = ast.parse(
        (ROOT / "router/api/admin/routes/security_news.py").read_text(encoding="utf-8")
    )
    assert "dependencies=[Depends(require_admin)]" in ast.unparse(tree)
    assert "current_user.uuid" in ast.unparse(tree)
    api = (ROOT / "router/api/admin/api.py").read_text(encoding="utf-8")
    assert "admin_api_router.include_router(security_news_router)" in api
    assert 'Depends(require_roles(["admin"]))' in api
