import importlib

import aiohttp
import pytest

from api.core.config import SYSTEM_CONFIG

sr = importlib.import_module("api.network.dns_filter.social_resolve")

CHANNEL_ID = "UC" + "a" * 22
PAGE = (
    f'<meta itemprop="identifier" content="{CHANNEL_ID}">'
    '"canonicalBaseUrl":"/@SomeHandle"'
    '<meta property="og:title" content="Some &amp; Channel">'
)


class _Content:
    def __init__(self, body):
        self.body = body

    async def iter_chunked(self, n):
        for i in range(0, len(self.body), 4):
            yield self.body[i : i + 4]


class _Resp:
    def __init__(self, status, location=None, body=b""):
        self.status = status
        self.headers = {"Location": location} if location else {}
        self.content = _Content(body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


def _session_factory(responses, seen):
    class _Session:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        def get(self, url, **kw):
            seen.append(url)
            item = responses.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item

    return _Session


@pytest.fixture
def http(monkeypatch):
    responses: list = []
    seen: list = []
    monkeypatch.setattr(aiohttp, "ClientSession", _session_factory(responses, seen))
    return responses, seen


def test_settings_and_urls(monkeypatch):
    monkeypatch.setitem(SYSTEM_CONFIG, "SOCIAL_RESOLVE_ENABLED", "off")
    assert sr.resolve_enabled() is False
    monkeypatch.setitem(SYSTEM_CONFIG, "SOCIAL_RESOLVE_TIMEOUT_SECONDS", "abc")
    assert sr._int_setting("SOCIAL_RESOLVE_TIMEOUT_SECONDS", 10, 2, 60) == 10
    monkeypatch.setitem(SYSTEM_CONFIG, "SOCIAL_RESOLVE_TIMEOUT_SECONDS", "999")
    assert sr._int_setting("SOCIAL_RESOLVE_TIMEOUT_SECONDS", 10, 2, 60) == 60
    assert sr._channel_url("@handle") == "https://www.youtube.com/@handle"
    assert sr._channel_url("c:name") == "https://www.youtube.com/c/name"
    assert sr._channel_url("user:bob") == "https://www.youtube.com/user/bob"
    assert sr._channel_url("other") is None
    assert sr.parse_channel_page("<html>nothing</html>") is None
    assert sr.parse_channel_page(PAGE) == {
        "channel_id": CHANNEL_ID,
        "handle": "@SomeHandle",
        "title": "Some & Channel",
    }


async def test_fetch_follows_allowed_redirects(http, monkeypatch):
    responses, seen = http
    responses += [
        _Resp(302, "/channel/" + CHANNEL_ID),
        _Resp(200, body=b"x" * 20),
    ]
    monkeypatch.setitem(SYSTEM_CONFIG, "SOCIAL_RESOLVE_MAX_BYTES", "1")
    body = await sr._fetch("https://www.youtube.com/@x")
    assert body == "x" * 20
    assert seen[1] == "https://www.youtube.com/channel/" + CHANNEL_ID
    responses += [_Resp(302, "https://consent.youtube.com/x")]
    assert await sr._fetch("https://www.youtube.com/@x") is None
    responses += [_Resp(404)]
    assert await sr._fetch("https://www.youtube.com/@x") is None
    responses += [
        _Resp(302, "/a"),
        _Resp(302, "/b"),
        _Resp(302, "/c"),
        _Resp(302, "/d"),
    ]
    assert await sr._fetch("https://www.youtube.com/@x") is None


async def test_resolve_youtube_channel(http, monkeypatch):
    responses, _ = http
    assert await sr.resolve_youtube_channel("not a channel at all !!") is None
    responses.append(_Resp(200, body=PAGE.encode()))
    found = await sr.resolve_youtube_channel("@somehandle")
    assert found["channel_id"] == CHANNEL_ID
    assert CHANNEL_ID in found["entry"]
    responses.append(_Resp(200, body=b"<html></html>"))
    assert await sr.resolve_youtube_channel("@somehandle") is None
    responses.append(RuntimeError("network down"))
    assert await sr.resolve_youtube_channel("@somehandle") is None
    monkeypatch.setitem(SYSTEM_CONFIG, "SOCIAL_RESOLVE_ENABLED", "false")
    assert await sr.resolve_youtube_channel("@somehandle") is None


async def test_youtube_lookup_accepts_current_reporting_header(monkeypatch):
    session_type = _session_factory([_Resp(200, body=PAGE.encode())], [])

    def session(**kwargs):
        assert 12 * 1024 <= kwargs["max_field_size"] <= 32 * 1024
        return session_type(**kwargs)

    monkeypatch.setattr(aiohttp, "ClientSession", session)
    found = await sr.resolve_youtube_channel("@somehandle")
    assert found["channel_id"] == CHANNEL_ID


async def test_short_links(http, monkeypatch):
    responses, seen = http
    assert sr.is_short_link("vm.tiktok.com/ZMabc/") is True
    assert sr.is_short_link("https://www.tiktok.com/t/ZT123/") is True
    assert sr.is_short_link("https://example.com/t/x") is False
    assert sr.is_short_link("ftp://vm.tiktok.com/abc") is False
    assert await sr.expand_short_link("https://example.com") is None
    responses += [
        _Resp(301, "https://www.tiktok.com/@creator/video/123"),
        _Resp(200),
    ]
    assert await sr.expand_short_link("vm.tiktok.com/ZMabc") == (
        "https://www.tiktok.com/@creator/video/123"
    )
    assert seen[0] == "https://vm.tiktok.com/ZMabc"
    responses += [_Resp(302, "https://evil.example/@x")]
    assert await sr.expand_short_link("vm.tiktok.com/ZMabc") is None
    responses += [_Resp(302, "https://www.tiktok.com/"), _Resp(200)]
    assert await sr.expand_short_link("vm.tiktok.com/ZMabc") is None
    responses += [_Resp(200)]
    assert await sr.expand_short_link("vm.tiktok.com/ZMabc") is None
    responses += [RuntimeError("dns")]
    assert await sr.expand_short_link("vm.tiktok.com/ZMabc") is None
