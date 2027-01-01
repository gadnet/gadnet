from __future__ import annotations

import copy
import json
from unittest.mock import patch

import pytest

from api.network.dns_filter import social_resolve, social_rules

BUNDLED = json.loads(social_rules.BUNDLED_RULES_PATH.read_text(encoding="utf-8"))


def test_bundled_rules_parse_and_cover_every_platform():
    rules = social_rules.parse_rules(BUNDLED)
    names = {p["platform"] for p in rules["platforms"]}
    assert names == set(social_rules.PLATFORMS)
    for platform in rules["platforms"]:
        for item in platform["items"]:
            assert item["attr"]


def _mutated(fn):
    data = copy.deepcopy(BUNDLED)
    fn(data["platforms"][0])
    return data


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(platform="myspace"),
        lambda p: p.update(hosts=["not a host"]),
        lambda p: p.update(hosts=[]),
        lambda p: p["profile_paths"].append({"path": "/{h}/{h}"}),
        lambda p: p["profile_paths"].append({"path": "/no-placeholder"}),
        lambda p: p["profile_paths"].append({"path": "/@{h}", "key": "javascript:{h}"}),
        lambda p: p["items"].append({"container": "div{color:red}"}),
        lambda p: p["items"].append({"container": "a", "attr": "on click"}),
        lambda p: p["page_owner"].append({"paths": ["/x"], "selector": "<script>"}),
    ],
)
def test_malformed_rules_are_refused(mutate):
    with pytest.raises(social_rules.RulesError):
        social_rules.parse_rules(_mutated(mutate))


def test_a_platform_listed_twice_is_refused():
    data = copy.deepcopy(BUNDLED)
    data["platforms"].append(copy.deepcopy(data["platforms"][0]))
    with pytest.raises(social_rules.RulesError):
        social_rules.parse_rules(data)


def test_operator_file_replaces_the_bundle_and_a_broken_one_falls_back(tmp_path):
    good = copy.deepcopy(BUNDLED)
    good["rules_version"] = 7
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(good), encoding="utf-8")
    with patch.object(social_rules, "_get_system_value", return_value=str(path)):
        social_rules._cached = None
        assert social_rules.load_social_rules()["rules_version"] == 7
        path.write_text("{not json", encoding="utf-8")
        social_rules._cached = None
        assert social_rules.load_social_rules()["rules_version"] == 1


_PAGE = (
    '<html><head><meta property="og:title" content="Some &amp; Creator">'
    '<link rel="canonical" href="https://www.youtube.com/channel/'
    'UCabcdefghijklmnopqrstuv"></head><body><script>var d={"vanityChannelUrl":'
    '"http://www.youtube.com/@Some.Creator"};</script></body></html>'
)


def test_channel_page_parsing():
    assert social_resolve.parse_channel_page(_PAGE) == {
        "channel_id": "UCabcdefghijklmnopqrstuv",
        "handle": "@Some.Creator",
        "title": "Some & Creator",
    }
    assert social_resolve.parse_channel_page("<html>nothing</html>") is None


@pytest.mark.asyncio
async def test_resolve_merges_the_typed_handle_with_the_page_id():
    async def _fetch(url):
        assert url == "https://www.youtube.com/@some.creator"
        return _PAGE

    with patch.object(social_resolve, "_fetch", _fetch), patch.object(
        social_resolve, "resolve_enabled", return_value=True
    ):
        found = await social_resolve.resolve_youtube_channel(
            "https://m.youtube.com/@some.creator/videos"
        )
    assert found["channel_id"] == "UCabcdefghijklmnopqrstuv"
    assert found["entry"] == "UCabcdefghijklmnopqrstuv|@Some.Creator"


@pytest.mark.asyncio
@pytest.mark.parametrize("text", ["not a channel", "https://x.com/someone", ""])
async def test_resolve_refuses_anything_but_a_channel(text):
    with patch.object(social_resolve, "_fetch") as fetch:
        assert await social_resolve.resolve_youtube_channel(text) is None
    fetch.assert_not_called()


@pytest.mark.asyncio
async def test_resolve_is_off_when_disabled():
    with patch.object(
        social_resolve, "resolve_enabled", return_value=False
    ), patch.object(social_resolve, "_fetch") as fetch:
        assert await social_resolve.resolve_youtube_channel("@creator") is None
    fetch.assert_not_called()


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://www.youtube.com/@x", True),
        ("https://m.youtube.com/@x", True),
        ("http://www.youtube.com/@x", False),
        ("https://consent.youtube.com/m?continue=x", False),
        ("https://www.youtube.com.evil.example/@x", False),
        ("https://192.168.1.1/@x", False),
        ("https://youtube.com@192.168.1.1/", False),
    ],
)
def test_only_youtube_over_https_is_ever_fetched(url, ok):
    assert social_resolve._allowed(url) is ok


class _Resp:
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self.headers = headers or {}
        self.content = self
        self._body = body

    async def read(self, _cap):
        return self._body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


@pytest.mark.asyncio
async def test_a_redirect_off_youtube_ends_the_lookup():
    seen: list[str] = []

    class _Session:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def get(self, url, allow_redirects):
            assert allow_redirects is False
            seen.append(url)
            return _Resp(302, {"Location": "http://10.0.0.1/admin"})

    with patch("aiohttp.ClientSession", _Session):
        assert await social_resolve._fetch("https://www.youtube.com/@x") is None
    assert seen == ["https://www.youtube.com/@x"]


def test_site_paths_are_carried_and_checked():
    rules = social_rules.parse_rules(BUNDLED)
    by_name = {p["platform"]: p for p in rules["platforms"]}
    assert "home" in by_name["x"]["site_paths"]
    assert by_name["youtube"]["site_paths"] == []
    bad = copy.deepcopy(BUNDLED)
    bad["platforms"][1]["site_paths"] = ["has space"]
    with pytest.raises(social_rules.RulesError):
        social_rules.parse_rules(bad)


def test_site_paths_cover_the_link_parser_reserved_segments():
    from api.network.dns_filter.entry_types import _RESERVED

    rules = social_rules.parse_rules(BUNDLED)
    by_name = {p["platform"]: set(p["site_paths"]) for p in rules["platforms"]}
    for platform, segments in _RESERVED.items():
        assert segments <= by_name[platform], platform


class _ChunkedResp:

    def __init__(self, body: bytes, size: int = 1000):
        self.status = 200
        self.headers: dict = {}
        self.content = self
        self._chunks = [body[i : i + size] for i in range(0, len(body), size)]

    async def read(self, _cap):
        return self._chunks[0]

    async def iter_chunked(self, _n):
        for chunk in self._chunks:
            yield chunk

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _session_answering(resp):
    class _Session:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def get(self, url, allow_redirects):
            return resp

    return _Session


@pytest.mark.asyncio
async def test_the_whole_page_is_read_not_its_first_piece():
    page = (
        "x" * 50_000
        + '<meta itemprop="identifier" content="UCX6OQ3DkcsbYNE6H8uQQuVA">'
        + '"canonicalBaseUrl":"/@MrBeast"'
    ).encode()
    with patch("aiohttp.ClientSession", _session_answering(_ChunkedResp(page))):
        body = await social_resolve._fetch("https://www.youtube.com/@MrBeast")
    assert body is not None and len(body) == len(page)
    assert social_resolve.parse_channel_page(body)["channel_id"] == (
        "UCX6OQ3DkcsbYNE6H8uQQuVA"
    )


@pytest.mark.asyncio
async def test_the_read_stops_at_the_cap():
    page = b"y" * 300_000
    with patch(
        "aiohttp.ClientSession", _session_answering(_ChunkedResp(page))
    ), patch.object(
        social_resolve,
        "_int_setting",
        side_effect=lambda n, d, lo, hi: 100_000 if "BYTES" in n else d,
    ):
        body = await social_resolve._fetch("https://www.youtube.com/@x")
    assert body is not None and len(body) == 100_000


def test_a_bare_channel_id_on_the_page_is_not_the_page_owner():
    page = '{"channelId":"UCZzvDDvaYti8Dd8bLEiSoyQ"} nothing else'
    assert social_resolve.parse_channel_page(page) is None


@pytest.mark.parametrize(
    ("text", "short"),
    [
        ("https://vm.tiktok.com/ZMh8vYk4Q/", True),
        ("vt.tiktok.com/ZSabc123", True),
        ("https://www.tiktok.com/t/ZTRVdT6Gq/", True),
        ("https://www.tiktok.com/@name/video/1", False),
        ("https://vm.tiktok.com/", False),
        ("https://vm.tiktok.com.evil.example/ZM1/", False),
        ("ftp://vm.tiktok.com/ZM1/", False),
    ],
)
def test_short_links_are_recognised(text, short):
    assert social_resolve.is_short_link(text) is short


def _redirecting_session(hops: dict[str, str], seen: list[str]):
    class _Session:
        def __init__(self, *a, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        def get(self, url, allow_redirects):
            assert allow_redirects is False
            seen.append(url)
            if url in hops:
                return _Resp(302, {"Location": hops[url]})
            return _Resp(200)

    return _Session


@pytest.mark.asyncio
async def test_a_tiktok_share_link_leads_to_its_author():
    from api.network.dns_filter.entry_types import parse_entry_input

    seen: list[str] = []
    hops = {
        "https://vm.tiktok.com/ZMabc/": (
            "https://www.tiktok.com/@some_creator/video/7300000000000000000?_r=1"
        )
    }
    with patch("aiohttp.ClientSession", _redirecting_session(hops, seen)), patch.object(
        social_resolve, "resolve_enabled", return_value=True
    ):
        target = await social_resolve.expand_short_link("http://vm.tiktok.com/ZMabc/")
    assert seen == ["https://vm.tiktok.com/ZMabc/"]
    assert parse_entry_input(target) == ("social_handle", "tiktok:some_creator")


@pytest.mark.asyncio
async def test_a_dead_share_link_names_nobody():
    hops = {"https://vm.tiktok.com/ZMdead/": "https://www.tiktok.com/?_r=1"}
    with patch("aiohttp.ClientSession", _redirecting_session(hops, [])), patch.object(
        social_resolve, "resolve_enabled", return_value=True
    ):
        target = await social_resolve.expand_short_link("https://vm.tiktok.com/ZMdead/")
    assert target is None


@pytest.mark.asyncio
async def test_a_share_link_redirect_off_tiktok_ends_the_lookup():
    seen: list[str] = []
    hops = {"https://vm.tiktok.com/ZMx/": "https://10.0.0.1/admin"}
    with patch("aiohttp.ClientSession", _redirecting_session(hops, seen)), patch.object(
        social_resolve, "resolve_enabled", return_value=True
    ):
        assert (
            await social_resolve.expand_short_link("https://vm.tiktok.com/ZMx/") is None
        )
    assert seen == ["https://vm.tiktok.com/ZMx/"]


@pytest.mark.asyncio
async def test_share_links_are_not_followed_when_lookups_are_off():
    with patch.object(social_resolve, "resolve_enabled", return_value=False), patch(
        "aiohttp.ClientSession"
    ) as session:
        assert (
            await social_resolve.expand_short_link("https://vm.tiktok.com/ZMx/") is None
        )
    session.assert_not_called()
