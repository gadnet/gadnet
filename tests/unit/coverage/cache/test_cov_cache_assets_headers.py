from __future__ import annotations

import base64
import importlib
import json
import os
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI, Response
from fastapi.responses import PlainTextResponse

from api.cache import cache_headers as ch
from api.cache.advanced_cache import CacheLevel, CacheStrategy

asset_mod = importlib.import_module("api.cache.asset_cache")


class FakeAdvancedCache:
    def __init__(self):
        self.store: dict[str, object] = {}
        self.fail_get = False
        self.fail_set = False
        self.deleted: list[str] = []
        self.invalidated: list[list[str]] = []
        self.set_calls: list[tuple] = []

    async def get(self, key, level=CacheLevel.REDIS):
        if self.fail_get:
            raise RuntimeError("decrypt failed after reboot")
        return self.store.get(key)

    async def set(
        self, key, value, ttl=None, cache_level=None, strategy=None, tags=None
    ):
        if self.fail_set:
            raise RuntimeError("cache unavailable")
        self.set_calls.append((key, ttl, cache_level, strategy, tags))
        self.store[key] = value
        return True

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def invalidate_by_tags(self, tags):
        self.invalidated.append(tags)
        n = len(self.store)
        self.store.clear()
        return n


@pytest.fixture
def fake_cache(monkeypatch):
    fc = FakeAdvancedCache()
    monkeypatch.setattr(asset_mod, "advanced_cache", fc)
    return fc


@pytest.fixture
def static_dir(tmp_path):
    root = tmp_path / "static"
    (root / "css").mkdir(parents=True)
    (root / "css" / "a.css").write_bytes(b"body{color:red}")
    (root / "js").mkdir()
    (root / "js" / "app.js").write_bytes(b"console.log(1)")
    (root / "blob.unknownext").write_bytes(b"\x00\x01")
    (tmp_path / "secret.txt").write_text("top secret")
    return root


def _app(mw):
    app = FastAPI()
    app.middleware("http")(mw)

    @app.get("/static/{rest:path}")
    async def fallback(rest: str):
        return PlainTextResponse("fallback", status_code=418)

    @app.get("/other")
    async def other():
        return {"ok": True}

    return app


async def _client(app):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://t"
    )


async def test_serves_static_file_with_validators_and_caches_body(
    static_dir, fake_cache
):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir), max_age=120)
    async with await _client(_app(mw)) as c:
        r = await c.get("/static/css/a.css")
    assert r.status_code == 200
    assert r.content == b"body{color:red}"
    assert r.headers["content-type"].startswith("text/css")
    assert r.headers["cache-control"] == "public, max-age=120"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["etag"].startswith('W/"')
    etag = r.headers["etag"][2:].strip('"')
    assert r.headers["x-asset-version"] == etag[:8]
    ((key, ttl, level, strategy, tags),) = fake_cache.set_calls
    st = (static_dir / "css" / "a.css").stat()
    assert key == f"asset:css/a.css:{st.st_mtime_ns}:{st.st_size}"
    assert ttl == 120 and level == CacheLevel.MEMORY and "assets" in tags
    assert strategy == CacheStrategy.WRITE_TO_LEVEL
    assert base64.b64decode(fake_cache.store[key]["content_b64"]) == b"body{color:red}"


async def test_if_none_match_returns_304(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        first = await c.get("/static/js/app.js")
        second = await c.get(
            "/static/js/app.js", headers={"If-None-Match": first.headers["etag"]}
        )
    assert second.status_code == 304
    assert second.content == b""


async def test_if_modified_since_iso_form_returns_304(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        r = await c.get(
            "/static/js/app.js", headers={"If-Modified-Since": "2999-01-01T00:00:00GMT"}
        )
    assert r.status_code == 304


async def test_if_modified_since_echoing_last_modified_returns_304(
    static_dir, fake_cache
):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        first = await c.get("/static/js/app.js")
        r = await c.get(
            "/static/js/app.js",
            headers={"If-Modified-Since": first.headers["last-modified"]},
        )
    assert r.status_code == 304


async def test_unparseable_if_modified_since_serves_body(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        r = await c.get("/static/js/app.js", headers={"If-Modified-Since": "garbage"})
    assert r.status_code == 200


async def test_missing_file_is_404_and_non_static_passes_through(
    static_dir, fake_cache
):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        assert (await c.get("/static/nope.css")).status_code == 404
        assert (await c.get("/other")).json() == {"ok": True}


async def test_unknown_mime_falls_back_to_octet_stream(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        r = await c.get("/static/blob.unknownext")
    assert r.headers["content-type"] == "application/octet-stream"


async def test_traversal_outside_static_dir_is_refused(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    req = SimpleNamespace(url=SimpleNamespace(path="/static/../secret.txt"), headers={})
    resp = await mw._handle_static_request(req)
    assert resp.status_code == 403
    assert b"secret" not in resp.body


async def test_handler_exception_falls_back_to_next_app(
    static_dir, fake_cache, monkeypatch
):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))

    async def boom(_req):
        raise RuntimeError("disk error")

    monkeypatch.setattr(mw, "_handle_static_request", boom)
    async with await _client(_app(mw)) as c:
        r = await c.get("/static/css/a.css")
    assert r.status_code == 418 and r.text == "fallback"


async def test_unreadable_file_is_500(static_dir, fake_cache, monkeypatch):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))

    async def none_content(*_a):
        return None, None

    monkeypatch.setattr(mw, "_get_file_content", none_content)
    async with await _client(_app(mw)) as c:
        r = await c.get("/static/css/a.css")
    assert r.status_code == 500


async def test_cached_body_served_without_disk_read(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    path = static_dir / "css" / "a.css"
    st = path.stat()
    key = f"asset:css/a.css:{st.st_mtime_ns}:{st.st_size}"
    fake_cache.store[key] = {
        "content_b64": base64.b64encode(b"FROM-CACHE").decode(),
        "encoding": "br",
    }
    content, enc = await mw._get_file_content(path, "css/a.css")
    assert (content, enc) == (b"FROM-CACHE", "br")
    assert fake_cache.set_calls == []


async def test_content_encoding_adds_vary(static_dir, fake_cache, monkeypatch):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))

    async def encoded(*_a):
        return b"x", "gzip"

    monkeypatch.setattr(mw, "_get_file_content", encoded)
    async with await _client(_app(mw)) as c:
        r = await c.get("/static/css/a.css")
    assert r.headers["content-encoding"] == "gzip"
    assert r.headers["vary"] == "Accept-Encoding"


async def test_legacy_cache_format_and_cache_errors_fall_back_to_disk(
    static_dir, fake_cache
):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    path = static_dir / "css" / "a.css"
    st = path.stat()
    key = f"asset:css/a.css:{st.st_mtime_ns}:{st.st_size}"
    fake_cache.store[key] = {"content": "b'legacy repr'"}
    assert (await mw._get_file_content(path, "css/a.css"))[0] == b"body{color:red}"
    fake_cache.fail_get = True
    assert (await mw._get_file_content(path, "css/a.css"))[0] == b"body{color:red}"


async def test_cache_write_failure_still_serves_asset(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=static_dir)
    fake_cache.fail_set = True
    async with await _client(_app(mw)) as c:
        response = await c.get("/static/css/a.css")
    assert response.status_code == 200
    assert response.content == b"body{color:red}"


async def test_same_size_edit_within_one_second_serves_matching_body(
    static_dir, fake_cache
):
    mw = asset_mod.AssetCacheMiddleware(static_dir=static_dir)
    path = static_dir / "js" / "app.js"
    original = path.stat()
    second = original.st_mtime_ns // 1_000_000_000 * 1_000_000_000
    os.utime(path, ns=(original.st_atime_ns, second + 100_000_000))
    async with await _client(_app(mw)) as c:
        first = await c.get("/static/js/app.js")
        path.write_bytes(b"console.log(2)")
        os.utime(path, ns=(original.st_atime_ns, second + 200_000_000))
        second_response = await c.get(
            "/static/js/app.js", headers={"If-None-Match": first.headers["etag"]}
        )
    assert second_response.status_code == 200
    assert second_response.content == b"console.log(2)"
    assert second_response.headers["etag"] != first.headers["etag"]


async def test_missing_file_read_returns_none(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    gone = static_dir / "gone.css"
    assert await mw._get_file_content(gone, "gone.css") == (None, None)


async def test_edited_file_gets_new_etag(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    path = static_dir / "css" / "a.css"
    async with await _client(_app(mw)) as c:
        e1 = (await c.get("/static/css/a.css")).headers["etag"]
        path.write_bytes(b"body{color:blue;margin:0}")
        st = path.stat()
        os.utime(path, (st.st_atime, st.st_mtime + 10))
        e2 = (await c.get("/static/css/a.css")).headers["etag"]
        e3 = (await c.get("/static/css/a.css")).headers["etag"]
    assert e1 != e2 and e2 == e3


async def test_preload_is_best_effort(static_dir, fake_cache, monkeypatch):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    real = mw._get_file_content

    async def picky(full_path, rel):
        if rel == "js/app.js":
            raise RuntimeError("corrupt")
        return await real(full_path, rel)

    monkeypatch.setattr(mw, "_get_file_content", picky)
    await mw.preload_critical_assets(["css/a.css", "js/app.js", "missing.png"])
    keys = [k for k, *_ in fake_cache.set_calls]
    assert len(keys) == 1 and keys[0].startswith("asset:css/a.css:")


async def test_invalidate_all_assets(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    mw.etag_cache["x"] = "y"
    await mw.invalidate_asset_cache()
    assert fake_cache.invalidated == [["assets", "static"]]
    assert mw.etag_cache == {}


async def test_invalidate_single_asset_drops_its_cached_body(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        await c.get("/static/css/a.css")
    assert fake_cache.store and mw.etag_cache
    await mw.invalidate_asset_cache("css/a.css")
    assert not [k for k in fake_cache.store if k.startswith("asset:css/a.css")]
    assert mw.etag_cache == {}


def test_module_globals_point_at_real_static_dir():
    assert asset_mod.STATIC_DIR.name == "static"
    assert asset_mod.asset_cache_middleware.static_dir == asset_mod.STATIC_DIR
    assert "manifest.json" in asset_mod.CRITICAL_ASSETS


def test_add_cache_headers_private_and_public():
    r = Response()
    ch.add_cache_headers(r, max_age=10, stale_while_revalidate=20)
    assert (
        r.headers["Cache-Control"] == "private, max-age=10, stale-while-revalidate=20"
    )
    assert r.headers["Vary"] == "Cookie, Authorization"
    ch.add_cache_headers(r, private=False)
    assert r.headers["Cache-Control"].startswith("public, max-age=30")


def test_generate_etag_is_stable_and_order_independent():
    a = ch.generate_etag({"a": 1, "b": 2})
    b = ch.generate_etag({"b": 2, "a": 1})
    assert a == b and a.startswith('W/"') and len(a) == 20
    assert ch.generate_etag([1, 2]) != ch.generate_etag([2, 1])
    assert ch.generate_etag("text") == ch.generate_etag("text")


def test_create_cached_response_encodes_json_and_sets_headers():
    resp = ch.create_cached_response({"x": 1}, max_age=5, stale_while_revalidate=7)
    assert isinstance(resp, ch.FastJSONResponse)
    assert json.loads(resp.body) == {"x": 1}
    assert (
        resp.headers["cache-control"] == "private, max-age=5, stale-while-revalidate=7"
    )
    assert resp.headers["etag"] == ch.generate_etag({"x": 1})
    no_tag = ch.create_cached_response({"x": 1}, include_etag=False)
    assert "etag" not in no_tag.headers


def test_presets():
    assert ch.CachePresets.NO_CACHE == {"max_age": 0, "stale_while_revalidate": 0}
    assert ch.CachePresets.REALTIME["max_age"] < ch.CachePresets.DASHBOARD["max_age"]
    assert ch.CachePresets.CONFIG["max_age"] == 300


async def test_etag_mismatch_ignores_if_modified_since(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        r = await c.get(
            "/static/js/app.js",
            headers={
                "If-None-Match": '"stale-etag"',
                "If-Modified-Since": "Fri, 01 Jan 2999 00:00:00 GMT",
            },
        )
    assert r.status_code == 200
    assert r.content == b"console.log(1)"


async def test_304_carries_validators_and_freshness(static_dir, fake_cache):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir), max_age=60)
    async with await _client(_app(mw)) as c:
        first = await c.get("/static/js/app.js")
        by_etag = await c.get(
            "/static/js/app.js", headers={"If-None-Match": first.headers["etag"]}
        )
        by_date = await c.get(
            "/static/js/app.js",
            headers={"If-Modified-Since": first.headers["last-modified"]},
        )
    for r in (by_etag, by_date):
        assert r.status_code == 304
        assert r.headers["etag"] == first.headers["etag"]
        assert r.headers["cache-control"] == "public, max-age=60"
        assert "expires" in r.headers
        assert r.headers["last-modified"] == first.headers["last-modified"]


@pytest.mark.parametrize(
    "header",
    ["W/{etag}", '"other", {etag}', "*", '"a" , W/{etag} ,"b"'],
)
async def test_if_none_match_weak_list_and_star(static_dir, fake_cache, header):
    mw = asset_mod.AssetCacheMiddleware(static_dir=str(static_dir))
    async with await _client(_app(mw)) as c:
        first = await c.get("/static/js/app.js")
        r = await c.get(
            "/static/js/app.js",
            headers={"If-None-Match": header.format(etag=first.headers["etag"][2:])},
        )
    assert r.status_code == 304


def test_conditional_helper_edge_cases():
    from api.cache.conditional import if_none_match_matches

    assert if_none_match_matches('W/"abc"', '"abc"')
    assert if_none_match_matches('"abc"', 'W/"abc"')
    assert if_none_match_matches('"x", "abc"', "abc")
    assert if_none_match_matches("*", '"anything"')
    assert not if_none_match_matches('"abd"', '"abc"')
    assert not if_none_match_matches("", '"abc"')
    assert not if_none_match_matches(None, '"abc"')
    assert not if_none_match_matches(" , ", '"abc"')
