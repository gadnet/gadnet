import types
from unittest.mock import AsyncMock

import pytest
from fastapi.responses import HTMLResponse

from api.admin import pwa

from api.cache.advanced_cache import advanced_cache as _real_cache
from api.i18n.translator import _current_language


def _patch_cache(monkeypatch, *, get_return=None):
    get_mock = AsyncMock(return_value=get_return)
    set_mock = AsyncMock(return_value=True)
    monkeypatch.setattr(_real_cache, "get", get_mock)
    monkeypatch.setattr(_real_cache, "set", set_mock)
    return get_mock, set_mock


class _FakeRendered:

    def __init__(self, body: bytes = b"<html>rendered</html>"):
        self.body = body


def _fake_request(*, fragment: bool = False, force: bool = False):
    headers = {"x-requested-with": pwa._ADMIN_ROUTER_XRW} if fragment else {}
    state = types.SimpleNamespace()
    if force:
        state._force_shell_cache = True
    return types.SimpleNamespace(headers=headers, state=state)


def _ctx(page: str = "zones") -> dict:
    return {"request": object(), "current_page": page, "breadcrumb": page}


def test_is_fragment_request_only_on_exact_header():
    assert pwa._is_fragment_request(_fake_request(fragment=True)) is True
    assert pwa._is_fragment_request(_fake_request(fragment=False)) is False
    assert pwa._is_fragment_request(_fake_request(force=True)) is True
    other = types.SimpleNamespace(
        headers={"x-requested-with": "XMLHttpRequest"}, state=types.SimpleNamespace()
    )
    assert pwa._is_fragment_request(other) is False


def test_shell_cache_key_is_locale_namespaced():
    token = pwa._server_asset_version()
    _current_language.set("en")
    key_en = pwa._shell_cache_key("zones")
    _current_language.set("pl")
    key_pl = pwa._shell_cache_key("zones")
    _current_language.set("en")
    assert key_en == f"admin-shell:v{token}:en:zones"
    assert key_pl == f"admin-shell:v{token}:pl:zones"
    assert key_en != key_pl


@pytest.mark.asyncio
async def test_fragment_miss_renders_and_caches_plaintext(monkeypatch):
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    calls = {"render": 0}

    def _fake_tr(*, request, name, context):
        calls["render"] += 1
        return _FakeRendered()

    monkeypatch.setattr(pwa.templates, "TemplateResponse", _fake_tr)
    get_mock, set_mock = _patch_cache(monkeypatch, get_return=None)

    resp = await pwa.render_admin_shell(
        request=_fake_request(fragment=True), name="zone_manager.html", context=_ctx()
    )
    assert isinstance(resp, _FakeRendered)
    assert calls["render"] == 1
    get_mock.assert_awaited_once()
    set_mock.assert_awaited_once()
    _, kwargs = set_mock.call_args
    assert kwargs["encrypt"] is False
    assert kwargs["tags"] == ["admin-shell", "admin-shell:zones"]


@pytest.mark.asyncio
async def test_fragment_hit_returns_cached_without_render(monkeypatch):
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    calls = {"render": 0}

    def _fake_tr(*, request, name, context):
        calls["render"] += 1
        return _FakeRendered()

    monkeypatch.setattr(pwa.templates, "TemplateResponse", _fake_tr)
    _get_mock, set_mock = _patch_cache(monkeypatch, get_return="<html>cached</html>")

    resp = await pwa.render_admin_shell(
        request=_fake_request(fragment=True), name="zone_manager.html", context=_ctx()
    )
    assert isinstance(resp, HTMLResponse)
    assert resp.body == b"<html>cached</html>"
    assert calls["render"] == 0
    set_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_non_fragment_never_touches_cache(monkeypatch):
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    monkeypatch.setattr(pwa.templates, "TemplateResponse", lambda **kw: _FakeRendered())
    get_mock, set_mock = _patch_cache(monkeypatch)

    await pwa.render_admin_shell(
        request=_fake_request(fragment=False), name="zone_manager.html", context=_ctx()
    )
    get_mock.assert_not_awaited()
    set_mock.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("page", ["recovery", "pqc-status"])
async def test_non_cacheable_pages_never_cache(monkeypatch, page):
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: True)
    monkeypatch.setattr(pwa.templates, "TemplateResponse", lambda **kw: _FakeRendered())
    get_mock, set_mock = _patch_cache(monkeypatch)

    await pwa.render_admin_shell(
        request=_fake_request(fragment=True), name="x.html", context=_ctx(page)
    )
    get_mock.assert_not_awaited()
    set_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_disabled_flag_bypasses_cache(monkeypatch):
    monkeypatch.setattr(pwa, "_shell_cache_enabled", lambda: False)
    monkeypatch.setattr(pwa.templates, "TemplateResponse", lambda **kw: _FakeRendered())
    get_mock, set_mock = _patch_cache(monkeypatch)

    await pwa.render_admin_shell(
        request=_fake_request(fragment=True), name="zone_manager.html", context=_ctx()
    )
    get_mock.assert_not_awaited()
    set_mock.assert_not_awaited()


def test_bulk_registry_excludes_non_cacheable_pages():
    paths = [p for p, _ in pwa._SIDEBAR_SHELL_HANDLERS]
    assert "/admin/recovery" not in paths
    assert "/admin/pqc-status" not in paths
    assert "/admin/zones" in paths
    assert "/admin" not in paths
    assert len(paths) == len(set(paths))
