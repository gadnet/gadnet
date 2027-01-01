from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.network.captive_portal.http_app import http_captive_app

_WEBVIEW_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240905.003; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
    "Chrome/128.0.6613.127 Mobile Safari/537.36"
)
_CHROME_ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.6613.127 Mobile Safari/537.36"
)
_SANDBOX_MARKER = 'id="sandbox-card"'
_ASSET_RE = re.compile(
    r'<(?:link[^>]+rel="(?:stylesheet|preload)"[^>]+href'
    r"|script[^>]+src"
    r"|img[^>]+src"
    r"|source[^>]+srcset)=\"([^\"]+)\""
)
_VERSIONED_RE = re.compile(r'(?:href|src|srcset)="/static/[^"]*\?v=([^"]+)"')


@pytest.fixture(scope="module")
def client():
    with TestClient(http_captive_app) as c:
        yield c


def _full_page(client: TestClient) -> str:
    resp = client.get(
        "/captive-portal/portal",
        headers={"User-Agent": _CHROME_ANDROID_UA, "Host": "192.168.1.1"},
    )
    assert resp.status_code == 200
    assert _SANDBOX_MARKER not in resp.text, "regular browser got the popup card"
    return resp.text


def test_linked_assets_are_served_with_real_mime_types(client):
    hrefs = _ASSET_RE.findall(_full_page(client))
    assert hrefs, "portal page links no assets - regex or template drifted"
    for href in hrefs:
        resp = client.get(href, follow_redirects=False)
        assert resp.status_code == 200, f"{href} -> {resp.status_code}"
        ctype = resp.headers.get("content-type", "")
        if href.startswith("/static/css/"):
            assert ctype.startswith("text/css"), f"{href}: {ctype}"
        elif href.startswith("/static/js/"):
            assert ctype.startswith(
                ("text/javascript", "application/javascript")
            ), f"{href}: {ctype}"
        assert "max-age" in resp.headers.get("cache-control", ""), href


def test_missing_static_asset_is_404_and_not_cacheable(client):
    resp = client.get("/static/css/does-not-exist.css", follow_redirects=False)
    assert resp.status_code == 404
    assert resp.headers.get("cache-control") == "no-store"


def test_catch_all_redirect_is_not_cacheable(client):
    resp = client.get("/some-unknown-path", follow_redirects=False)
    assert resp.status_code == 302
    assert "public" not in resp.headers.get("cache-control", "")


@pytest.mark.parametrize(
    "headers",
    [
        {
            "User-Agent": _WEBVIEW_UA,
            "X-Requested-With": "com.android.captiveportallogin",
            "Host": "connectivitycheck.gstatic.com",
        },
        {"User-Agent": _WEBVIEW_UA, "Host": "connectivitycheck.gstatic.com"},
    ],
    ids=["x-requested-with", "wv-on-probe-host"],
)
def test_android_sign_in_sheet_gets_inline_card(client, headers):
    resp = client.get("/captive-portal/portal", headers=headers)
    assert resp.status_code == 200
    assert _SANDBOX_MARKER in resp.text


def test_webview_on_router_host_is_not_a_sandbox(client):
    resp = client.get(
        "/captive-portal/portal",
        headers={"User-Agent": _WEBVIEW_UA, "Host": "192.168.1.1"},
    )
    assert resp.status_code == 200
    assert _SANDBOX_MARKER not in resp.text


def test_stylesheet_is_inlined_not_linked(client):
    page = _full_page(client)
    assert "<style" in page
    assert ".portal-step" in page
    assert ".portal-info-box > strong" in page
    assert (
        'rel="stylesheet"' not in page
    ), "portal still links a stylesheet - a single miss leaves it unstyled again"


def test_inlined_css_carries_no_cascade_layer(client):
    page = _full_page(client)
    css = page.split("<style", 1)[1].split("</style>", 1)[0]
    assert ".portal-body" in css, "wrong <style> block - this is not the portal CSS"

    without_comments = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    assert "@layer" not in without_comments, (
        "setup-portal.css is layered again - every engine older than Chrome 99 "
        "will drop the entire stylesheet"
    )

    depth = 0
    for line in without_comments.split("\n"):
        if line.startswith(".portal-body {"):
            break
        depth += line.count("{") - line.count("}")
    else:  # pragma: no cover
        pytest.fail(".portal-body rule not found in the inlined stylesheet")
    assert depth == 0, f".portal-body is nested {depth} at-rule(s) deep"


def test_install_steps_ship_collapsed_with_separate_platforms(client):
    page = _full_page(client)
    assert re.search(
        r'<details[^>]*id="ca-install-steps">\s*'
        r"<summary>One more step after the download</summary>",
        page,
    )
    platforms = re.findall(
        r'<details class="portal-install-platform" name="ca-install-platform">\s*'
        r"<summary>([^<]+)</summary>\s*<p>[^<]+</p>\s*</details>",
        page,
    )
    assert platforms == ["iPhone / iPad", "Windows", "Android", "macOS"]

    css = page.split("<style", 1)[1].split("</style>", 1)[0]
    assert ".portal-install-platform > summary" in css


def test_bare_bones_style_only_ships_with_the_link_fallback():
    from api.network.captive_portal.http_app import jinja_env

    template = jinja_env.get_template("http_captive_portal.html")
    context = {
        "setup_id": "TEST-0000",
        "setup_ip": "192.168.1.1",
        "setup_ap_ip": "192.168.100.1",
        "setup_domain": "setup.gadnet.local",
        "https_port": 8443,
        "csp_nonce": None,
        "csrf_token": "t",
        "config": {"domain": "GADNET"},
        "version": "0.0.0",
        "current_year": "2026",
        "ip_already_validated": False,
        "ca_fingerprint": None,
        "is_sandbox": False,
        "is_direct_router_access": True,
    }
    marker = "font-family: system-ui"

    inlined = template.render(**context, portal_css=".portal-body { color: red; }")
    assert marker not in inlined, (
        "bare-bones fallback ships alongside the inlined stylesheet and "
        "overrides .portal-body's font, background, colour and padding"
    )

    linked = template.render(**context, portal_css="")
    assert 'rel="stylesheet"' in linked
    assert (
        marker in linked
    ), "fallback vanished - an unreadable CSS file now renders nothing"


def _assert_live_cache_key(page: str, env_globals) -> None:
    from api.version import FRONTEND_VERSION

    assert "asset_version" in env_globals, (
        "register_asset_version is missing on this Jinja environment - the page "
        "falls back to a constant and no edit or build can invalidate a poisoned "
        "cache entry"
    )
    versions = set(_VERSIONED_RE.findall(page))
    assert versions, "no versioned /static URL on the page"
    for token in versions:
        assert token, "empty cache key"
        assert (
            token != FRONTEND_VERSION
        ), f"cache key {token!r} is the bare frontend version - the buster is dead"


def test_port80_page_carries_a_live_cache_key(client):
    from api.network.captive_portal.http_app import jinja_env

    _assert_live_cache_key(_full_page(client), jinja_env.globals)


def test_https_portal_render_carries_a_live_cache_key():
    from types import SimpleNamespace

    from jinja2 import Environment, FileSystemLoader, select_autoescape

    from api.i18n import register_asset_version, register_jinja_globals
    from api.network.captive_portal import portal as portal_module

    templates_dir = Path(portal_module.__file__).parent.parent.parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    register_jinja_globals(SimpleNamespace(env=env))
    register_asset_version(SimpleNamespace(env=env))
    page = env.get_template("http_captive_portal.html").render(
        setup_id="x",
        setup_ip="192.168.1.1",
        setup_ap_ip="192.168.100.1",
        setup_domain="setup.gadnet.local",
        https_port=8443,
        csp_nonce=None,
        csrf_token="t" * 32,
        config={"domain": "GADNET"},
        version="0.1.0",
        current_year="2026",
        ip_already_validated=False,
        ca_fingerprint="",
        portal_css="",
    )
    _assert_live_cache_key(page, env.globals)


def test_pin_form_works_without_javascript(client):
    page = _full_page(client)
    form = page.split('id="pin-form"')[1].split("</form>")[0]
    assert 'method="post"' in form
    assert 'action="/captive-portal/validate-pin-form"' in form
    assert 'name="pin"' in form
    assert 'name="setup_id"' in form
    assert 'name="csrf_token"' in form
    assert "disabled" not in form, "PIN controls ship disabled without JS to undo it"
    assert 'class="portal-step disabled"' not in page


def test_pin_form_post_is_answered(client):
    resp = client.post(
        "/captive-portal/validate-pin-form",
        data={"pin": "000000", "setup_id": "x"},
        follow_redirects=False,
    )
    assert resp.status_code == 200
    assert "<form" in resp.text, "no-JS path did not return a usable retry page"


def test_json_pin_requires_string_input(client, monkeypatch):
    from unittest.mock import AsyncMock

    from api.network.captive_portal import http_app

    validate_pin = AsyncMock()
    monkeypatch.setattr(http_app, "_validate_pin_from_file", validate_pin)
    monkeypatch.setattr(
        http_app.CSRFTokenManager, "validate_token", AsyncMock(return_value=(True, ""))
    )
    response = client.post(
        "/validate-pin",
        json={"pin": 123456, "setup_id": "fixture"},
        headers={"X-CSRF-Token": "fixture", "Cookie": "csrf_token=fixture"},
    )

    assert response.status_code == 400
    assert response.json() == {"success": False, "message": "Invalid PIN format"}
    validate_pin.assert_not_awaited()


def test_pin_form_rejects_a_mismatched_csrf_pair(client):
    resp = client.post(
        "/captive-portal/validate-pin-form",
        data={"pin": "000000", "setup_id": "x", "csrf_token": "a" * 32},
        cookies={"csrf_token": "b" * 32},
        follow_redirects=False,
    )
    assert resp.status_code == 200
    assert "Session expired" in resp.text


def test_health_reports_the_real_mount_on_loopback():
    from fastapi import FastAPI
    from starlette.routing import Mount

    with TestClient(http_captive_app, client=("127.0.0.1", 40000)) as local:
        body = local.get("/health").json()
    assert body["static_mounted"] is True
    assert body["static_probe_ok"] is True
    assert body["css_inlined"] is True
    assert body["asset_version"]
    assert not any(
        isinstance(route, Mount) and route.path == "/static"
        for route in FastAPI().routes
    )


def test_health_excludes_diagnostics_for_lan_clients(client):
    response = client.get("/health", headers={"X-Forwarded-For": "127.0.0.1"})
    assert response.json() == {"status": "ok"}
    assert response.headers["Cache-Control"] == "no-store"


def test_inlined_css_defaults_to_dark(client):
    page = _full_page(client)
    css = page.split("<style", 1)[1].split("</style>", 1)[0]
    root = css[css.index(':root,\n[data-theme="dark"] {') :]
    root = root[: root.index("}")]
    assert "--portal-bg: var(--portal-bg-dark);" in root
    assert "color-scheme: dark;" in root
    assert "prefers-color-scheme" not in css
    assert 'name="color-scheme" content="dark light"' in page
