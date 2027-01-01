from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from jinja2 import ChainableUndefined

REPO = Path(__file__).resolve().parents[3]
TEMPLATES = REPO / "router/api" / "templates"
STATIC = REPO / "router/api" / "static"

_ROUTER_HOST_RE = re.compile(
    r"^(?:(?:admin|setup|admin-pq)\.)?gadnet(?:\.local)?$|^localhost$|^127\.|^192\.168\."
)


def _is_external(url: str) -> bool:
    url = url.strip()
    if not url or url.startswith(("#", "data:", "blob:", "about:", "javascript:")):
        return False
    if url.startswith("//"):
        url = "https:" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    host = (parts.hostname or "").lower()
    return bool(host) and not _ROUTER_HOST_RE.search(host)


_FETCHING_LINK_RELS = {
    "stylesheet",
    "preload",
    "modulepreload",
    "prefetch",
    "preconnect",
    "dns-prefetch",
    "icon",
    "shortcut",
    "apple-touch-icon",
    "manifest",
    "mask-icon",
}


class _FetchCollector(HTMLParser):

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.fetched: list[str] = []
        self.anchors: list[str] = []
        self._in_style = False
        self.inline_css: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "link":
            rels = set(a.get("rel", "").lower().split())
            if rels & _FETCHING_LINK_RELS and a.get("href"):
                self.fetched.append(a["href"])
        elif tag in (
            "script",
            "img",
            "iframe",
            "audio",
            "video",
            "source",
            "track",
            "embed",
            "input",
        ):
            if a.get("src"):
                self.fetched.append(a["src"])
        elif tag == "object" and a.get("data"):
            self.fetched.append(a["data"])
        elif tag == "a" and a.get("href"):
            self.anchors.append(a["href"])
        for key in ("srcset", "imagesrcset"):
            for candidate in a.get(key, "").split(","):
                if candidate.strip():
                    self.fetched.append(candidate.strip().split()[0])
        if tag == "video" and a.get("poster"):
            self.fetched.append(a["poster"])
        if a.get("style"):
            self.inline_css.append(a["style"])
        if tag == "style":
            self._in_style = True

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False

    def handle_data(self, data):
        if self._in_style:
            self.inline_css.append(data)


_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_URL_RE = re.compile(
    r"url\(\s*(?:\"([^\"]*)\"|'([^']*)'|([^)\s]*))\s*\)", re.IGNORECASE
)
_CSS_IMPORT_RE = re.compile(r"@import\s+(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)


def _css_fetches(css: str) -> list[str]:
    css = _CSS_COMMENT_RE.sub("", css)
    urls = [m[0] or m[1] or m[2] for m in _CSS_URL_RE.findall(css)]
    urls += [m[0] or m[1] for m in _CSS_IMPORT_RE.findall(css)]
    return urls


def _external_in_html(html: str) -> list[str]:
    parser = _FetchCollector()
    parser.feed(html)
    parser.close()
    urls = list(parser.fetched)
    for block in parser.inline_css:
        urls += _css_fetches(block)
    return [u for u in urls if _is_external(u)]


def _render_env():
    from api.admin.pwa import templates

    return templates.env.overlay(undefined=ChainableUndefined)


def _stub_url_for(name: str, **params) -> str:
    return "/static/" + str(params.get("path", "")) if name == "static" else "/" + name


def _all_templates() -> list[str]:
    return sorted(
        p.relative_to(TEMPLATES).as_posix()
        for p in TEMPLATES.rglob("*")
        if p.suffix in (".html", ".jinja", ".jinja2", ".j2")
    )


def test_every_template_renders_without_third_party_fetches():
    env = _render_env()
    names = _all_templates()
    assert len(names) > 20, "template discovery drifted"
    rendered, offenders, failures = 0, {}, {}
    for name in names:
        try:
            html = env.get_template(name).render(
                url_for=_stub_url_for, csp_nonce="n", asset_version="t"
            )
        except Exception as exc:  # noqa: BLE001
            failures[name] = f"{type(exc).__name__}: {exc}"
            continue
        rendered += 1
        bad = _external_in_html(html)
        if bad:
            offenders[name] = bad
    assert not offenders, f"templates fetch third-party URLs: {offenders}"
    assert rendered >= 0.9 * len(
        names
    ), f"too many templates failed to render: {failures}"


def test_port80_captive_portal_page_fetches_nothing_external():
    from fastapi.testclient import TestClient

    from api.network.captive_portal.http_app import http_captive_app

    with TestClient(http_captive_app) as client:
        resp = client.get(
            "/captive-portal/portal",
            headers={
                "User-Agent": "Mozilla/5.0 (Linux; Android 14) Chrome/128.0 Mobile",
                "Host": "192.168.1.1",
            },
        )
    assert resp.status_code == 200
    assert (
        "<script" in resp.text
    ), "portal page rendered without scripts - route drifted"
    assert _external_in_html(resp.text) == []


def test_swagger_ui_page_is_self_hosted():
    from api.routes.docs import render_swagger_ui_html

    html = render_swagger_ui_html("GADNET - Swagger UI", "/openapi.json")
    parser = _FetchCollector()
    parser.feed(html)
    assert any(
        "/static/vendor/swagger-ui/swagger-ui-bundle.js" in u for u in parser.fetched
    )
    assert _external_in_html(html) == []
    assert re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html) is None
    for url in parser.fetched:
        path = url.split("?", 1)[0]
        assert (
            STATIC / path.removeprefix("/static/")
        ).is_file(), f"{path} is not vendored"
    init = (STATIC / "js" / "swagger-init.js").read_text(encoding="utf-8")
    assert re.search(r"validatorUrl\s*:\s*null", init)


def test_compliance_dashboard_needs_no_charting_cdn():
    from api.admin.dashboards.compliance import ComplianceDashboardManager

    zero = {"total": 0}
    data = {
        "overview": {
            "compliance_status": "good",
            "overall_score": 90,
            "gdpr_score": 90,
            "security_score": 90,
            "retention_score": 90,
            "audit_score": 90,
        },
        "gdpr_metrics": {"data_requests": zero},
        "retention_status": {"compliance_rate": 100},
        "security_compliance": {"security_score": 90},
        "action_items": [],
        "compliance_trends": {
            "dates": ["2026-09-18", "2026-09-19", "<b>x</b>"],
            "compliance_scores": [80, 85, 90],
        },
    }
    html = ComplianceDashboardManager.generate_dashboard_html(
        ComplianceDashboardManager.__new__(ComplianceDashboardManager), data
    )
    assert _external_in_html(html) == []
    assert "<polyline" in html
    assert "<b>x</b>" not in html, "trend labels must be escaped"


def test_no_stylesheet_fetches_from_a_third_party():
    offenders = {}
    for css in STATIC.rglob("*.css"):
        bad = [
            u for u in _css_fetches(css.read_text(encoding="utf-8")) if _is_external(u)
        ]
        if bad:
            offenders[css.relative_to(STATIC).as_posix()] = bad
    assert not offenders, offenders


def test_font_faces_point_at_vendored_files_with_licenses():
    fonts = set()
    for css in STATIC.rglob("*.css"):
        for url in _css_fetches(css.read_text(encoding="utf-8")):
            if url.split("?", 1)[0].endswith((".woff2", ".woff", ".ttf", ".otf")):
                fonts.add(url.split("?", 1)[0])
    assert fonts, "no @font-face found - tokenizer drifted"
    for url in fonts:
        assert url.startswith("/static/fonts/"), url
        assert (STATIC / url.removeprefix("/static/")).is_file(), url
    assert (
        STATIC / "fonts" / "OFL.txt"
    ).is_file(), "JetBrains Mono ships under OFL-1.1"


def test_pwa_manifests_reference_only_router_assets():
    for manifest in (STATIC / "manifest.json",):
        data = json.loads(manifest.read_text(encoding="utf-8-sig"))
        urls = [i.get("src", "") for i in data.get("icons", [])]
        urls += [s.get("src", "") for s in data.get("screenshots", [])]
        urls += [data.get("start_url", ""), data.get("scope", "")]
        assert not [u for u in urls if _is_external(u)], manifest


_JS_STRING_URL_RE = re.compile(
    r"""(?<!xmlns=)(["'`])(https?:)?//([a-z0-9.-]+)""", re.IGNORECASE
)


def test_service_worker_caches_and_imports_only_same_origin():
    sw = (STATIC / "sw.js").read_text(encoding="utf-8")
    assert "importScripts(" not in sw or not re.search(
        r"importScripts\([^)]*https?:", sw
    )
    hosts = {m[2] for m in _JS_STRING_URL_RE.findall(sw) if m[1]}
    assert not [h for h in hosts if _is_external(f"https://{h}/")], hosts


def _csp(header: str) -> dict[str, list[str]]:
    out = {}
    for part in header.split(";"):
        bits = part.strip().split()
        if bits:
            out[bits[0]] = bits[1:]
    return out


@pytest.mark.parametrize("captive", [False, True], ids=["admin", "captive"])
def test_csp_allows_assets_only_from_the_router(monkeypatch, captive):
    monkeypatch.delenv("ZT_CSP_TRUSTED_DOMAINS", raising=False)
    from api.infrastructure.middleware.security_headers import SecurityHeadersMiddleware

    policy = _csp(
        SecurityHeadersMiddleware()._build_csp_header("n", is_captive_portal=captive)
    )
    from api.auth.services.admin_wifi_device import recognize_origin

    own = {recognize_origin()}
    for directive in (
        "script-src",
        "style-src",
        "font-src",
        "img-src",
        "manifest-src",
        "worker-src",
    ):
        sources = policy.get(directive, policy["default-src"])
        wide = [
            s
            for s in sources
            if (s in ("http:", "https:", "*") or "." in s)
            and not (directive == "img-src" and s in own)
        ]
        assert not wide, f"{directive} admits off-router origins: {wide}"
