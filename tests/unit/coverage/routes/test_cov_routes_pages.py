from __future__ import annotations

import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from _cov_routes_helpers import AuditRecorder, FakeDB, PagedScanDB
from fastapi import FastAPI
from fastapi.testclient import TestClient

import api.auth.dependencies as deps
import api.core.database as core_db
from api.auth.models import User
from api.routes import dashboard_router, faq, static_router
from api.routes.docs import docs_router, render_swagger_ui_html
from api.routes.i18n_routes import router as i18n_router
from api.routes.user_dashboard import WEBPUSH_PAGE_PATH, user_dashboard_router


def _user(roles, uuid_="uuid-u1", name="alice") -> User:
    return User(
        uuid=uuid_,
        username=name,
        full_name="A",
        email=f"{name}@example.com",
        hashed_password="x",
        roles=roles,
    )


def test_dashboard_renders_logo_in_router_language(monkeypatch):
    import api.routes.dashboard as dash

    monkeypatch.setattr(dash, "get_current_language", lambda: "pl")
    app = FastAPI()
    app.include_router(dashboard_router)
    resp = TestClient(app).get("/dashboard/")
    assert resp.status_code == 200
    assert '<html lang="pl">' in resp.text
    assert "/static/images/gadnet-logo.png" in resp.text


@pytest.mark.parametrize(
    ("host", "target"),
    [
        ("admin.gadnet.lan", "/admin/"),
        ("Admin.Gadnet.Lan", "/admin/"),
        ("gadnet.lan", "/dashboard/"),
    ],
)
def test_root_redirect_by_host(host, target):
    app = FastAPI()
    app.include_router(static_router)
    resp = TestClient(app).get("/", headers={"host": host}, follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == target


def test_favicon_is_served():
    app = FastAPI()
    app.include_router(static_router)
    resp = TestClient(app).get("/favicon.ico")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "image/x-icon"
    assert len(resp.content) > 0


@pytest.fixture
def docs_app():
    app = FastAPI(title="GADNET API", docs_url=None, redoc_url=None, openapi_url=None)
    app.include_router(docs_router)
    yield app
    app.dependency_overrides.clear()


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_refuse_anonymous(docs_app, path):
    resp = TestClient(docs_app).get(path, follow_redirects=False)
    assert resp.status_code == 401


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_refuse_non_admin(docs_app, monkeypatch, path):
    import api.infrastructure.logging.audit_logger as audit_mod

    audit = AuditRecorder()
    monkeypatch.setattr(audit_mod, "audit_logger", audit)
    docs_app.dependency_overrides[deps.get_current_user_from_request] = lambda: _user(
        ["user"]
    )
    resp = TestClient(docs_app).get(path, follow_redirects=False)
    assert resp.status_code == 403
    assert audit.events[0]["event_type"] == "authorization_failure"
    assert audit.events[0]["required_roles"] == ["admin"]


def test_docs_for_admin_are_self_hosted(docs_app):
    docs_app.dependency_overrides[deps.get_current_user_from_request] = lambda: _user(
        ["admin"]
    )
    client = TestClient(docs_app)
    page = client.get("/docs")
    assert page.status_code == 200
    assert "<title>GADNET API - Swagger UI</title>" in page.text
    assert "cdn" not in page.text.lower()
    assert 'data-openapi-url="/openapi.json"' in page.text
    redirect = client.get("/redoc", follow_redirects=False)
    assert redirect.status_code == 307 and redirect.headers["location"] == "/docs"
    schema = client.get("/openapi.json").json()
    assert schema["info"]["title"] == "GADNET API"


def test_swagger_html_escapes_title_and_url():
    html = render_swagger_ui_html('<x>"', '/o.json?a=1&b="2"')
    assert "<title>&lt;x&gt;&quot;</title>" in html
    assert 'data-openapi-url="/o.json?a=1&amp;b=&quot;2&quot;"' in html


def test_i18n_languages_and_current(monkeypatch):
    from api.routes import i18n_routes

    monkeypatch.setattr(i18n_routes, "get_current_language", lambda: "pl")
    app = FastAPI()
    app.include_router(i18n_router)
    client = TestClient(app)
    body = client.get("/api/i18n/languages").json()
    assert body["success"] is True and body["current"] == "pl"
    codes = {lang["code"]: lang for lang in body["languages"]}
    assert set(codes) == {"en", "pl"}
    assert sum(lang["is_default"] for lang in body["languages"]) == 1
    cur = client.get("/api/i18n/current").json()
    assert cur["current_language"] == "pl"
    assert "en" in cur["available_languages"]


@pytest.fixture
def faq_client():
    app = FastAPI()
    app.include_router(faq.faq_router)
    return TestClient(app)


def test_faq_index_lists_shipped_topics_most_urgent_first(faq_client, monkeypatch):
    monkeypatch.setattr(faq, "get_current_language", lambda: "en")
    resp = faq_client.get(faq.FAQ_PAGE_PATH)
    assert resp.status_code == 200
    for slug in ("fraud-alert", "certificate-warning", "system-update"):
        assert f"{faq.FAQ_PAGE_PATH}/{slug}" in resp.text
    topics = [faq._topic_summary(s) for s in faq.available_topics()]
    order = sorted(
        topics, key=lambda t: faq._SEVERITIES.index(t["severity"]), reverse=True
    )
    positions = [resp.text.find(f"{faq.FAQ_PAGE_PATH}/{t['slug']}") for t in order]
    assert positions == sorted(positions)


def test_faq_topic_renders_markdown(faq_client, monkeypatch):
    monkeypatch.setattr(faq, "get_current_language", lambda: "en")
    resp = faq_client.get(f"{faq.FAQ_PAGE_PATH}/fraud-alert")
    assert resp.status_code == 200
    title = faq._topic_summary("fraud-alert")["title"]
    from html import escape

    assert escape(title) in resp.text or title in resp.text


@pytest.mark.parametrize("slug", ["no-such-topic", "UPPER", "..%2Fsecret", "a" * 70])
def test_faq_unknown_or_bad_slug_is_404(faq_client, slug):
    assert faq_client.get(f"{faq.FAQ_PAGE_PATH}/{slug}").status_code == 404


def test_faq_language_fallback_to_english(monkeypatch, tmp_path):
    root = tmp_path / "faq"
    (root / "en").mkdir(parents=True)
    (root / "de").mkdir()
    (root / "en" / "only-en.md").write_text("title: Only EN\n\nbody", encoding="utf-8")
    (root / "en" / "index.md").write_text("x", encoding="utf-8")
    (root / "en" / "Bad_Name.md").write_text("x", encoding="utf-8")
    monkeypatch.setattr(faq, "_faq_root", lambda: root.resolve())
    monkeypatch.setattr(faq, "get_current_language", lambda: "fr")
    assert faq._language_dirs() == ["fr", "en"]
    assert faq.available_topics() == ["only-en"]
    assert faq._topic_file("only-en") == (root / "en" / "only-en.md").resolve()
    summary = faq._topic_summary("only-en")
    assert summary == {
        "slug": "only-en",
        "title": "Only EN",
        "summary": "",
        "severity": "info",
    }
    assert faq._topic_summary("missing") is None


def test_faq_symlink_escaping_root_is_ignored(monkeypatch, tmp_path):
    root = tmp_path / "faq"
    (root / "en").mkdir(parents=True)
    outside = tmp_path / "secret.md"
    outside.write_text("secret", encoding="utf-8")
    link = root / "en" / "leak.md"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not permitted on this host")
    monkeypatch.setattr(faq, "_faq_root", lambda: root.resolve())
    monkeypatch.setattr(faq, "get_current_language", lambda: "en")
    assert faq._topic_file("leak") is None


def test_faq_unreadable_topic_and_directory(monkeypatch, tmp_path):
    root = tmp_path / "faq"
    (root / "en").mkdir(parents=True)
    (root / "en" / "broken.md").write_text("x", encoding="utf-8")
    monkeypatch.setattr(faq, "_faq_root", lambda: root.resolve())
    monkeypatch.setattr(faq, "get_current_language", lambda: "en")

    def boom(text):
        raise ValueError("bad markdown")

    monkeypatch.setattr(faq, "_render_markdown", boom)
    assert faq._topic_summary("broken") is None
    app = FastAPI()
    app.include_router(faq.faq_router)
    assert TestClient(app).get(f"{faq.FAQ_PAGE_PATH}/broken").status_code == 404

    def glob_fail(self, pattern):
        raise OSError("io")

    monkeypatch.setattr(Path, "glob", glob_fail)
    assert faq.available_topics() == []


def test_faq_root_production_path(monkeypatch):
    import api.core.config as cfg

    monkeypatch.setattr(cfg, "IS_WINDOWS", False)
    monkeypatch.setattr(cfg, "IS_DEVELOPMENT", False)
    assert faq._faq_root() == Path("/opt/gadnet/docs/faq").resolve()


async def test_rule_note_is_narrow(monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(core_db, "db", db)
    rid = str(uuid.uuid4())
    assert await faq._rule_note(None) is None
    assert await faq._rule_note("not-a-uuid") is None
    assert await faq._rule_note(rid) is None
    db.data[f"push_protection_rule:{rid}"] = {
        "name": " Scam ",
        "custom_help_message": " Do not pay ",
        "trigger_domain": "evil.example",
    }
    assert await faq._rule_note(rid) == {"name": "Scam", "message": "Do not pay"}
    db.data[f"push_protection_rule:{rid}"]["enabled"] = False
    assert await faq._rule_note(rid) is None
    db.data[f"push_protection_rule:{rid}"] = {"custom_help_message": "  "}
    assert await faq._rule_note(rid) is None
    db.fail_on.add("get")
    assert await faq._rule_note(rid) is None


def test_faq_topic_with_rule_shows_admin_note(faq_client, monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(core_db, "db", db)
    monkeypatch.setattr(faq, "get_current_language", lambda: "en")
    rid = str(uuid.uuid4())
    db.data[f"push_protection_rule:{rid}"] = {
        "name": "Bank scam",
        "custom_help_message": "Call the bank on the number on your card",
        "trigger_domain": "secret-trigger.example",
    }
    resp = faq_client.get(f"{faq.FAQ_PAGE_PATH}/fraud-alert", params={"rule": rid})
    assert resp.status_code == 200
    assert "Call the bank on the number on your card" in resp.text
    assert "secret-trigger.example" not in resp.text


@pytest.fixture
def optin_app():
    app = FastAPI()
    app.include_router(user_dashboard_router)
    return app


def test_legacy_onboarding_path_redirects_to_household_host(optin_app):
    if WEBPUSH_PAGE_PATH == "/onboarding":
        pytest.skip("configured page path equals the legacy one")
    resp = TestClient(optin_app).get("/onboarding", follow_redirects=False)
    assert resp.status_code == 301
    assert resp.headers["location"].startswith("https://onboarding.")
    assert resp.headers["location"].endswith(WEBPUSH_PAGE_PATH)


def test_optin_page_anonymous_has_no_devices(optin_app, monkeypatch):
    async def anon(request):
        raise RuntimeError("no session")

    monkeypatch.setattr(deps, "get_current_user_from_request", anon)
    resp = TestClient(optin_app).get(WEBPUSH_PAGE_PATH)
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]


def test_optin_page_lists_signed_in_users_devices(optin_app, monkeypatch):
    db = PagedScanDB()
    monkeypatch.setattr(core_db, "db", db)
    user = _user(["admin"], uuid_="uuid-me")

    async def signed_in(request):
        return user

    monkeypatch.setattr(deps, "get_current_user_from_request", signed_in)
    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )
    db.data["push_subscription:uuid-me:abcdef0123456789"] = {
        "user_agent": ua,
        "client_ip": "192.168.1.77",
        "created_at": "2026-10-13",
    }
    db.data["push_subscription:uuid-me:ffff000011112222"] = None
    db.data["push_subscription:uuid-other:9999"] = {"client_ip": "192.168.1.99"}
    resp = TestClient(optin_app).get(WEBPUSH_PAGE_PATH)
    assert resp.status_code == 200
    assert "192.168.1.77" in resp.text or "abcdef01" in resp.text
    assert "192.168.1.99" not in resp.text


def test_optin_page_survives_database_failure(optin_app, monkeypatch):
    db = FakeDB()
    db.fail_on.add("scan")
    monkeypatch.setattr(core_db, "db", db)

    async def signed_in(request):
        return _user(["user"])

    monkeypatch.setattr(deps, "get_current_user_from_request", signed_in)
    assert TestClient(optin_app).get(WEBPUSH_PAGE_PATH).status_code == 200


def test_page_context_reads_live_webpush_path(monkeypatch):
    monkeypatch.setattr(faq, "get_webpush_page_path", lambda: "/push-now")
    req = SimpleNamespace(state=SimpleNamespace(csp_nonce="n0nce"))
    ctx = faq._page_context(req)
    assert ctx["webpush_page_path"] == "/push-now"
    assert ctx["csp_nonce"] == "n0nce"
    assert ctx["faq_page_path"] == faq.FAQ_PAGE_PATH


def test_faq_hostile_language_code_cannot_leave_the_root(monkeypatch, tmp_path):
    root = tmp_path / "faq"
    (root / "en").mkdir(parents=True)
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "leak.md").write_text("secret", encoding="utf-8")
    monkeypatch.setattr(faq, "_faq_root", lambda: root.resolve())
    monkeypatch.setattr(faq, "get_current_language", lambda: "../x")
    assert faq._topic_file("leak") is None
