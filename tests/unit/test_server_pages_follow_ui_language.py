from __future__ import annotations

from collections.abc import Iterator
from unittest.mock import MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.core import config as core_config
from api.i18n import translator


@pytest.fixture
def polish(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "UI_LANGUAGE", "pl")
    token = translator._current_language.set(None)
    yield
    translator._current_language.reset(token)


def test_login_error_page_uses_ui_language_and_escapes(polish) -> None:
    from api.auth.endpoints import _render_login_error_page

    resp = _render_login_error_page(
        "Title <b>", "Admin > Recovery", primary=("/x?a=1&b=2", "Retry")
    )
    body = resp.body.decode()
    assert '<html lang="pl">' in body
    assert "Title &lt;b&gt;" in body
    assert "Admin &gt; Recovery" in body
    assert 'href="/x?a=1&amp;b=2"' in body
    assert "@@" not in body


def test_passkey_login_page_uses_ui_language(polish) -> None:
    from api.auth.endpoints import _render_webauthn_login_page

    request = MagicMock()
    request.state.csp_nonce = "nonce123"
    resp = _render_webauthn_login_page(request, "/admin/", "admin")
    body = resp.body.decode()
    assert '<html lang="pl">' in body
    import json

    from api.i18n import gettext

    polish = gettext("Starting passkey authentication...")
    assert polish != "Starting passkey authentication..."
    assert f"status.textContent = {json.dumps(polish)};" in body


def test_default_language_is_still_english(monkeypatch) -> None:
    from api.auth.endpoints import _render_login_error_page

    monkeypatch.delitem(core_config.SYSTEM_CONFIG, "UI_LANGUAGE", raising=False)
    token = translator._current_language.set(None)
    try:
        body = _render_login_error_page("T", "M").body.decode()
    finally:
        translator._current_language.reset(token)
    assert '<html lang="en">' in body
    assert "Emergency Recovery" in body


def test_port80_pin_result_page_uses_ui_language(polish) -> None:
    from api.network.captive_portal.http_app import http_captive_app

    client = TestClient(http_captive_app)
    resp = client.post(
        "/captive-portal/validate-pin-form",
        data={"pin": "12", "setup_id": 'abc"><script>'},
        headers={"Host": "192.168.1.1"},
    )
    assert resp.status_code == 200
    assert '<html lang="pl">' in resp.text
    assert 'value="abc&quot;&gt;&lt;script&gt;"' in resp.text


def test_port80_certificate_issue_page_uses_ui_language(polish) -> None:
    from api.network.captive_portal import http_app

    client = TestClient(http_app.http_captive_app)
    with patch.object(
        http_app, "_get_validated_ip_session", return_value={"session_token": "tok"}
    ):
        resp = client.get(
            "/registration/certificate/setup?setup_id=s1&token=tok",
            headers={"Host": "192.168.1.1"},
        )
    assert resp.status_code == 200
    assert '<html lang="pl">' in resp.text
    assert "<strong>&quot;Local Machine&quot;</strong>" not in resp.text
    assert '<strong>"Local Machine"</strong>' in resp.text


def test_captive_fallback_portal_uses_ui_language(polish) -> None:
    from api.network.captive_portal.portal import CaptivePortalManager

    manager = object.__new__(CaptivePortalManager)
    page = manager._get_fallback_portal_html()
    assert '<html lang="pl">' in page
    assert "body { font-family" in page


def test_dashboard_page_uses_ui_language(polish) -> None:
    from api.routes.dashboard import dashboard_router

    app = FastAPI()
    app.include_router(dashboard_router)
    resp = TestClient(app).get("/dashboard/")
    assert '<html lang="pl">' in resp.text


def _config_ready() -> None:
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass


def test_login_page_lang_through_real_app(polish) -> None:
    _config_ready()
    from api.app_factory import create_app

    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
    ):
        client = TestClient(
            create_app(),
            base_url="https://admin.gadnet:8443",
            raise_server_exceptions=False,
        )
        resp = client.get("/auth/login?reason=cert_required")
    assert resp.status_code == 200, resp.text[:200]
    assert '<html lang="pl">' in resp.text
    assert "@@" not in resp.text


def test_pwa_manifest_lang(polish) -> None:
    import asyncio
    import json

    _config_ready()
    from api.admin.pwa import get_manifest

    resp = asyncio.run(get_manifest())
    assert json.loads(resp.body)["lang"] == "pl"


def _port80_portal(client) -> str:
    resp = client.get(
        "/captive-portal/portal",
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/128.0.6613.127 Mobile Safari/537.36"
            ),
            "Host": "192.168.1.1",
        },
    )
    assert resp.status_code == 200
    return resp.text


@pytest.fixture
def portal_storage(monkeypatch, tmp_path) -> None:
    from api.network.captive_portal import http_app, pin_storage

    monkeypatch.setattr(pin_storage, "VALIDATED_IPS_DIR", tmp_path / "validated-ips")
    monkeypatch.setattr(http_app, "CA_PATH", tmp_path / "root_ca.crt")


def test_port80_portal_is_polish_end_to_end(polish, portal_storage) -> None:
    import json
    import re

    from fastapi.testclient import TestClient

    from api.i18n import gettext
    from api.network.captive_portal.http_app import http_captive_app

    with TestClient(http_captive_app) as client:
        body = _port80_portal(client)
    assert '<html lang="pl"' in body
    title = gettext("GADNET - Zero Trust Router")
    assert title != "GADNET - Zero Trust Router" or "Router Zero Trust" in title
    assert title in body
    block = re.search(
        r'<script type="application/json" id="gadnet-i18n-catalog">(.*?)</script>',
        body,
        re.DOTALL,
    )
    assert block, "inline catalogue missing"
    catalog = json.loads(block.group(1))
    assert catalog, "Polish page shipped an empty catalogue"
    assert any(k.startswith("portal.http.") for k in catalog)


def test_port80_portal_english_ships_no_catalogue(monkeypatch, portal_storage) -> None:
    import re

    from fastapi.testclient import TestClient

    from api.network.captive_portal.http_app import http_captive_app

    monkeypatch.setitem(core_config.SYSTEM_CONFIG, "UI_LANGUAGE", "en")
    token = translator._current_language.set(None)
    try:
        with TestClient(http_captive_app) as client:
            body = _port80_portal(client)
    finally:
        translator._current_language.reset(token)
    assert '<html lang="en"' in body
    assert re.search(r'id="gadnet-i18n-catalog">\{\}</script>', body)
