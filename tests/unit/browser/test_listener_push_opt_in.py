from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

ORIGIN = {"Origin": "https://gadnet:8445", "Sec-Fetch-Site": "same-origin"}


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    return TestClient(
        create_browser_api_app(),
        base_url="https://gadnet:8445",
        raise_server_exceptions=False,
    )


def test_the_opt_in_page_is_served(client):
    from api.core.config import get_webpush_page_path

    page = client.get(get_webpush_page_path())
    assert page.status_code == 200, page.text[:300]
    assert "/static/js/security-optin.js" in page.text
    assert page.headers["x-frame-options"] == "DENY"


def test_the_service_worker_is_served_from_the_root(client):
    sw = client.get("/sw.js")
    assert sw.status_code == 200
    assert "javascript" in sw.headers["content-type"]
    assert sw.headers.get("service-worker-allowed") == "/"


def test_the_faq_notifications_open_is_served(client):
    from api.core.config import get_faq_page_path

    assert client.get(get_faq_page_path()).status_code == 200


def test_the_vapid_key_answers_in_stage2(client):
    with (
        patch("api.routes.webpush.is_admin_configured", AsyncMock(return_value=True)),
        patch(
            "api.routes.webpush.get_or_create_keypair",
            AsyncMock(return_value=type("K", (), {"public_b64url": "BKEY"})()),
        ),
    ):
        r = client.get("/api/v1/push/vapid-public-key")
    assert r.status_code == 200, r.text[:200]
    assert r.json()["public_key"] == "BKEY"
    assert r.headers["cache-control"] == "no-store"


def test_a_cross_site_subscribe_is_refused_before_the_route(client):
    r = client.post(
        "/api/v1/push/subscribe-guest",
        json={},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert r.status_code == 403


def test_member_subscribe_needs_a_session(client):
    with patch("api.routes.webpush.is_admin_configured", AsyncMock(return_value=True)):
        r = client.post("/api/v1/push/subscribe", json={}, headers=ORIGIN)
    assert r.status_code in (401, 422)


def test_the_admin_panel_is_still_absent(client):
    assert client.get("/admin/").status_code == 404
    assert client.get("/admin/api/users").status_code == 404
