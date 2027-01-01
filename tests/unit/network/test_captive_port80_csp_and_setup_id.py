from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from api.network.captive_portal import http_app, pin_storage
from api.network.captive_portal.http_app import http_captive_app

_CHROME_ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.6613.127 Mobile Safari/537.36"
)
_WEBVIEW_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240905.003; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
    "Chrome/128.0.6613.127 Mobile Safari/537.36"
)
_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>", re.IGNORECASE)


@pytest.fixture(scope="module")
def client():
    with TestClient(http_captive_app) as c:
        yield c


@pytest.mark.parametrize(
    "value",
    ["../../etc/gadnet/x", "a/b/c/d/e/f/g/h/i/j", "..", "short", "", None, 123],
)
def test_malformed_setup_ids_are_refused(value):
    assert pin_storage.is_valid_setup_id(value) is False


def test_minted_setup_id_is_accepted():
    assert pin_storage.is_valid_setup_id(secrets.token_urlsafe(16)) is True


def test_setup_id_must_equal_the_active_one(monkeypatch):
    active = secrets.token_urlsafe(16)
    monkeypatch.setattr(pin_storage, "_active_setup_id", lambda: active)
    assert pin_storage.setup_id_is_acceptable(active) is True
    assert pin_storage.setup_id_is_acceptable(secrets.token_urlsafe(16)) is False


async def test_traversal_setup_id_writes_nothing(tmp_path, monkeypatch):
    secret = "unit-test-secret"
    monkeypatch.setenv("ZT_PIN_HMAC_SECRET", secret)
    pin = "123456"
    pin_hash = hmac.new(secret.encode(), pin.encode(), hashlib.sha256).hexdigest()
    expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    pin_file = tmp_path / "setup-pin.txt"
    pin_file.write_text(f"123 456\n{pin_hash}\n90\n{expires}\n")
    sess_dir = tmp_path / "pin-sessions" / "inner"
    grant = AsyncMock(return_value=True)

    from api.network.captive_portal import setup_https_grant

    with (
        patch.object(pin_storage, "PIN_FILE_PATH", pin_file),
        patch.object(pin_storage, "PIN_ATTEMPTS_DIR", tmp_path / "attempts"),
        patch.object(pin_storage, "PIN_VALIDATION_SESSION_DIR", sess_dir),
        patch.object(pin_storage, "VALIDATED_IPS_DIR", tmp_path / "ips"),
        patch.object(pin_storage, "_active_setup_id", lambda: None),
        patch.object(setup_https_grant, "grant_setup_https", grant),
    ):
        ok, _msg, _retry, token = await pin_storage._validate_pin_from_file(
            pin, "../../escaped", "192.168.1.50"
        )

    assert ok is False
    assert token == ""
    assert not (tmp_path / "escaped.txt").exists()
    assert not list(tmp_path.rglob("*.txt.tmp"))
    grant.assert_not_awaited()


def test_result_page_escapes_the_redirect_url():
    hostile = 'https://setup.gadnet.lan:8443/x?setup_id="><script>alert(1)</script>'
    resp = http_app._render_pin_result_page(
        "192.168.1.1",
        success=True,
        message="ok",
        setup_id="s",
        redirect_url=hostile,
        alt_redirect_url=hostile,
    )
    body = resp.body.decode()
    assert "<script>" not in body
    assert "&quot;&gt;&lt;script&gt;" in body


def test_setup_url_query_is_encoded():
    url = http_app._setup_https_url("setup.gadnet.lan", "a b&c", "t/k=n")
    assert url.endswith("?setup_id=a+b%26c&token=t%2Fk%3Dn")


def test_registration_fallback_link_uses_session_values(client):
    stored = {"session_token": "tok", "setup_id": "realSetupId_0123456789"}
    with patch.object(http_app, "_get_validated_ip_session", return_value=stored):
        resp = client.get(
            "/registration/certificate/setup",
            params={"setup_id": 'x"><script>alert(1)</script>', "token": "tok"},
            headers={"Host": "192.168.1.1"},
        )
    assert resp.status_code == 200
    assert "<script>alert(1)" not in resp.text
    assert "setup_id=realSetupId_0123456789&amp;token=tok" in resp.text


def _nonce_from(resp) -> str:
    csp = resp.headers.get("content-security-policy", "")
    match = re.search(r"'nonce-([A-Za-z0-9_-]+)'", csp)
    assert match, f"no nonce in CSP: {csp!r}"
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "base-uri 'none'" in csp
    style_src = re.search(r"style-src ([^;]*)", csp).group(1)
    assert "nonce-" not in style_src
    return match.group(1)


def _assert_executable_scripts_carry(html: str, nonce: str) -> int:
    checked = 0
    for attrs in _SCRIPT_TAG_RE.findall(html):
        if "application/json" in attrs:
            continue
        assert f'nonce="{nonce}"' in attrs, f"<script{attrs}> lacks the page nonce"
        checked += 1
    return checked


def test_portal_page_sends_csp_matching_its_scripts(client):
    resp = client.get(
        "/captive-portal/portal",
        headers={"User-Agent": _CHROME_ANDROID_UA, "Host": "192.168.1.1"},
    )
    assert resp.status_code == 200
    nonce = _nonce_from(resp)
    assert _assert_executable_scripts_carry(resp.text, nonce) > 0


def test_sandbox_card_inline_script_carries_the_nonce(client):
    resp = client.get(
        "/captive-portal/portal",
        headers={
            "User-Agent": _WEBVIEW_UA,
            "Host": "connectivitycheck.gstatic.com",
        },
    )
    assert resp.status_code == 200
    nonce = _nonce_from(resp)
    assert _assert_executable_scripts_carry(resp.text, nonce) > 0


def test_nonce_differs_per_request(client):
    headers = {"User-Agent": _CHROME_ANDROID_UA, "Host": "192.168.1.1"}
    first = _nonce_from(client.get("/captive-portal/portal", headers=headers))
    second = _nonce_from(client.get("/captive-portal/portal", headers=headers))
    assert first != second


@pytest.mark.parametrize(
    "path",
    [
        "/hotspot-detect.html",
        "/library/test/success.html",
        "/generate_204",
        "/gen_204",
        "/connecttest.txt",
        "/ncsi.txt",
        "/health",
    ],
)
def test_probes_get_no_csp(client, path):
    resp = client.get(path, follow_redirects=False)
    assert "content-security-policy" not in resp.headers


def test_non_html_responses_get_no_csp(client):
    resp = client.get("/static/css/setup-portal.css")
    assert resp.status_code == 200
    assert "content-security-policy" not in resp.headers
