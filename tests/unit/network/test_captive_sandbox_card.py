from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from api.network.captive_portal import http_app as http_app_module
from api.network.captive_portal.http_app import http_captive_app

_ANDROID_SHEET = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240905.003; wv) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
        "Chrome/128.0.6613.127 Mobile Safari/537.36"
    ),
    "Host": "connectivitycheck.gstatic.com",
}
_APPLE_SHEET = {
    "User-Agent": "CaptiveNetworkSupport-390.100.1 wispr",
    "Host": "captive.apple.com",
}
_WINDOWS_SHEET = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 Edg/128.0.0.0"
    ),
    "Referer": "http://www.msftconnecttest.com/connecttest.txt",
    "Host": "www.msftconnecttest.com",
}

_LIVE_SSID = "GadNet-Setup-A1B2C3"
_AP_PASSPHRASE = "XK7QPMRZ4TVBN29HJCDW"


@pytest.fixture(scope="module")
def client():
    with TestClient(http_captive_app) as c:
        yield c


@pytest.fixture
def ap_running(monkeypatch):
    import api.network.wireless.setup_ap_identity as identity

    monkeypatch.setattr(identity, "get_live_setup_ssid", lambda: _LIVE_SSID)


@pytest.fixture
def ap_down(monkeypatch):
    import api.network.wireless.setup_ap_identity as identity

    monkeypatch.setattr(identity, "get_live_setup_ssid", lambda: None)


def _card(client, headers=None) -> str:
    resp = client.get("/captive-portal/portal", headers=headers or _ANDROID_SHEET)
    assert resp.status_code == 200
    assert 'id="sandbox-card"' in resp.text
    return resp.text


def test_both_templates_include_the_one_partial():
    from pathlib import Path

    templates = Path(http_app_module.TEMPLATES_DIR)
    for name in ("http_captive_portal.html", "captive_portal.html"):
        src = (templates / name).read_text(encoding="utf-8")
        assert "partials/sandbox_card.html" in src, name
        assert "user-select: all" not in src, f"{name} grew a second inline card"


def test_sandbox_drops_the_wizard_and_its_scripts(client):
    page = _card(client)
    assert 'id="main-content"' not in page
    assert "validate-pin-form" not in page
    assert 'id="setup-id-field"' not in page
    assert 'src="/static/js/http-captive-portal.js' not in page
    assert page.count("<script") == 1


def test_sandbox_does_not_hide_the_wizard_with_css(client):
    body = _card(client).split("</style>")[-1]
    assert "display: none !important" not in body


def test_the_card_names_the_live_ssid(client, ap_running):
    page = _card(client)
    assert _LIVE_SSID in page
    assert "GadNet-Setup-*" not in page


def test_no_network_name_when_the_ap_is_down(client, ap_down):
    page = _card(client)
    assert "GadNet-Setup" not in page
    assert "broadcasting a setup network" not in page


def test_the_passphrase_never_reaches_the_card(client, monkeypatch):
    import api.network.wireless.setup_ap_identity as identity

    monkeypatch.setattr(identity, "get_live_setup_ssid", lambda: _LIVE_SSID)
    page = _card(client)
    assert _LIVE_SSID in page, "fixture did not take effect"
    assert _AP_PASSPHRASE not in page
    assert "password" not in page.lower()


def test_the_copy_button_carries_the_shared_contract(client):
    page = _card(client)
    assert 'data-copy-target="sandbox-url"' in page
    assert 'id="sandbox-url"' in page
    assert "data-copy-default-label=" in page
    assert 'class="portal-copy-btn-label"' in page


def test_the_copy_helper_is_inlined_and_keeps_the_http_path(client):
    page = _card(client)
    assert "execCommand('copy')" in page
    assert "isSecureContext" in page
    assert "portal-copy.js" not in page, "the helper must be inlined, not linked"


def test_the_address_stays_selectable_without_js(client):
    page = _card(client)
    assert 'class="portal-reentry-code"' in page
    assert "user-select: all" in page


@pytest.mark.parametrize(
    ("headers", "flavour", "expected", "forbidden"),
    [
        (
            _ANDROID_SHEET,
            "android",
            "Use this network as is",
            "Use Without Internet",
        ),
        (
            _APPLE_SHEET,
            "apple",
            "Use Without Internet",
            "Use this network as is",
        ),
        (
            _WINDOWS_SHEET,
            "windows",
            "Close this sign-in window",
            "Use this network as is",
        ),
    ],
    ids=["android", "apple", "windows"],
)
def test_the_escape_instruction_matches_the_platform(
    client, headers, flavour, expected, forbidden
):
    page = _card(client, headers)
    assert f'data-sandbox-card="{flavour}"' in page
    assert expected in page
    assert forbidden not in page


def test_no_open_in_browser_link(client):
    page = _card(client)
    assert "intent://" not in page
    assert 'target="_blank"' not in page


def test_port_80_prints_the_resolved_gateway(client):
    page = _card(client)
    assert re.search(
        r'id="sandbox-url"[^>]*>http://[^<:]+/captive-portal/portal<', page
    )


def test_the_8443_card_carries_the_port(monkeypatch):
    import asyncio

    from api.core.config import get_config
    from api.network.captive_portal.portal import captive_portal_manager

    monkeypatch.setattr(
        "api.network.captive_portal.portal.is_first_boot", lambda: False
    )

    class _Req:
        headers = {
            "user-agent": _APPLE_SHEET["User-Agent"],
            "host": "192.168.1.1:8443",
        }

        class state:  # noqa: N801
            csp_nonce = None

    html = asyncio.run(captive_portal_manager.serve_portal_page(request=_Req()))
    port = get_config().network.GADNET_PORT
    assert 'id="sandbox-card"' in html
    assert f"https://192.168.1.1:{port}/captive-portal" in html
    assert "GadNet-Setup" not in html


def test_the_card_carries_no_hex_and_no_inline_style(client):
    page = _card(client)
    body = page.split("</style>")[-1]
    assert 'style="' not in body
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", body)


@pytest.mark.parametrize(
    "host",
    ["captive.apple.com", "192.168.1.1"],
    ids=["probe_host", "direct_router_ip"],
)
def test_ios_captive_webview_without_safari_token_gets_apple_sandbox_card(client, host):
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
        ),
        "Host": host,
    }
    page = _card(client, headers)
    assert 'data-sandbox-card="apple"' in page
    assert "Use Without Internet" in page


@pytest.mark.parametrize(
    "user_agent",
    [
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1"
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2.1 Mobile/15E148 Safari/604.1 Brave"
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.6723.90 Mobile/15E148 Safari/604.1"
        ),
    ],
    ids=["safari", "brave", "chrome_ios"],
)
def test_real_ios_browsers_receive_wizard_not_sandbox_card(client, user_agent):
    resp = client.get(
        "/captive-portal/portal",
        headers={"User-Agent": user_agent, "Host": "192.168.1.1"},
    )
    assert resp.status_code == 200
    assert 'id="sandbox-card"' not in resp.text
    assert 'id="main-content"' in resp.text


def test_apple_stage1_card_renders_release_form_without_extra_scripts(
    client, tmp_path, monkeypatch
):
    from api.network.captive_portal import pin_storage

    monkeypatch.setattr(
        pin_storage, "CAPTIVE_RELEASED_IPS_DIR", tmp_path / "captive-released"
    )
    monkeypatch.setattr(pin_storage, "VALIDATED_IPS_DIR", tmp_path / "validated")
    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: False)

    page = _card(client, _APPLE_SHEET)
    assert 'action="/captive-portal/release-for-browser"' in page
    assert 'id="sandbox-release-btn"' in page
    assert page.count("<script") == 1
    body = page.split("</style>")[-1]
    assert 'style="' not in body
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", body)


def test_release_for_browser_unlocks_ios_probes_while_keeping_pin_required(
    client, tmp_path, monkeypatch
):
    from unittest.mock import AsyncMock

    from api.network.captive_portal import pin_storage, setup_https_grant

    monkeypatch.setattr(
        pin_storage, "CAPTIVE_RELEASED_IPS_DIR", tmp_path / "captive-released"
    )
    monkeypatch.setattr(pin_storage, "VALIDATED_IPS_DIR", tmp_path / "validated")
    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: False)
    monkeypatch.setattr(
        "api.network.captive_portal.portal._is_setup_mode", lambda: True
    )
    grant = AsyncMock(return_value=True)
    monkeypatch.setattr(setup_https_grant, "grant_setup_https", grant)

    before = client.get(
        "/hotspot-detect.html",
        headers=_APPLE_SHEET,
        follow_redirects=False,
    )
    assert before.status_code == 302

    resp = client.post(
        "/captive-portal/release-for-browser",
        headers=_APPLE_SHEET,
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/captive-portal/portal?wifi_ready=1"
    assert grant.await_count == 1

    after = client.get(
        "/hotspot-detect.html",
        headers=_APPLE_SHEET,
        follow_redirects=False,
    )
    assert after.status_code == 200
    assert after.headers["content-type"] == "text/html"
    assert after.content == b"<HTML><BODY>Success</BODY></HTML>"

    token_resp = client.get("/get-session-token")
    assert token_resp.status_code == 200
    assert token_resp.json()["success"] is False

    card = _card(client, _APPLE_SHEET)
    assert 'id="sandbox-wifi-released"' in card
    assert 'id="sandbox-release-btn"' not in card


def test_mobileconfig_download_releases_captive_and_marks_ca_downloaded(
    client, tmp_path, monkeypatch
):
    from datetime import UTC, datetime, timedelta
    from unittest.mock import AsyncMock

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from fastapi import FastAPI

    from api.network.captive_portal import ca_downloads, pin_storage, setup_https_grant
    from api.network.captive_portal.http_app import http_captive_app

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Test GADNET Root CA")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_path / "root_ca.crt"
    ca_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    monkeypatch.setattr(
        pin_storage, "CAPTIVE_RELEASED_IPS_DIR", tmp_path / "captive-released"
    )
    monkeypatch.setattr(pin_storage, "VALIDATED_IPS_DIR", tmp_path / "validated")
    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: False)
    monkeypatch.setattr(
        "api.network.captive_portal.portal._is_setup_mode", lambda: True
    )
    grant = AsyncMock(return_value=True)
    monkeypatch.setattr(setup_https_grant, "grant_setup_https", grant)

    app = FastAPI()
    ca_downloads.register_ca_download_routes(app, ca_path, release_stage1_captive=True)
    with TestClient(app) as ca_test_client:
        dl = ca_test_client.get("/ca.mobileconfig")
    assert dl.status_code == 200
    assert grant.await_count == 1

    with TestClient(http_captive_app) as c:
        probe = c.get(
            "/hotspot-detect.html", headers=_APPLE_SHEET, follow_redirects=False
        )
        assert probe.status_code == 200
        assert probe.content == b"<HTML><BODY>Success</BODY></HTML>"

        safari_ua = (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 "
            "Mobile/15E148 Safari/604.1"
        )
        portal = c.get(
            "/captive-portal/portal",
            headers={"User-Agent": safari_ua, "Host": "192.168.1.1"},
        )
        assert portal.status_code == 200
        assert 'id="ca-already-downloaded" value="true"' in portal.text
        assert 'id="ip-already-validated" value="false"' in portal.text


def test_release_for_browser_returns_410_in_stage2_and_8443_signin_omits_button(
    client, monkeypatch
):
    import asyncio

    from api.network.captive_portal.portal import captive_portal_manager

    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: True)
    resp = client.post("/captive-portal/release-for-browser", headers=_APPLE_SHEET)
    assert resp.status_code == 410

    monkeypatch.setattr(
        "api.network.captive_portal.portal.is_first_boot", lambda: False
    )

    class _Req:
        headers = {
            "user-agent": _APPLE_SHEET["User-Agent"],
            "host": "192.168.1.1:8443",
        }

        class state:  # noqa: N801
            csp_nonce = None

    html = asyncio.run(captive_portal_manager.serve_portal_page(request=_Req()))
    assert 'id="sandbox-release-btn"' not in html
