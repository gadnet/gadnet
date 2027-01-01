from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.network.captive_portal._vendor_probes import register_vendor_probes

_TEXT_PROBES = {
    "/hotspot-detect.html": "text/html",
    "/library/test/success.html": "text/html",
    "/connecttest.txt": "text/plain",
    "/ncsi.txt": "text/plain",
    "/canonical.html": "text/plain",
}


def _client(
    setup_active: bool = False,
    client_captive: bool = False,
    setup_released: bool = False,
) -> TestClient:
    async def _captive(_request) -> bool:
        return client_captive

    async def _released(_request) -> bool:
        return setup_released

    app = FastAPI()
    register_vendor_probes(
        app,
        mode="https",
        setup_active_callable=lambda: setup_active,
        client_captive_callable=_captive,
        client_setup_released_callable=_released,
        rfc8908_user_portal_url="https://setup.example:8443/captive-portal/portal",
        rfc8908_waiting_portal_url="https://example:8443/captive-portal/portal",
        can_extend_session=False,
    )
    return TestClient(app, follow_redirects=False)


@pytest.mark.parametrize("url,expected_ct", _TEXT_PROBES.items())
def test_probe_content_type_has_no_charset_suffix(url, expected_ct):
    resp = _client().get(url)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == expected_ct, (
        f"{url} returned '{resp.headers['content-type']}', expected exactly "
        f"'{expected_ct}' (no '; charset=...' — rule 40 / Apple CNA contract)."
    )
    assert "charset" not in resp.headers["content-type"].lower()


def test_generate_204_is_empty_no_charset():
    for url in ("/generate_204", "/gen_204"):
        resp = _client().get(url)
        assert resp.status_code == 204
        assert resp.content == b""


def test_rfc8908_not_captive_omits_portal_urls():
    resp = _client(setup_active=False).get("/.well-known/captive-portal")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/captive+json")
    body = resp.json()
    assert body["captive"] is False
    assert "user-portal-url" not in body
    assert "venue-info-url" not in body
    assert "seconds-remaining" not in body
    assert "can-extend-session" in body


def test_rfc8908_captive_includes_portal_urls():
    resp = _client(setup_active=True).get("/.well-known/captive-portal")
    assert resp.status_code == 200
    body = resp.json()
    assert body["captive"] is True
    assert body["user-portal-url"] == (
        "https://setup.example:8443/captive-portal/portal"
    )
    assert "venue-info-url" not in body
    assert "seconds-remaining" not in body


def test_rfc8908_isolated_client_is_captive_with_waiting_page():
    resp = _client(client_captive=True).get("/.well-known/captive-portal")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/captive+json")
    body = resp.json()
    assert body["captive"] is True
    assert body["user-portal-url"] == "https://example:8443/captive-portal/portal"


_ALL_PROBES = (*_TEXT_PROBES, "/generate_204", "/gen_204")


@pytest.mark.parametrize("url", _ALL_PROBES)
def test_isolated_client_probe_is_sent_to_the_portal(url):
    resp = _client(client_captive=True).get(url)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/captive-portal/portal"


@pytest.mark.parametrize("url", _ALL_PROBES)
def test_admitted_client_probe_keeps_the_canonical_body(url):
    resp = _client(client_captive=False).get(url)
    assert resp.status_code in (200, 204)


@pytest.mark.parametrize("url", _ALL_PROBES)
def test_stage1_unvalidated_client_gets_302(url):
    resp = _client(setup_active=True, setup_released=False).get(url)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/captive-portal/portal"


@pytest.mark.parametrize("url,expected_ct", _TEXT_PROBES.items())
def test_stage1_pin_validated_client_gets_canonical_non_captive_probe(url, expected_ct):
    resp = _client(setup_active=True, setup_released=True).get(url)
    assert resp.status_code == 200
    assert resp.headers["content-type"] == expected_ct
    if url == "/hotspot-detect.html":
        assert resp.content == b"<HTML><BODY>Success</BODY></HTML>"


def test_stage1_pin_validated_client_gets_generate_204_and_rfc8908_released():
    released = _client(setup_active=True, setup_released=True)
    for url in ("/generate_204", "/gen_204"):
        resp = released.get(url)
        assert resp.status_code == 204
        assert resp.content == b""

    api_resp = released.get("/.well-known/captive-portal")
    assert api_resp.status_code == 200
    body = api_resp.json()
    assert body["captive"] is False
    assert "user-portal-url" not in body


def test_stage2_isolated_client_ignores_setup_released_flag():
    client = _client(setup_active=False, client_captive=True, setup_released=True)
    for url in _ALL_PROBES:
        resp = client.get(url)
        assert resp.status_code == 302
    api_resp = client.get("/.well-known/captive-portal")
    assert api_resp.status_code == 200
    assert api_resp.json()["captive"] is True
