from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from api.network.captive_portal.http_app import http_captive_app

_PAC_PATHS = ["/wpad.dat", "/wpad.da", "/proxy.pac"]


@pytest.fixture(scope="module")
def client():
    with TestClient(http_captive_app) as c:
        yield c


@pytest.mark.parametrize("path", _PAC_PATHS)
def test_pac_paths_answer_200_not_404(client, path):
    resp = client.get(path)
    assert (
        resp.status_code == 200
    ), f"{path} returned {resp.status_code}; a 404 makes WinHTTP retry forever"


@pytest.mark.parametrize("path", _PAC_PATHS)
def test_pac_paths_are_not_redirected(client, path):
    resp = client.get(path, follow_redirects=False)
    assert (
        resp.status_code == 200
    ), f"{path} returned {resp.status_code} - the catch-all must not claim it"


@pytest.mark.parametrize("path", _PAC_PATHS)
def test_pac_content_type(client, path):
    resp = client.get(path)
    assert resp.headers["content-type"].startswith(
        "application/x-ns-proxy-autoconfig"
    ), f"{path} content-type is {resp.headers['content-type']!r}"


@pytest.mark.parametrize("path", _PAC_PATHS)
def test_pac_declares_direct_and_nothing_else(client, path):
    body = resp_text = client.get(path).text
    assert "FindProxyForURL" in body, f"{path} is not a PAC file: {resp_text!r}"
    assert '"DIRECT"' in body, f"{path} does not return DIRECT: {resp_text!r}"
    assert (
        "PROXY" not in body
    ), f"{path} advertises a proxy; this router has none: {resp_text!r}"


@pytest.mark.parametrize("path", _PAC_PATHS)
def test_pac_is_cacheable(client, path):
    cache_control = client.get(path).headers.get("cache-control", "")
    assert (
        "max-age" in cache_control
    ), f"{path} has no max-age ({cache_control!r}); the retry storm returns"


def test_pac_body_is_syntactically_a_single_function(client):
    body = client.get("/wpad.dat").text.strip()
    assert body.startswith("function FindProxyForURL(url, host)")
    assert body.endswith("}")
    assert body.count("function") == 1
