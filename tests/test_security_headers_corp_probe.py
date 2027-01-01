from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


@pytest.fixture
def middleware():
    from api.infrastructure.middleware.security_headers import SecurityHeadersMiddleware

    return SecurityHeadersMiddleware()


def _request(path: str, *, is_captive_portal: bool = False, connect_extra=None):
    req = MagicMock()
    req.url.path = path
    req.url.scheme = "https"
    req.headers = {}
    state = SimpleNamespace(is_captive_portal=is_captive_portal)
    if connect_extra is not None:
        state.csp_connect_extra = connect_extra
    req.state = state
    return req


def _headers(middleware, request):
    response = MagicMock()
    response.headers = {}
    middleware._add_security_headers(response, nonce="n", request=request)
    return response.headers


def test_manifest_probe_target_is_cross_origin_readable(middleware):
    headers = _headers(middleware, _request("/admin/manifest.json"))
    assert headers["Cross-Origin-Resource-Policy"] == "cross-origin"


def test_other_admin_paths_stay_same_origin(middleware):
    headers = _headers(middleware, _request("/admin/dashboard"))
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"


def test_connect_extra_appended_to_connect_src(middleware):
    admin_origin = "https://admin.gadnet:8443"
    headers = _headers(
        middleware,
        _request(
            "/registration/certificate/service-restarting",
            connect_extra=admin_origin,
        ),
    )
    csp = headers["Content-Security-Policy"]
    connect_directive = next(
        part.strip()
        for part in csp.split(";")
        if part.strip().startswith("connect-src")
    )
    assert admin_origin in connect_directive
    assert "'self'" in connect_directive


def test_connect_src_unchanged_without_opt_in(middleware):
    headers = _headers(middleware, _request("/admin/dashboard"))
    csp = headers["Content-Security-Policy"]
    connect_directive = next(
        part.strip()
        for part in csp.split(";")
        if part.strip().startswith("connect-src")
    )
    assert connect_directive == "connect-src 'self'"
