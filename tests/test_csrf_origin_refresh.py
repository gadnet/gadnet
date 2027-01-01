from __future__ import annotations

from unittest.mock import MagicMock

import pytest


@pytest.fixture
def middleware():
    from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

    mw = CSRFProtectionMiddleware(app=MagicMock())
    mw._allowed_origins = {"https://admin.gadnet.local:8443"}
    return mw


def _request(headers):
    req = MagicMock()
    req.headers = headers
    return req


def test_refresh_not_in_blanket_exempt(middleware):
    assert "/auth/refresh" not in middleware.excluded_exact_paths
    assert "/auth/refresh" in middleware.origin_only_paths


def test_origin_same_site_accepted(middleware):
    assert middleware._validate_origin_only(
        _request(
            {
                "sec-fetch-site": "same-origin",
                "origin": "https://admin.gadnet.local:8443",
            }
        )
    )


def test_cross_site_origin_rejected(middleware):
    assert not middleware._validate_origin_only(
        _request(
            {
                "sec-fetch-site": "cross-site",
                "origin": "https://evil.example.com",
            }
        )
    )


def test_missing_both_headers_rejected(middleware):
    assert not middleware._validate_origin_only(_request({}))


def test_origin_not_in_allowlist_rejected(middleware):
    assert not middleware._validate_origin_only(
        _request(
            {
                "sec-fetch-site": "same-origin",
                "origin": "https://attacker.example.com",
            }
        )
    )


def test_sec_fetch_site_without_origin_rejected(middleware):
    assert not middleware._validate_origin_only(
        _request({"sec-fetch-site": "same-origin"})
    )
    assert not middleware._validate_origin_only(
        _request({"sec-fetch-site": "cross-site"})
    )


def test_origin_without_sec_fetch_site_rejected(middleware):
    assert not middleware._validate_origin_only(
        _request({"origin": "https://admin.gadnet.local:8443"})
    )


def test_setup_paths_use_origin_only(middleware):
    assert "/admin/api/validate-setup-pin" in middleware.origin_only_paths
    assert "/registration/admin/validate-pin" in middleware.origin_only_paths
    assert "/registration/admin/webauthn/begin" in middleware.origin_only_paths
    assert "/admin/api/validate-setup-pin" not in middleware.excluded_exact_paths
    assert not any(
        p.startswith("/registration/admin/") for p in middleware.excluded_prefixes
    )


def test_certificate_setup_prefix_uses_origin_only(middleware):
    assert "/registration/certificate/" in middleware.origin_only_prefixes
    for path in (
        "/registration/certificate/generate",
        "/registration/certificate/direct-passkey/register-options",
        "/registration/certificate/direct-passkey/verify",
        "/registration/certificate/finalize-setup",
        "/registration/certificate/mobile/abc/complete",
    ):
        assert path.startswith(middleware.origin_only_prefixes), path
        assert path not in middleware.excluded_exact_paths


def test_removed_printing_intake_has_no_csrf_exemption(middleware):
    from api.infrastructure.middleware.csrf.exempt import (
        EXCLUDED_EXACT_PATHS,
        is_csrf_exempt,
    )

    path = "/admin/internal/printing/incoming-job"
    assert path not in middleware.excluded_exact_paths
    assert path not in EXCLUDED_EXACT_PATHS
    assert not is_csrf_exempt(path, "POST")


def _fresh_middleware():
    from api.infrastructure.middleware.csrf.middleware import CSRFProtectionMiddleware

    mw = CSRFProtectionMiddleware(app=MagicMock())
    mw._allowed_origins = None
    return mw


def _dev_port() -> str:
    from api.core.config import _get_system_value

    return str(_get_system_value("DEV_HTTP_PORT", "8080"))


def test_origin_gate_accepts_dev_loopback_in_development(monkeypatch):
    port = _dev_port()
    monkeypatch.setattr("api.core.config.ENVIRONMENT", "development")
    mw = _fresh_middleware()
    origins = mw._load_allowed_origins()
    assert f"http://127.0.0.1:{port}" in origins
    assert f"http://localhost:{port}" in origins
    assert any(o.startswith("https://admin.") for o in origins)
    assert mw._validate_origin_only(
        _request(
            {
                "sec-fetch-site": "same-origin",
                "origin": f"http://127.0.0.1:{port}",
            }
        )
    )


def test_origin_gate_rejects_dev_loopback_in_production(monkeypatch):
    port = _dev_port()
    monkeypatch.setattr("api.core.config.ENVIRONMENT", "production")
    mw = _fresh_middleware()
    origins = mw._load_allowed_origins()
    assert f"http://127.0.0.1:{port}" not in origins
    assert f"http://localhost:{port}" not in origins
    assert not mw._validate_origin_only(
        _request(
            {
                "sec-fetch-site": "same-origin",
                "origin": f"http://127.0.0.1:{port}",
            }
        )
    )
