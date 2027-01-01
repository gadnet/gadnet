from __future__ import annotations

import re
from pathlib import Path

import pytest

from api.network.captive_portal.ca_downloads import ROOT_CA_ALIAS_PATHS

_ROOT = Path(__file__).resolve().parents[2]
_CA_DOWNLOADS = _ROOT / "router/api" / "network" / "captive_portal" / "ca_downloads.py"


def _registered_alias_paths() -> set[str]:
    text = _CA_DOWNLOADS.read_text(encoding="utf-8")
    return set(re.findall(r'@app\.get\(\s*"([^"]+)"', text))


def test_alias_constant_matches_the_routes_actually_registered():
    assert _registered_alias_paths() == set(ROOT_CA_ALIAS_PATHS)


@pytest.mark.parametrize("path", sorted(ROOT_CA_ALIAS_PATHS))
def test_every_alias_is_exempt_from_authentication(path):
    from api.auth.middleware import AuthenticationMiddleware

    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path(path), (
        f"{path} requires authentication - a device that has not installed the "
        "Root CA cannot log in to fetch it"
    )


def test_canonical_pki_route_stays_exempt_too():
    from api.auth.middleware import AuthenticationMiddleware

    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path("/pki/ca.crt")


@pytest.mark.parametrize("path", sorted(ROOT_CA_ALIAS_PATHS))
def test_every_alias_bypasses_the_admin_certificate_middleware(path):
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    middleware = AdminCertificateMiddleware(app=None)
    assert any(path.startswith(bypass) for bypass in middleware.BYPASS_PATHS)


def test_opt_in_page_links_to_paths_that_are_public():
    from api.auth.middleware import AuthenticationMiddleware

    page = (_ROOT / "router/api" / "templates" / "security_optin.html").read_text(
        encoding="utf-8"
    )
    middleware = AuthenticationMiddleware()
    for href in re.findall(r'href="(/ca[^"]*)"', page):
        assert middleware._is_exempt_path(href), f"opt-in page links to gated {href}"


def test_faq_page_offers_the_certificate_download():
    page = (_ROOT / "router/api" / "templates" / "faq.html").read_text(encoding="utf-8")
    assert 'href="/ca.crt"' in page
    assert 'href="/ca.mobileconfig"' in page
