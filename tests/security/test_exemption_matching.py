from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(scope="module")
def admin_cert():
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    return AdminCertificateMiddleware(app=MagicMock())


@pytest.mark.parametrize(
    ("path", "bypassed"),
    [
        ("/admin/emergency-recovery", True),
        ("/admin/emergency-recovery-x", False),
        ("/health", True),
        ("/health/live", True),
        ("/healthcheck", False),
        ("/sw.js", True),
        ("/sw.jsx", False),
        ("/auth/login", True),
        ("/member/api/sessions", True),
        ("/ca.pem", True),
        ("/admin/api/devices", False),
        ("/api/v1/auth/anything", False),
    ],
)
def test_admin_certificate_bypass_matches_segments(admin_cert, path, bypassed):
    assert admin_cert._is_bypass_path(path) is bypassed


@pytest.mark.parametrize(
    ("path", "open_"),
    [
        ("/browser/pair", True),
        ("/browser/pair/challenge", True),
        ("/browser/pairing-admin", False),
        ("/browser/cert", True),
        ("/browser/certificates", False),
        ("/browser/token", True),
        ("/browser/tokens", False),
        ("/ca.pem", True),
        ("/ca-pq.pem", False),
        ("/auth/member-login", True),
        ("/auth/member-login/options", True),
        ("/browser/policy", False),
    ],
)
def test_household_listener_open_list_matches_segments(path, open_):
    from api.browser.listener import OPEN_PREFIXES, _matches

    assert _matches(path, OPEN_PREFIXES) is open_


def test_household_listener_session_list_matches_segments():
    from api.browser.listener import SESSION_PREFIXES, _matches

    assert _matches("/auth/logout", SESSION_PREFIXES)
    assert not _matches("/auth/logout-everyone", SESSION_PREFIXES)
    assert _matches("/sw.js", SESSION_PREFIXES)
    assert not _matches("/sw.json", SESSION_PREFIXES)


def _conf(faq_path: str):
    def lookup(key, default=None):
        return faq_path if key == "FAQ_PAGE_PATH" else default

    return lookup


@pytest.mark.parametrize(
    "value",
    ["/member", "/auth/help", "/registration", "/internal/faq", "/pki/faq", "/scep"],
)
def test_faq_path_cannot_claim_a_protected_tree(value):
    from api.core import config

    with patch.object(config, "_get_system_value", side_effect=_conf(value)):
        assert config.get_faq_page_path() == "/faq"


def test_faq_path_keeps_a_free_name():
    from api.core import config

    with patch.object(config, "_get_system_value", side_effect=_conf("/help")):
        assert config.get_faq_page_path() == "/help"
