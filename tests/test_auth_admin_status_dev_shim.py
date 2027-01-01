from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import patch

if TYPE_CHECKING:
    import pytest


def test_seed_is_enabled_returns_false_without_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("GADNET_TEST_MOCK_ADMIN", raising=False)
    with patch("api.dev.seed.IS_DEVELOPMENT", True):
        from api.dev.seed import _seed_is_enabled

        assert _seed_is_enabled() is False


def test_seed_is_enabled_returns_false_in_production_even_with_env(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", "1")
    with patch("api.dev.seed.IS_DEVELOPMENT", False):
        from api.dev.seed import _seed_is_enabled

        assert _seed_is_enabled() is False


def test_seed_is_enabled_returns_true_only_when_both_conditions_hold(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", "1")
    with patch("api.dev.seed.IS_DEVELOPMENT", True):
        from api.dev.seed import _seed_is_enabled

        assert _seed_is_enabled() is True


def test_seed_is_enabled_rejects_truthy_but_non_1_values(
    monkeypatch: pytest.MonkeyPatch,
):
    with patch("api.dev.seed.IS_DEVELOPMENT", True):
        from api.dev.seed import _seed_is_enabled

        for val in ("true", "yes", "on", "0", "TRUE", ""):
            monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", val)
            assert _seed_is_enabled() is False, f"Unexpected enable on value {val!r}"

        monkeypatch.setenv("GADNET_TEST_MOCK_ADMIN", "1")
        assert _seed_is_enabled() is True


def test_auth_admin_status_response_schema_defaults_dev_mock_false():
    from api.auth.schemas import AuthAdminStatusResponse

    r = AuthAdminStatusResponse(admin_configured=True, has_credentials=True)
    assert r.dev_mock_enabled is False


def test_auth_admin_status_response_schema_accepts_explicit_dev_mock_true():
    from api.auth.schemas import AuthAdminStatusResponse

    r = AuthAdminStatusResponse(
        admin_configured=True,
        has_credentials=False,
        dev_mock_enabled=True,
    )
    assert r.dev_mock_enabled is True
    assert r.has_credentials is False


def test_admin_status_is_exempt_from_auth_middleware():
    from api.auth.middleware import AuthenticationMiddleware

    mw = AuthenticationMiddleware()
    assert mw._is_exempt_path("/auth/admin-status") is True


def test_admin_status_exempt_does_not_loosely_match_siblings():
    from api.auth.middleware import AuthenticationMiddleware

    mw = AuthenticationMiddleware()
    assert mw._is_exempt_path("/auth/admin-status-secret") is False
    assert mw._is_exempt_path("/auth/admin-statushack") is False


def test_public_pwa_assets_are_exempt_from_auth_middleware():
    from api.auth.middleware import AuthenticationMiddleware

    mw = AuthenticationMiddleware()
    for path in ("/sw.js", "/favicon.ico", "/admin/manifest.json", "/admin/sw.js"):
        assert mw._is_exempt_path(path) is True, path
