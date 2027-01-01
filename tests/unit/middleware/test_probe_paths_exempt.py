from __future__ import annotations

import pytest


@pytest.mark.parametrize("path", ["/readyz", "/livez", "/health"])
def test_probe_paths_are_exempt(path: str) -> None:
    from api.auth.middleware import AuthenticationMiddleware

    mw = AuthenticationMiddleware()
    assert mw._is_exempt_path(path) is True


@pytest.mark.parametrize(
    "path", ["/readyzz", "/readyz-admin", "/livezz", "/admin/readyz"]
)
def test_probe_exemption_does_not_leak_to_siblings(path: str) -> None:
    from api.auth.middleware import AuthenticationMiddleware

    mw = AuthenticationMiddleware()
    assert mw._is_exempt_path(path) is False
