#!/usr/bin/env python3

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytestmark = pytest.mark.asyncio

_SETUP_ID = "a" * 24
_TOKEN = "b" * 40


def _domain_request():
    req = MagicMock()
    req.headers.get = MagicMock(return_value="setup.gadnet:8443")
    return req


async def test_redirects_to_login_when_admin_already_configured():
    from api.registration.certificate import core_routes

    with patch(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    ):
        resp = await core_routes.serve_certificate_setup_page(
            _domain_request(), setup_id=_SETUP_ID, token=_TOKEN
        )

    from api.core.config import router_hostname

    assert resp.status_code == 303
    location = resp.headers["location"]
    assert location.startswith(f"https://admin.{router_hostname()}")
    assert location.rstrip("/").endswith("/admin")


async def test_shows_restart_page_when_no_admin_and_session_invalid():
    from api.registration.certificate import core_routes

    invalid = MagicMock(is_valid=False, error_message="Session expired or invalid")
    with (
        patch(
            "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
        ),
        patch(
            "api.registration.certificate.core_routes.get_client_ip",
            return_value="1.2.3.4",
        ),
        patch(
            "api.registration.certificate.core_routes.session_validator."
            "validate_for_certificate",
            AsyncMock(return_value=invalid),
        ),
    ):
        resp = await core_routes.serve_certificate_setup_page(
            _domain_request(), setup_id=_SETUP_ID, token=_TOKEN
        )

    assert resp.status_code == 403
    assert b"Setup Session Expired" in resp.body
