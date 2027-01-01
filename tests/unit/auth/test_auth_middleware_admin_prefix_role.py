from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from starlette.requests import Request

from api.auth.middleware import AuthenticationMiddleware
from api.auth.services.admin_authenticator import admin_authenticator_kind


def _request(path: str, accept: str = "application/json", host: str = "10.0.0.1"):
    scope = {
        "type": "http",
        "method": "GET",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(b"accept", accept.encode()), (b"host", host.encode())],
        "client": ("192.168.1.50", 40000),
        "server": ("10.0.0.1", 8443),
        "scheme": "https",
    }
    return Request(scope)


MEMBER = {"sub": "kid", "roles": ["user"], "auth_method": "webauthn"}
ADMIN = {"sub": "parent", "roles": ["user", "admin"], "auth_method": "webauthn"}


@pytest.mark.parametrize("path", ["/admin/", "/admin/devices", "/admin/api/users"])
def test_member_jwt_is_refused_on_admin_prefix(path: str):
    mw = AuthenticationMiddleware()
    resp = mw._admin_prefix_role_gate(_request(path), MEMBER)
    assert resp is not None
    assert resp.status_code == 403
    assert b"admin_role_required" in resp.body


def test_member_browser_is_sent_to_their_own_page():
    mw = AuthenticationMiddleware()
    resp = mw._admin_prefix_role_gate(
        _request("/admin/devices", accept="text/html"), MEMBER
    )
    assert resp is not None
    assert resp.status_code == 303
    assert resp.headers["location"] == "/member/"


def test_admin_api_answers_json_even_to_a_browser():
    mw = AuthenticationMiddleware()
    resp = mw._admin_prefix_role_gate(
        _request("/admin/api/users", accept="text/html"), MEMBER
    )
    assert resp is not None
    assert resp.status_code == 403


@pytest.mark.parametrize("path", ["/admin/", "/admin/api/users", "/admin/roles"])
def test_admin_jwt_passes(path: str):
    mw = AuthenticationMiddleware()
    assert mw._admin_prefix_role_gate(_request(path), ADMIN) is None


@pytest.mark.parametrize(
    "path",
    ["/member/", "/member/api/me", "/browser/policy", "/api/me", "/administrator"],
)
def test_gate_is_scoped_to_the_admin_prefix(path: str):
    mw = AuthenticationMiddleware()
    assert mw._admin_prefix_role_gate(_request(path), MEMBER) is None


def test_gate_treats_a_malformed_claim_as_non_admin():
    mw = AuthenticationMiddleware()
    for payload in ({"sub": "x"}, {"sub": "x", "roles": "admin"}, "not-a-dict", None):
        resp = mw._admin_prefix_role_gate(_request("/admin/devices"), payload)
        assert resp is not None and resp.status_code == 403


@pytest.mark.asyncio
async def test_member_with_passkeys_is_never_an_admin_authenticator():
    db = AsyncMock()
    db.get = AsyncMock(
        side_effect=lambda key: (
            [{"id": "cred"}] if key.startswith("user_webauthn_creds:") else None
        )
    )
    member = {
        "uuid": "u1",
        "username": "kid",
        "roles": ["user"],
        "policy_roles": ["child"],
    }
    assert await admin_authenticator_kind(db, member) is None
    db.get.assert_not_called()

    admin = {"uuid": "u2", "username": "parent", "roles": ["user", "admin"]}
    assert await admin_authenticator_kind(db, admin) == "passkey"


@pytest.mark.asyncio
async def test_row_without_roles_is_not_an_admin_authenticator():
    db = AsyncMock()
    db.get = AsyncMock(return_value=[{"id": "cred"}])
    assert await admin_authenticator_kind(db, {"uuid": "u3", "username": "x"}) is None
