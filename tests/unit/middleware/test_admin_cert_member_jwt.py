from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, patch

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

if TYPE_CHECKING:
    from starlette.requests import Request

ADMIN_HOST = {"host": "admin.gadnet"}


async def _echo(request: Request):
    return JSONResponse(
        {
            "cert_verified": getattr(request.state, "cert_verified", False),
            "webauthn_admin": getattr(request.state, "webauthn_admin", False),
            "user": getattr(request.state, "cert_username", None),
        }
    )


def _client() -> TestClient:
    app = Starlette(
        routes=[
            Route("/admin/devices", _echo),
            Route("/admin/api/devices", _echo),
            Route("/auth/login", _echo),
            Route("/member/", _echo),
        ]
    )
    app.add_middleware(AdminCertificateMiddleware)
    return TestClient(app, base_url="https://admin.gadnet", follow_redirects=False)


def _claims(username: str, roles: list[str]) -> dict:
    return {
        "sub": username,
        "username": username,
        "roles": roles,
        "auth_method": "webauthn",
    }


def _row(username: str, roles: list[str], active: bool = True) -> dict:
    return {
        "username": username,
        "uuid": f"u-{username}",
        "roles": roles,
        "is_active": active,
    }


@pytest.fixture
def track():
    with patch(
        "api.infrastructure.middleware.admin_cert._track_active_admin_bg"
    ) as tracked:
        yield tracked


def _run(path, claims, row, headers=None):
    with patch(
        "api.auth.middleware.AuthenticationMiddleware.authorise_jwt_for_request",
        AsyncMock(return_value=claims),
    ), patch(
        "api.auth.dependencies.get_user_by_username", AsyncMock(return_value=row)
    ), patch(
        "api.certificates.network.cert_ip_binding_manager"
    ) as binding:
        binding.get_binding = AsyncMock(
            side_effect=AssertionError("must not fall through to the IP binding")
        )
        client = _client()
        client.cookies.set("gadnet_access_token", "jwt")
        return client.get(path, headers={**ADMIN_HOST, **(headers or {})})


def test_admin_passkey_session_is_admitted(track):
    resp = _run("/admin/devices", _claims("root", ["admin"]), _row("root", ["admin"]))
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"cert_verified": True, "webauthn_admin": True, "user": "root"}
    track.assert_called_once_with("root")


def test_member_passkey_session_is_sent_to_the_member_page(track):
    resp = _run("/admin/devices", _claims("kid", ["user"]), _row("kid", ["user"]))
    assert resp.status_code == 303
    assert resp.headers["location"] == "/member/"
    track.assert_not_called()


def test_member_page_itself_is_not_redirected(track):
    resp = _run("/member/", _claims("kid", ["user"]), _row("kid", ["user"]))
    assert resp.status_code == 200
    track.assert_not_called()


def test_member_passkey_session_gets_403_json_on_the_api(track):
    resp = _run("/admin/api/devices", _claims("kid", ["user"]), _row("kid", ["user"]))
    assert resp.status_code == 403
    assert resp.json()["error"] == "admin_role_required"
    track.assert_not_called()


def test_role_comes_from_the_record_not_the_claim(track):
    resp = _run("/admin/devices", _claims("ex", ["admin"]), _row("ex", ["user"]))
    assert resp.status_code == 303
    track.assert_not_called()


@pytest.mark.parametrize(
    "row",
    [None, _row("gone", ["admin"], active=False)],
    ids=["missing-user", "disabled-admin"],
)
def test_missing_or_disabled_user_is_refused(track, row):
    resp = _run("/admin/devices", _claims("gone", ["admin"]), row)
    assert resp.status_code == 303
    track.assert_not_called()


def test_role_lookup_failure_refuses(track):
    with patch(
        "api.auth.middleware.AuthenticationMiddleware.authorise_jwt_for_request",
        AsyncMock(return_value=_claims("root", ["admin"])),
    ), patch(
        "api.auth.dependencies.get_user_by_username",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        client = _client()
        client.cookies.set("gadnet_access_token", "jwt")
        resp = client.get("/admin/devices", headers=ADMIN_HOST)
    assert resp.status_code == 303
    track.assert_not_called()


def test_auth_paths_stay_reachable_for_a_member(track):
    resp = _run("/auth/login", _claims("kid", ["user"]), _row("kid", ["user"]))
    assert resp.status_code == 200
    track.assert_not_called()
