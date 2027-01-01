from unittest.mock import AsyncMock, patch

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from api.auth.dependencies import (
    get_current_user_from_request,
    require_admin,
    require_roles,
)
from api.auth.models import User
from api.browser.listener import create_browser_api_app

BASE = "https://gadnet.lan:8445"


@pytest.fixture
def client():
    app = create_browser_api_app()
    app.dependency_overrides[get_current_user_from_request] = lambda: User(
        username="parent",
        full_name="Parent",
        email="parent@example.test",
        hashed_password="unused",
        roles=["user", "admin"],
        is_active=True,
    )

    @app.get("/member/api/admin-probe", dependencies=[Depends(require_admin)])
    async def admin_probe():
        return {"privileged": True}

    @app.get(
        "/member/api/mixed-probe",
        dependencies=[Depends(require_roles(["user", "admin"]))],
    )
    async def mixed_probe():
        return {"member": True}

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_authorization_failure",
        AsyncMock(),
    ):
        yield TestClient(app, base_url=BASE)


def test_shared_admin_route_refuses_household_identity(client):
    assert client.get("/member/api/admin-probe").status_code == 403


def test_member_role_still_works_for_a_parent(client):
    assert client.get("/member/api/mixed-probe").status_code == 200


def test_household_session_cannot_mint_admin_scep_challenges(client):
    with patch("api.certificates.scep_enrollment.identity", AsyncMock()) as issuer:
        assert client.get("/api/v1/provisioning/apple-scep-profile").status_code == 403
    issuer.assert_not_called()


def test_cookie_certificate_request_requires_origin_signal(client):
    with patch("api.routes.provisioning.get_mac_from_ip", AsyncMock()) as lookup:
        response = client.post(
            "/api/v1/provisioning/request-certificate",
            json={"device_mac": "auto-detect"},
        )
    assert response.status_code == 403
    lookup.assert_not_called()


@pytest.mark.parametrize(
    "path",
    [
        "/admin/api/users",
        "/auth/login",
        "/auth/register",
        "/setup/",
        "/internal/browser/verify",
        "/docs",
        "/openapi.json",
        "/member/../admin/api/users",
        "/browser/pair/../../admin/api/users",
    ],
)
def test_administration_and_internal_paths_stay_closed(client, path):
    assert client.get(path, follow_redirects=False).status_code == 404


@pytest.mark.parametrize("operation", ["plan", "confirm", "cancel"])
def test_assistant_commands_are_absent_on_the_household_listener(client, operation):
    response = client.post(
        f"/admin/api/voice/assistant/{operation}",
        headers={"Origin": BASE, "Sec-Fetch-Site": "same-origin"},
        json={"prompt": "Czy portal domowników działa?"},
        follow_redirects=False,
    )
    assert response.status_code == 404
